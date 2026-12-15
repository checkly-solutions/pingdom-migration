/**
 * Step 10 — write the migration report and CSV mapping.
 *
 * Reads:
 *   exports/pingdom-uptime-export.json     (raw, for alerting/SSL fields)
 *   exports/pingdom-transaction-export.json
 *   exports/normalized-uptime.json
 *   exports/normalized-transaction.json
 *   exports/status-overrides.json          (optional, from step 07)
 *   exports/transaction-step-warnings.json (optional, from step 05)
 *   exports/alert-plan.json                (optional, from step 02)
 *
 * Writes:
 *   migration-report.json
 *   migration-report.md
 *   migration-mapping.csv
 *
 * The report covers:
 *   - what was migrated, by Checkly check type, split public vs private
 *   - Pingdom region → Checkly location mapping
 *   - private locations that must be created in Checkly (and which checks need them)
 *   - what was NOT migrated (and why), plus partially-migrated features
 *   - credentials that should become Checkly secrets / environment variables
 *   - the migrator's own .env variables (set / unset)
 *   - concrete next steps
 */

import 'dotenv/config';
import { readFile, writeFile } from 'fs/promises';
import { existsSync } from 'fs';
import { getExportsDir, getOutputRoot } from './shared/output-config.ts';
import { generateLogicalId, sanitizeFilename } from './shared/utils.ts';
import { locationTypeOf } from './shared/location-classifier.ts';
import { shouldBeSslMonitor, shouldBeUrlMonitor } from './shared/http-routing.ts';
import type {
  AlertPlan,
  MigrationMappingRow,
  NormalizedHttpCheck,
  NormalizedTransactionCheck,
  NormalizedTransactionExport,
  NormalizedUnsupportedCheck,
  NormalizedUptimeCheck,
  NormalizedUptimeExport,
  PingdomCheckDetail,
  PingdomTmsCheckDetail,
  TransactionExport,
  UptimeExport,
} from './shared/types.ts';

interface StatusOverride {
  pingdomId: string;
  name: string;
  pingdomStatus: string;
  tag: string;
  file: string;
}

interface StepWarning {
  pingdomId: string;
  checkName: string;
  stepIndex: number;
  fn: string;
  args: Record<string, string | undefined>;
}

type AnyCheck = NormalizedUptimeCheck | NormalizedTransactionCheck;

const UNSUPPORTED_TYPES = new Set(['udp', 'smtp', 'pop3', 'imap']);

const CHECKLY_TYPES = [
  { key: 'SslMonitor', label: 'SSL Monitors', dir: 'ssl' },
  { key: 'UrlMonitor', label: 'URL Monitors', dir: 'url' },
  { key: 'ApiCheck', label: 'API Checks', dir: 'api' },
  { key: 'BrowserCheck', label: 'Browser Checks (from TMS)', dir: 'browser' },
  { key: 'TcpMonitor', label: 'TCP Monitors', dir: 'tcp' },
  { key: 'DnsMonitor', label: 'DNS Monitors', dir: 'dns' },
  { key: 'IcmpMonitor', label: 'ICMP Monitors', dir: 'icmp' },
] as const;

const UNSUPPORTED_LABELS: Record<string, string> = {
  udp: 'UDP',
  smtp: 'SMTP',
  pop3: 'POP3',
  imap: 'IMAP',
};

const SENSITIVE_HEADER = /^(authorization|proxy-authorization|cookie|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-csrf-token|x-.*(token|secret|key))$/i;

function escapeCsv(value: string): string {
  if (value == null) return '';
  if (/[",\n]/.test(value)) return `"${value.replace(/"/g, '""')}"`;
  return value;
}

function md(text: string | undefined): string {
  return (text ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

function checklyTypeFor(c: AnyCheck): string {
  switch (c.pingdomType) {
    case 'http':
    case 'httpcustom': {
      // Match step 04's precedence: narrowest first — cert-only → SslMonitor,
      // bare GET → UrlMonitor, everything else → ApiCheck.
      const h = c as NormalizedHttpCheck;
      if (shouldBeSslMonitor(h)) return 'SslMonitor';
      if (shouldBeUrlMonitor(h)) return 'UrlMonitor';
      return 'ApiCheck';
    }
    case 'tcp':
      return 'TcpMonitor';
    case 'dns':
      return 'DnsMonitor';
    case 'ping':
      return 'IcmpMonitor';
    case 'tms':
      return 'BrowserCheck';
    default:
      return 'Unsupported';
  }
}

function dirFor(checklyType: string): string {
  return CHECKLY_TYPES.find((t) => t.key === checklyType)?.dir ?? '';
}

function pingdomTypeLabel(c: AnyCheck): string {
  return c.pingdomType === 'tms' ? `tms:${(c as NormalizedTransactionCheck).tmsType}` : c.pingdomType;
}

function suggestedSecretKey(pingdomId: string, suffix: string): string {
  return `PINGDOM_${pingdomId}_${suffix}`.toUpperCase().replace(/[^A-Z0-9_]/g, '_');
}

function mappingRow(c: AnyCheck): MigrationMappingRow {
  const checklyType = checklyTypeFor(c);
  const dir = dirFor(checklyType);
  const lt = locationTypeOf(c);
  const unsupported = checklyType === 'Unsupported';
  return {
    pingdom_id: c.pingdomId,
    pingdom_name: c.name,
    pingdom_type: pingdomTypeLabel(c),
    checkly_logical_id: dir ? `${dir}-${generateLogicalId(c.name)}-${c.pingdomId}` : '',
    checkly_uuid: unsupported ? '' : 'FILL_AFTER_DEPLOY',
    checkly_check_type: checklyType,
    pingdom_regions: (c.originalLocations ?? []).join('|'),
    checkly_locations: unsupported ? '' : (lt === 'private' ? c.privateLocations ?? [] : c.locations ?? []).join('|'),
    filename: dir ? `__checks__/${dir}/${lt}/${sanitizeFilename(c.name, c.pingdomId)}.check.ts` : '',
    status: unsupported ? 'skipped' : c.warnings.length ? 'warning' : 'migrated',
    reason: unsupported ? (c as NormalizedUnsupportedCheck).reason ?? '' : c.warnings.join('; '),
  };
}

interface Credential {
  pingdomId: string;
  name: string;
  checklyType: string;
  locationType: string;
  kind: string;
  where: string;
  suggestedKey: string;
}

function collectCredentials(uptime: NormalizedUptimeCheck[], tms: NormalizedTransactionCheck[]): Credential[] {
  const out: Credential[] = [];
  for (const c of uptime) {
    if (c.pingdomType !== 'http' && c.pingdomType !== 'httpcustom') continue;
    const h = c as NormalizedHttpCheck;
    // SslMonitor and UrlMonitor carry no basicAuth/headers so the loop below
    // won't fire on either, but route the label through the same predicates
    // for accuracy.
    const checklyType = shouldBeSslMonitor(h)
      ? 'SslMonitor'
      : shouldBeUrlMonitor(h)
        ? 'UrlMonitor'
        : 'ApiCheck';
    const base = { pingdomId: c.pingdomId, name: c.name, checklyType, locationType: locationTypeOf(c) };
    if (h.request.basicAuth) {
      out.push({ ...base, kind: 'Basic auth password', where: 'request.basicAuth', suggestedKey: suggestedSecretKey(c.pingdomId, 'PASSWORD') });
    }
    for (const hdr of h.request.headers ?? []) {
      if (SENSITIVE_HEADER.test(hdr.key)) {
        out.push({
          ...base,
          kind: `Header \`${hdr.key}\``,
          where: 'request.headers',
          suggestedKey: suggestedSecretKey(c.pingdomId, hdr.key.replace(/-/g, '_')),
        });
      }
    }
  }
  for (const c of tms) {
    const base = { pingdomId: c.pingdomId, name: c.name, checklyType: 'BrowserCheck', locationType: locationTypeOf(c) };
    for (const a of c.metadata?.authentications?.httpAuthentications ?? []) {
      if (a.credentials?.password || a.credentials?.userName) {
        out.push({ ...base, kind: `HTTP auth for ${a.host ?? 'all hosts'}`, where: 'spec: setExtraHTTPHeaders', suggestedKey: suggestedSecretKey(c.pingdomId, 'HTTP_AUTH_PASSWORD') });
      }
    }
    (c.steps ?? []).forEach((st, i) => {
      const a = st.args ?? {};
      if (st.fn === 'basic_auth' || a.password) {
        out.push({ ...base, kind: `Step ${i + 1} \`${st.fn}\` password`, where: 'spec', suggestedKey: suggestedSecretKey(c.pingdomId, `STEP${i + 1}_PASSWORD`) });
      } else if (/pass(word)?|secret|token/i.test(`${a.element ?? ''} ${a.input ?? ''}`) && (a.value || a.input)) {
        out.push({ ...base, kind: `Step ${i + 1} \`${st.fn}\` into password-like field`, where: 'spec', suggestedKey: suggestedSecretKey(c.pingdomId, `STEP${i + 1}_VALUE`) });
      }
    });
  }
  return out;
}

const ENV_VARS: Array<{ key: string; required: boolean; purpose: string }> = [
  { key: 'PINGDOM_API_TOKEN', required: true, purpose: 'Pingdom API read token (Bearer)' },
  { key: 'CHECKLY_ACCOUNT_NAME', required: true, purpose: 'Output folder name: checkly-migrated/<name>/' },
  { key: 'CHECKLY_API_KEY', required: true, purpose: 'Deploy + `create-variables` in the generated project' },
  { key: 'CHECKLY_ACCOUNT_ID', required: true, purpose: 'Deploy + `create-variables` in the generated project' },
  { key: 'PINGDOM_CHECKS_FILE', required: false, purpose: 'Saved `GET /checks` JSON (curl) used as the uptime check index' },
  { key: 'PINGDOM_API_BASE_URL', required: false, purpose: 'Override Pingdom API base URL' },
  { key: 'PINGDOM_ACCOUNT_EMAIL', required: false, purpose: 'Target account for multi-account tokens' },
  { key: 'PINGDOM_PRIVATE_LOCATION_SLUG', required: false, purpose: `Private Location slug for internal-target checks (default \`pingdom-internal\`)` },
  { key: 'PINGDOM_PRIVATE_HOST_PATTERNS', required: false, purpose: 'Extra host patterns to force private (e.g. `*.corp.acme.com`)' },
  { key: 'PINGDOM_CHECK_STATUS', required: false, purpose: 'Deactivate checks that are down/paused in Pingdom' },
  { key: 'PINGDOM_TAGS_TO_MIGRATE', required: false, purpose: 'Only export checks with these tags' },
  { key: 'PINGDOM_CHECK_IDS', required: false, purpose: 'Only export these check IDs' },
  { key: 'PINGDOM_TAGS_EXCLUDE', required: false, purpose: 'Drop matching tags' },
  { key: 'PINGDOM_TAGS_EXCLUDE_ALL', required: false, purpose: 'Drop Pingdom auto-tags' },
  { key: 'PINGDOM_TAGS_REMAP', required: false, purpose: 'Rename tags (`old->new`)' },
  { key: 'PINGDOM_INTEGRATIONS_FILE', required: false, purpose: 'What each Pingdom integration ID is (default `./pingdom-integrations.json`)' },
  { key: 'CHECKLY_TCP_PROJECT_NAME', required: false, purpose: 'Write TCP monitors to a separate project' },
  { key: 'CHECKLY_DNS_PROJECT_NAME', required: false, purpose: 'Write DNS monitors to a separate project' },
];

function envStatus(key: string): string {
  const v = process.env[key]?.trim();
  if (!v || /^your_.*_here$/.test(v)) return 'unset';
  return 'set';
}

async function readJson<T>(path: string): Promise<T | null> {
  if (!existsSync(path)) return null;
  return JSON.parse(await readFile(path, 'utf-8')) as T;
}

async function main() {
  const exportsDir = await getExportsDir();
  const root = await getOutputRoot();

  const uptime = await readJson<NormalizedUptimeExport>(`${exportsDir}/normalized-uptime.json`);
  const transaction = await readJson<NormalizedTransactionExport>(`${exportsDir}/normalized-transaction.json`);
  if (!uptime || !transaction) {
    console.error('Normalized exports missing — run "npm run convert:api" first.');
    process.exit(1);
  }
  const rawUptime = (await readJson<UptimeExport>(`${exportsDir}/pingdom-uptime-export.json`))?.checks ?? [];
  const rawTms = (await readJson<TransactionExport>(`${exportsDir}/pingdom-transaction-export.json`))?.checks ?? [];
  const rawUptimeById = new Map<string, PingdomCheckDetail>(rawUptime.map((c) => [String(c.id), c]));
  const rawTmsById = new Map<string, PingdomTmsCheckDetail>(rawTms.map((c) => [String(c.id), c]));
  const exportedAt =
    (await readJson<UptimeExport>(`${exportsDir}/pingdom-uptime-export.json`))?.exportedAt ?? '';

  const overrides: StatusOverride[] =
    (await readJson<{ overrides: StatusOverride[] }>(`${exportsDir}/status-overrides.json`))?.overrides ?? [];
  const stepWarnings: StepWarning[] =
    (await readJson<{ warnings: StepWarning[] }>(`${exportsDir}/transaction-step-warnings.json`))?.warnings ?? [];

  const plan = await readJson<AlertPlan>(`${exportsDir}/alert-plan.json`);

  const all: AnyCheck[] = [...uptime.checks, ...transaction.checks];
  const rows = all.map(mappingRow);
  const migrated = all.filter((c) => checklyTypeFor(c) !== 'Unsupported');
  const unsupported = uptime.checks.filter((c) => UNSUPPORTED_TYPES.has(c.pingdomType)) as NormalizedUnsupportedCheck[];

  // --- counts by Checkly type × location type ---
  const byType: Record<string, { public: number; private: number }> = {};
  for (const t of CHECKLY_TYPES) byType[t.key] = { public: 0, private: 0 };
  for (const c of migrated) byType[checklyTypeFor(c)][locationTypeOf(c)] += 1;
  const publicCount = migrated.filter((c) => locationTypeOf(c) === 'public').length;
  const privateChecks = migrated.filter((c) => locationTypeOf(c) === 'private');

  // --- by Pingdom type ---
  const byPingdomType: Record<string, { total: number; checklyType: string }> = {};
  for (const c of all) {
    const k = pingdomTypeLabel(c);
    byPingdomType[k] = byPingdomType[k] ?? { total: 0, checklyType: checklyTypeFor(c) };
    byPingdomType[k].total += 1;
  }

  // --- region mapping ---
  const regionMap = new Map<string, { checkly: string; count: number }>();
  for (const c of migrated.filter((x) => locationTypeOf(x) === 'public')) {
    const key = c.originalLocations.length ? c.originalLocations.join(', ') : '(no region filter — Pingdom default probes)';
    const entry = regionMap.get(key) ?? { checkly: c.locations.join(', '), count: 0 };
    entry.count += 1;
    regionMap.set(key, entry);
  }

  // --- private locations ---
  const privateBySlug = new Map<string, AnyCheck[]>();
  for (const c of privateChecks) {
    for (const slug of c.privateLocations ?? []) {
      const list = privateBySlug.get(slug) ?? [];
      list.push(c);
      privateBySlug.set(slug, list);
    }
  }
  // Unsupported checks that would also need a private location (for completeness)
  const privateUnsupported = unsupported.filter((c) => locationTypeOf(c) === 'private');

  // --- warnings grouped ---
  const warned = migrated.filter((c) => c.warnings.length);

  // --- partially migrated Pingdom features (from raw export) ---
  const features = {
    integrations: 0,
    customMessage: 0,
    notifyAgain: 0,
    sslExpiry: 0,
    verifyCertOff: 0,
    tmsContacts: 0,
  };
  for (const c of uptime.checks) {
    const raw = rawUptimeById.get(c.pingdomId);
    if (!raw) continue;
    if (raw.integrationids?.length) features.integrations += 1;
    if (raw.custom_message) features.customMessage += 1;
    if (raw.notifyagainevery) features.notifyAgain += 1;
    const http = raw.type?.http ?? raw.type?.httpcustom;
    if (raw.ssl_down_days_before || http?.ssl_down_days_before) features.sslExpiry += 1;
    if (raw.verify_certificate === false || http?.verify_certificate === false) features.verifyCertOff += 1;
  }
  for (const c of transaction.checks) {
    const raw = rawTmsById.get(c.pingdomId);
    if (raw?.contact_ids?.length || raw?.team_ids?.length || raw?.integration_ids?.length) features.tmsContacts += 1;
  }

  const credentials = collectCredentials(uptime.checks, transaction.checks);

  // --- alerting ---
  const channels = plan?.channels ?? [];
  const placeholders = channels.filter((c) => c.placeholder);
  const withoutChannels = migrated.filter((c) => !(c.alerting?.channelVars?.length));
  const alerting = {
    alertingExportFound: plan?.alertingExportFound ?? false,
    channels: channels.map((c) => ({
      logicalId: c.logicalId,
      kind: c.kind,
      target:
        c.address ??
        c.phoneNumber ??
        `integration ${c.integrationId}${c.integration?.type && !c.placeholder ? ` (${c.integration.type}${c.integration.name ? `: ${c.integration.name}` : ''})` : ''}`,
      sendRecovery: c.sendRecovery,
      sslExpiryThreshold: c.sslExpiry ? c.sslExpiryThreshold : null,
      placeholder: c.placeholder,
      sources: c.sources,
      checks: c.checks,
    })),
    integrations: plan?.integrations ?? [],
    integrationsFile: plan?.integrationsFile ?? null,
    maintenanceWindows: plan?.maintenanceWindows ?? [],
    checksWithoutChannels: withoutChannels.map((c) => ({ id: c.pingdomId, name: c.name })),
    withReminders: migrated.filter((c) => c.alerting?.reminders).length,
    withCustomMessage: migrated.filter((c) => c.alerting?.customMessage).length,
    warnings: plan?.warnings ?? [],
  };

  const totalPingdom = all.length;
  const conversionRate = totalPingdom ? Math.round((migrated.length / totalPingdom) * 100) : 0;

  const report = {
    generatedAt: new Date().toISOString(),
    exportedAt,
    source: process.env.PINGDOM_CHECKS_FILE?.trim()
      ? `checks index from ${process.env.PINGDOM_CHECKS_FILE.trim()}`
      : process.env.PINGDOM_API_BASE_URL?.trim() || 'https://api.pingdom.com/api/3.1',
    totals: {
      pingdomUptimeChecks: uptime.totalCount,
      pingdomTransactionChecks: transaction.totalCount,
      pingdomTotal: totalPingdom,
      checklyChecksCreated: migrated.length,
      public: publicCount,
      private: privateChecks.length,
      migratedWithWarnings: warned.length,
      skipped: unsupported.length,
      statusOverrides: overrides.length,
      transactionStepWarnings: stepWarnings.length,
      credentials: credentials.length,
      conversionRate,
    },
    byChecklyType: byType,
    byPingdomType,
    regionMapping: Object.fromEntries([...regionMap.entries()].map(([k, v]) => [k, v])),
    privateLocations: Object.fromEntries(
      [...privateBySlug.entries()].map(([slug, list]) => [
        slug,
        list.map((c) => ({ id: c.pingdomId, name: c.name, type: checklyTypeFor(c), reason: c.privateReason })),
      ]),
    ),
    unsupported: unsupported.map((c) => ({ id: c.pingdomId, name: c.name, type: c.pingdomType, target: c.target, reason: c.reason })),
    perCheckWarnings: warned.map((c) => ({ id: c.pingdomId, name: c.name, type: pingdomTypeLabel(c), warnings: c.warnings })),
    credentials,
    pingdomFeatures: features,
    alerting,
    statusOverrides: overrides,
    transactionStepWarnings: stepWarnings,
  };

  await writeFile(`${root}/migration-report.json`, JSON.stringify(report, null, 2), 'utf-8');

  // ------------------------------------------------------------------ Markdown
  const L: string[] = [];
  const p = (s = '') => L.push(s);
  const rel = root;

  p('# Pingdom to Checkly Migration Report');
  p();
  p(`**Generated:** ${new Date(report.generatedAt).toLocaleString()}`);
  p(`**Source:** ${report.source}`);
  if (exportedAt) p(`**Export Date:** ${new Date(exportedAt).toLocaleString()}`);
  p();

  p('## Summary');
  p();
  p(`- **Pingdom Checks:** ${totalPingdom} (${uptime.totalCount} uptime, ${transaction.totalCount} transaction/TMS)`);
  p(`- **Checkly Checks Created:** ${migrated.length}`);
  p(`- **Public Locations:** ${publicCount}`);
  p(`- **Private Locations:** ${privateChecks.length}${privateChecks.length ? ` (need ${privateBySlug.size} Private Location${privateBySlug.size === 1 ? '' : 's'} created in Checkly)` : ''}`);
  p(`- **Not Migrated:** ${unsupported.length}`);
  p(`- **Conversion Rate:** ${conversionRate}%`);
  p();

  p('## What Was Migrated');
  p();
  p('| Check Type | Public | Private | Total | Output |');
  p('|------------|--------|---------|-------|--------|');
  let tp = 0;
  let tv = 0;
  for (const t of CHECKLY_TYPES) {
    const v = byType[t.key];
    tp += v.public;
    tv += v.private;
    p(`| ${t.label} | ${v.public} | ${v.private} | ${v.public + v.private} | \`__checks__/${t.dir}/{public,private}/\` |`);
  }
  p(`| **Total** | **${tp}** | **${tv}** | **${tp + tv}** | |`);
  p();

  p('### By Pingdom Check Type');
  p();
  p('| Pingdom Type | Count | Checkly Construct |');
  p('|--------------|-------|-------------------|');
  for (const [k, v] of Object.entries(byPingdomType).sort((a, b) => b[1].total - a[1].total)) {
    p(`| \`${k}\` | ${v.total} | ${v.checklyType === 'Unsupported' ? '— not migrated' : `\`${v.checklyType}\``} |`);
  }
  p();

  if (regionMap.size) {
    p('### Public Location Mapping');
    p();
    p('Pingdom probe regions were mapped to these Checkly public locations:');
    p();
    p('| Pingdom Region | Checkly Locations | Checks |');
    p('|----------------|-------------------|--------|');
    for (const [k, v] of [...regionMap.entries()].sort((a, b) => b[1].count - a[1].count)) {
      p(`| ${md(k)} | ${md(v.checkly)} | ${v.count} |`);
    }
    p();
  }

  p('## Alerting');
  p();
  if (!plan) {
    p('`exports/alert-plan.json` was not found, so no alert channels were generated. Run `npm run convert:api`.');
    p();
  } else {
    if (!plan.alertingExportFound) {
      p('> **Warning:** `exports/pingdom-alerting-export.json` was missing, so Pingdom contacts and teams were not resolved. Re-run `npm run export`.');
      p();
    }
    const integ = alerting.integrations;
    const integPending = integ.filter((i) => i.status === 'needs-input');
    p(`- **Alert channels generated:** ${channels.length} (${channels.filter((c) => c.kind === 'email').length} email, ${channels.filter((c) => c.kind === 'sms').length} SMS, ${channels.filter((c) => c.kind === 'integration').length} integration)`);
    p(`- **Pingdom integrations used:** ${integ.length} (${integ.length - integPending.length} configured, ${integPending.length} need input)`);
    p(`- **Checks with reminders** (\`notifyagainevery\`): ${alerting.withReminders}`);
    p(`- **Checks with no alert channels** (none set in Pingdom): ${withoutChannels.length}`);
    p(`- **Maintenance windows:** ${alerting.maintenanceWindows.length}`);
    p();
    if (channels.length) {
      p('Each Pingdom notification target became one Checkly channel; every check subscribes to the channels it alerted in Pingdom. A target is split into several channels only when its checks disagree on recovery notifications or the SSL expiry threshold.');
      p();
      p('| Channel (logical ID) | Type | Target | Recovery | SSL Expiry | Checks | From |');
      p('|----------------------|------|--------|----------|------------|--------|------|');
      for (const c of alerting.channels) {
        p(`| \`${c.logicalId}\` | ${c.kind}${c.placeholder ? ' (TODO)' : ''} | ${md(c.target)} | ${c.sendRecovery ? 'yes' : 'no'} | ${c.sslExpiryThreshold ? `${c.sslExpiryThreshold} days` : 'off'} | ${c.checks.length} | ${md(c.sources.join(', '))} |`);
      }
      p();
    }
    if (integ.length) {
      p('### Integrations');
      p();
      p("Pingdom's API returns only integration IDs, not their type or settings. Integrations described in the integrations file");
      p(`${alerting.integrationsFile ? `(\`${alerting.integrationsFile}\`) ` : ''}became real channels; the rest are placeholder webhooks that keep every check subscribed until the details are known.`);
      p();
      p('| Pingdom Integration | Known Type / Name | Status | Still Needed | Used By |');
      p('|---------------------|-------------------|--------|--------------|---------|');
      for (const i of integ) {
        const known = [i.config.type, i.config.name].filter(Boolean).join(' / ') || 'unknown';
        p(`| ${i.integrationId} | ${md(known)} | ${i.status === 'configured' ? 'configured' : '**needs input**'} | ${i.missing.length ? md(i.missing.join(', ')) : '—'} | ${md(i.usedBy.join('; '))} |`);
      }
      p();
      if (integPending.length) {
        p('**To finish these:** open `exports/pingdom-integrations.template.json` (every ID is pre-filled with what is known), add the `type` and the required fields from Pingdom → Integrations or the customer\'s alerting tool, save it as `pingdom-integrations.json` in the migrator folder (or set `PINGDOM_INTEGRATIONS_FILE`), and re-run:');
        p();
        p('```bash');
        p('npm run convert:api && npm run add:defaults && npm run generate:report');
        p('```');
        p();
        p('Required fields: Slack `url` (+ optional `channel`); PagerDuty `serviceKey` (+ `account`, `serviceName`); Opsgenie `apiKey`, `region` (EU|US), `priority` (P1-P5); MS Teams `url`; webhook `url` (+ `method`, `headers`).');
        p('If you have no access to the customer\'s alerting tools, leave them as placeholders and hand this table to the customer.');
        p();
      }
      if (integ.some((i) => i.status === 'configured')) {
        p('> Configured integration secrets (service keys, API keys, webhook URLs) are written into `default_resources/alertChannels.ts`; treat that file as sensitive.');
        p();
      }
    }
    if (alerting.warnings.length) {
      p('**Alerting warnings:**');
      for (const w of alerting.warnings) p(`- ${md(w)}`);
      p();
    }
  }

  p('## Private Locations Required');
  p();
  if (!privateBySlug.size) {
    p('None. Pingdom runs every check from its public probes, and no migrated check targets an internal host.');
    p('All checks were written to the `public/` folders.');
    p();
  } else {
    p('Pingdom has no private locations, so these checks were flagged because they target an internal host');
    p('(private IP, internal-only domain, or single-label hostname). Pingdom\'s public probes cannot reach');
    p('internal hosts, so these checks were probably failing or unreachable in Pingdom too. Check them before deploying.');
    p();
    p('| Private Location Slug | Checks | Status |');
    p('|-----------------------|--------|--------|');
    for (const [slug, list] of privateBySlug) p(`| \`${slug}\` | ${list.length} | **Create in Checkly** |`);
    p();
    for (const [slug, list] of privateBySlug) {
      p(`### \`${slug}\` (${list.length})`);
      p();
      p('| Check | Pingdom ID | Checkly Type | Why Private |');
      p('|-------|------------|--------------|-------------|');
      for (const c of list) p(`| ${md(c.name)} | \`${c.pingdomId}\` | ${checklyTypeFor(c)} | ${md(c.privateReason)} |`);
      p();
    }
    p('To use a different slug, set `PINGDOM_PRIVATE_LOCATION_SLUG` and re-run. To force more hosts private, set');
    p('`PINGDOM_PRIVATE_HOST_PATTERNS` (e.g. `*.corp.acme.com,10.20.*`).');
    p();
  }

  p('## What Was NOT Migrated');
  p();
  if (!unsupported.length) {
    p('Every exported Pingdom check has a Checkly equivalent.');
    p();
  } else {
    p(`**${unsupported.length} check(s)** use Pingdom check types that are not auto-migrated. No \`.check.ts\` file was generated for them.`);
    p();
    const grouped: Record<string, NormalizedUnsupportedCheck[]> = {};
    for (const c of unsupported) (grouped[c.pingdomType] ??= []).push(c);
    for (const [type, list] of Object.entries(grouped)) {
      p(`### ${UNSUPPORTED_LABELS[type] ?? type} (${list.length})`);
      p();
      p(`_${list[0].reason}_`);
      p();
      for (const c of list) p(`- \`${c.pingdomId}\` — ${c.name}${c.target ? ` (\`${c.target}\`)` : ''}`);
      p();
    }
    if (privateUnsupported.length) {
      p(`> ${privateUnsupported.length} of these also target internal hosts and would need a Private Location if recreated.`);
      p();
    }
  }

  if (warned.length) {
    p('## Migrated With Warnings');
    p();
    p('These checks were created, but some Pingdom settings were dropped or approximated.');
    p();
    p('| Check | Pingdom ID | Type | Warning |');
    p('|-------|------------|------|---------|');
    for (const c of warned) for (const w of c.warnings) p(`| ${md(c.name)} | \`${c.pingdomId}\` | \`${pingdomTypeLabel(c)}\` | ${md(w)} |`);
    p();
  }

  if (stepWarnings.length) {
    p('## Transaction Steps Needing Manual Review');
    p();
    p('The generator did not translate these TMS steps. The generated `.spec.ts` has a `TODO:` with the raw payload at each one.');
    p();
    p('| Check | Pingdom ID | Step | Operation |');
    p('|-------|------------|------|-----------|');
    for (const w of stepWarnings) p(`| ${md(w.checkName)} | \`${w.pingdomId}\` | ${w.stepIndex + 1} | \`${w.fn}\` |`);
    p();
  }

  if (overrides.length) {
    p('## Deactivated Checks (PINGDOM_CHECK_STATUS=true)');
    p();
    p('These checks were down or paused in Pingdom and were set to `activated: false`.');
    p();
    p('| Check | Pingdom ID | Pingdom Status | Tag |');
    p('|-------|------------|----------------|-----|');
    for (const o of overrides) p(`| ${md(o.name)} | \`${o.pingdomId}\` | \`${o.pingdomStatus}\` | \`${o.tag}\` |`);
    p();
  }

  p('## Credentials and Environment Variables');
  p();
  p('Pingdom has no global variables, so no Checkly environment variables are needed for the checks to run as generated.');
  if (credentials.length) {
    p(`However, **${credentials.length} credential(s)** across **${new Set(credentials.map((c) => c.pingdomId)).size} check(s)** were copied **inline** into the`);
    p('generated files. We recommend moving them to locked Checkly environment variables (secrets):');
    p();
    p('| Check | Pingdom ID | Checkly Type | Location | Credential | Suggested Secret |');
    p('|-------|------------|--------------|----------|------------|------------------|');
    for (const c of credentials) {
      p(`| ${md(c.name)} | \`${c.pingdomId}\` | ${c.checklyType} | ${c.locationType} | ${c.kind} | \`${c.suggestedKey}\` |`);
    }
    p();
    p('> **Action:** Add each secret to `variables/secrets.json`, run `npm run create-variables`, then replace the inline');
    p('> value with `{{KEY}}` in API checks or `process.env.KEY` in Playwright specs.');
  } else {
    p('No inline credentials (basic auth, auth headers, TMS passwords) were found.');
  }
  p();

  p('### Migrator `.env` Variables');
  p();
  p('| Variable | Required | Status | Purpose |');
  p('|----------|----------|--------|---------|');
  for (const v of ENV_VARS) {
    const status = envStatus(v.key);
    const flag = v.required && status === 'unset' ? '**unset**' : status;
    p(`| \`${v.key}\` | ${v.required ? 'yes' : 'no'} | ${flag} | ${v.purpose} |`);
  }
  p();

  p('---');
  p();
  p('## Action Required');
  p();
  let step = 1;
  if (privateBySlug.size) {
    p(`### ${step++}. Create Private Locations`);
    p();
    p('Create these in **Checkly → Private Locations** (or as `PrivateLocation` constructs) and run the Checkly Agent inside the network that can reach the targets:');
    p();
    for (const slug of privateBySlug.keys()) p(`- \`${slug}\``);
    p();
    p('```bash');
    p('docker run -e API_KEY="<agent-api-key>" -d checkly/agent:latest');
    p('```');
    p();
  }
  if (credentials.length) {
    p(`### ${step++}. Move Credentials to Secrets`);
    p();
    p(`See [Credentials and Environment Variables](#credentials-and-environment-variables). Then run from \`${rel}/\`:`);
    p();
    p('```bash');
    p('npm run create-variables');
    p('```');
    p();
  }
  p(`### ${step++}. Review Alert Channels`);
  p();
  p(`**Review:** \`${rel}/default_resources/alertChannels.ts\``);
  p();
  p('Email and SMS channels are generated from Pingdom contacts and teams (see [Alerting](#alerting)). Channels go live on deploy, so confirm the addresses and numbers.');
  if (placeholders.length) {
    p();
    p(`${placeholders.length} integration channel(s) are still placeholders (see [Integrations](#integrations)). Describe them in the integrations file and re-run, or edit them in \`alertChannels.ts\`, before deploying:`);
    for (const c of placeholders) p(`- \`${c.varName}\` — Pingdom integration ${c.integrationId}, used by ${c.checks.length} check(s)`);
  }
  if (alerting.withCustomMessage) {
    p();
    p(`${alerting.withCustomMessage} check(s) had a Pingdom custom alert message; it is kept as a comment in each check file (Checkly has no per-check message).`);
  }
  p();
  p(`### ${step++}. Test the Migration`);
  p();
  p(`Run from \`${rel}/\`:`);
  p();
  p('```bash');
  p('npm install');
  p('npm run test:public');
  if (privateBySlug.size) p('npm run test:private   # after the Private Location agent is running');
  p('```');
  p();
  p(`### ${step++}. Deploy to Checkly`);
  p();
  p('```bash');
  p('npm run deploy:public');
  if (privateBySlug.size) p('npm run deploy:private');
  p('```');
  p();
  p('Check groups deploy with `activated: false`. Activate them in Checkly once you are ready to cut over from Pingdom.');
  p();
  p(`### ${step++}. Backfill Checkly UUIDs`);
  p();
  p('```bash');
  p('npm run update-mapping');
  p('```');
  p();
  p('This matches deployed checks by their `migration_check_id` tag and writes the Checkly UUID into `migration-mapping.csv`.');
  p();

  p('---');
  p();
  p('## Notes');
  p();
  p('### Conversion Notes');
  p('- Pingdom `resolution` maps to the nearest Checkly frequency; TMS 20-minute intervals become `EVERY_15M`.');
  p('- `sendnotificationwhendown` maps to `alertEscalationPolicy` run-based `failedRunThreshold` (max 5).');
  p('- `notifyagainevery` maps to unlimited reminders every N × check interval minutes (snapped to 1, 2, 3, 4, 5, 10, 15 or 30).');
  p('- `notifywhenbackup` maps to `sendRecovery` and `ssl_down_days_before` to `sslExpiry` / `sslExpiryThreshold` on the subscribed channels.');
  p('- Retries are separate from alerting: each check retries once from a different region, mirroring Pingdom\'s confirmation from a second probe.');
  p('- `verify_certificate: false` maps to `skipSSL: true`; `ipv6` maps to `ipFamily: "IPv6"` (API and TCP checks).');
  p('- Contact targets are filtered by check severity (HIGH/LOW), as Pingdom does; TMS `severity_level` is also kept as a `severity:<level>` tag.');
  p('- Every check is tagged `pingdom_<uptime|tms>_id:<id>`; migrated maintenance windows target these tags.');
  p('- `responsetime_threshold` maps to `maxResponseTime`; `degradedResponseTime` is set to 80% of it.');
  p('- HTTP checks assert status 200, plus `shouldcontain` / `shouldnotcontain` as body assertions.');
  p('- Every check is tagged `source:pingdom` and `migration_check_id:<pingdom id>`.');
  if (features.verifyCertOff) p(`- ${features.verifyCertOff} check(s) had certificate verification disabled in Pingdom and were generated with \`skipSSL: true\`.`);
  p();
  p('### Unsupported Features');
  p();
  p('| Pingdom Feature | Status in Checkly |');
  p('|-----------------|-------------------|');
  p('| Ping (ICMP) checks | Not auto-migrated; recreate as `IcmpMonitor` |');
  p('| UDP / SMTP / POP3 / IMAP checks | No Checkly equivalent |');
  p('| `httpcustom` XML (`additionalurls`) | Dropped; plain request to the URL is kept |');
  p('| TCP `stringtosend` / `stringtoexpect` | Dropped; only the TCP connection is checked |');
  p('| Integration type and settings (Slack, PagerDuty, ...) | Not in the Pingdom API; generated from the integrations file, otherwise a placeholder |');
  p('| Mobile push notification targets | No Checkly equivalent; not migrated |');
  p('| `custom_message` | Kept as a comment in the check file |');
  p('| Real User Monitoring (RUM) | Out of scope |');
  p('| Some TMS step operations | Emitted as `TODO:` in the spec (see above) |');
  p();

  await writeFile(`${root}/migration-report.md`, L.join('\n'), 'utf-8');

  // ------------------------------------------------------------------ CSV
  const header: Array<keyof MigrationMappingRow> = [
    'pingdom_id',
    'pingdom_name',
    'pingdom_type',
    'checkly_logical_id',
    'checkly_uuid',
    'checkly_check_type',
    'pingdom_regions',
    'checkly_locations',
    'filename',
    'status',
    'reason',
  ];
  const csv: string[] = [header.join(',')];
  for (const r of rows) csv.push(header.map((k) => escapeCsv(String(r[k] ?? ''))).join(','));
  await writeFile(`${root}/migration-mapping.csv`, csv.join('\n'), 'utf-8');

  console.log(`Wrote migration-report.{json,md} and migration-mapping.csv under ${root}`);
  console.log(
    `  ${migrated.length}/${totalPingdom} migrated (public ${publicCount}, private ${privateChecks.length}), ${unsupported.length} not migrated` +
      (privateBySlug.size ? `; create private location(s): ${[...privateBySlug.keys()].join(', ')}` : ''),
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
