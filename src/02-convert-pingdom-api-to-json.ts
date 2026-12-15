/**
 * Step 02 — normalize Pingdom API responses into typed, generator-friendly shapes.
 *
 * Reads:
 *   exports/pingdom-uptime-export.json
 *   exports/pingdom-transaction-export.json
 *
 *   exports/pingdom-alerting-export.json (contacts, teams, maintenance; optional)
 *
 * Writes:
 *   exports/normalized-uptime.json
 *   exports/normalized-transaction.json
 *   exports/alert-plan.json  (generated alert channels + maintenance windows, consumed by step 09)
 *   exports/pingdom-integrations.template.json  (every integration ID, to fill in when known)
 *
 * Optional input:
 *   PINGDOM_INTEGRATIONS_FILE (default ./pingdom-integrations.json) — what each Pingdom
 *   integration ID is (slack/pagerduty/opsgenie/msteams/webhook + settings). Pingdom's API
 *   returns only the IDs; anything not described here becomes a placeholder.
 */

import 'dotenv/config';
import { readFile, writeFile, mkdir } from 'fs/promises';
import { existsSync } from 'fs';
import { getExportsDir } from './shared/output-config.ts';
import {
  flattenPingdomTags,
  mapTmsRegionToChecklyLocations,
  mapUptimeProbeFiltersToChecklyLocations,
  normalizeRequestHeaders,
} from './shared/utils.ts';
import { classifyTargets } from './shared/location-classifier.ts';
import { buildAlertPlan, normalizeAlerting, renderIntegrationsTemplate } from './shared/alerting.ts';
import type {
  AlertingExport,
  IntegrationConfig,
  NormalizedCheckBase,
  NormalizedDnsCheck,
  NormalizedHttpCheck,
  NormalizedIcmpCheck,
  NormalizedTcpCheck,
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

/** Read the optional integrations mapping file: { "<id>": { type, ... } } or [{ id, type, ... }]. */
async function loadIntegrationConfigs(): Promise<{ configs: Record<string, IntegrationConfig>; file?: string }> {
  const explicit = process.env.PINGDOM_INTEGRATIONS_FILE?.trim();
  const file = explicit || './pingdom-integrations.json';
  if (!existsSync(file)) {
    if (explicit) {
      console.error(`PINGDOM_INTEGRATIONS_FILE not found: ${explicit}`);
      process.exit(1);
    }
    return { configs: {} };
  }
  const raw = JSON.parse(await readFile(file, 'utf-8')) as unknown;
  const entries: Array<[string, Record<string, unknown>]> = Array.isArray(raw)
    ? raw.map((e) => [String((e as { id?: unknown }).id), e as Record<string, unknown>])
    : Object.entries(raw as Record<string, Record<string, unknown>>);
  const configs: Record<string, IntegrationConfig> = {};
  for (const [id, entry] of entries) {
    if (id.startsWith('_') || !/^\d+$/.test(id) || typeof entry !== 'object' || entry === null) continue;
    const clean = Object.fromEntries(
      Object.entries(entry).filter(([k, v]) => !k.startsWith('_') && k !== 'id' && v !== '' && v !== null),
    ) as IntegrationConfig;
    if (clean.type) clean.type = String(clean.type).toLowerCase();
    configs[id] = clean;
  }
  console.log(`Read ${Object.keys(configs).length} integration description(s) from ${file}`);
  return { configs, file };
}

function pingdomStatusToActivated(status?: string, pingdomActive?: boolean): boolean {
  if (typeof pingdomActive === 'boolean') return pingdomActive;
  if (!status) return true;
  // 'paused' → deactivated. Everything else (up/down/unknown) stays activated so
  // the migrated check can show the problem in Checkly. Step 07 can override this.
  return status !== 'paused';
}

/** Fields shared by every normalized uptime check: tags, locations, frequency, alerting. */
function uptimeBase(detail: PingdomCheckDetail, warnings: string[]): Omit<NormalizedCheckBase, 'pingdomType'> {
  const http = detail.type?.http ?? detail.type?.httpcustom;
  const frequencyMinutes = detail.resolution ?? 5;
  return {
    pingdomId: String(detail.id),
    name: detail.name,
    tags: flattenPingdomTags(detail.tags),
    autoTags: (detail.tags ?? []).filter((t) => t.type === 'a').map((t) => t.name),
    locations: mapUptimeProbeFiltersToChecklyLocations(detail.probe_filters),
    originalLocations: detail.probe_filters ?? [],
    locationType: 'public',
    privateLocations: [],
    status: detail.status,
    frequencyMinutes,
    responseTimeThresholdMs:
      typeof detail.responsetime_threshold === 'number' ? detail.responsetime_threshold : undefined,
    sendNotificationWhenDown: detail.sendnotificationwhendown,
    activated: pingdomStatusToActivated(detail.status),
    warnings,
    alerting: normalizeAlerting(
      {
        sendNotificationWhenDown: detail.sendnotificationwhendown,
        notifyAgainEvery: detail.notifyagainevery,
        frequencyMinutes,
        notifyWhenBackUp: detail.notifywhenbackup,
        sslDownDaysBefore: detail.ssl_down_days_before ?? http?.ssl_down_days_before,
        customMessage: detail.custom_message,
        severity: detail.severity_level,
        contactIds: detail.userids,
        teamIds: detail.teams ?? detail.teamids,
        integrationIds: detail.integrationids,
      },
      warnings,
    ),
  };
}

function verifyCertificate(detail: PingdomCheckDetail): boolean | undefined {
  const http = detail.type?.http ?? detail.type?.httpcustom;
  return detail.verify_certificate ?? http?.verify_certificate;
}

function normalizeHttp(detail: PingdomCheckDetail): NormalizedHttpCheck | NormalizedUnsupportedCheck {
  const warnings: string[] = [];
  const config = detail.type.http!;
  const hostname = detail.hostname ?? '';
  const encrypted = config.encryption ?? (config.port === 443);
  const protocol = encrypted ? 'https' : 'http';
  const portInUrl = (encrypted && config.port === 443) || (!encrypted && config.port === 80);
  const path = config.url?.startsWith('/') ? config.url : `/${config.url ?? ''}`;
  const url = portInUrl
    ? `${protocol}://${hostname}${path}`
    : `${protocol}://${hostname}${config.port ? `:${config.port}` : ''}${path}`;

  const headers = normalizeRequestHeaders(config.requestheaders);
  // Drop Pingdom's own synthetic User-Agent, same policy as legacy index.js.
  const filteredHeaders = headers.filter((h) => h.key.toLowerCase() !== 'user-agent');

  const hasPostData = typeof config.postdata === 'string' && config.postdata.length > 0;
  const method: 'GET' | 'POST' = hasPostData ? 'POST' : 'GET';

  const basicAuth =
    config.username || config.password
      ? { username: config.username ?? '', password: config.password ?? '' }
      : undefined;

  return {
    ...uptimeBase(detail, warnings),
    pingdomType: 'http',
    request: {
      url,
      method,
      headers: filteredHeaders,
      body: hasPostData ? config.postdata : undefined,
      basicAuth,
      skipSSL: verifyCertificate(detail) === false ? true : undefined,
      ipFamily: detail.ipv6 ? 'IPv6' : undefined,
    },
    assertions: {
      statusCode: 200,
      shouldContain: config.shouldcontain,
      shouldNotContain: config.shouldnotcontain,
      maxResponseTimeMs:
        typeof detail.responsetime_threshold === 'number' ? detail.responsetime_threshold : undefined,
    },
  };
}

function normalizeHttpCustom(detail: PingdomCheckDetail): NormalizedHttpCheck {
  const warnings: string[] = [];
  const config = detail.type.httpcustom!;
  const hostname = detail.hostname ?? '';
  const encrypted = config.encryption ?? (config.port === 443);
  const protocol = encrypted ? 'https' : 'http';
  const portInUrl = (encrypted && config.port === 443) || (!encrypted && config.port === 80);
  const path = config.url?.startsWith('/') ? config.url : `/${config.url ?? ''}`;
  const url = portInUrl
    ? `${protocol}://${hostname}${path}`
    : `${protocol}://${hostname}${config.port ? `:${config.port}` : ''}${path}`;

  if (config.additionalurls) {
    warnings.push(
      `pingdom 'httpcustom' additionalurls (${config.additionalurls}) is not migrated — Checkly ApiCheck has no multi-URL XML aggregation; the XML assertion step is dropped.`,
    );
  }

  const basicAuth =
    config.username || config.password
      ? { username: config.username ?? '', password: config.password ?? '' }
      : undefined;

  return {
    ...uptimeBase(detail, warnings),
    pingdomType: 'httpcustom',
    request: {
      url,
      method: 'GET',
      headers: [],
      basicAuth,
      skipSSL: verifyCertificate(detail) === false ? true : undefined,
      ipFamily: detail.ipv6 ? 'IPv6' : undefined,
    },
    assertions: {
      statusCode: 200,
      maxResponseTimeMs:
        typeof detail.responsetime_threshold === 'number' ? detail.responsetime_threshold : undefined,
    },
    additionalUrls: config.additionalurls,
  };
}

function normalizeTcp(detail: PingdomCheckDetail): NormalizedTcpCheck {
  const warnings: string[] = [];
  const config = detail.type.tcp!;
  if (config.stringtosend || config.stringtoexpect) {
    warnings.push(
      "pingdom TCP 'stringtosend' / 'stringtoexpect' are not supported by Checkly TcpMonitor — the migrated monitor only verifies the TCP handshake.",
    );
  }
  return {
    ...uptimeBase(detail, warnings),
    pingdomType: 'tcp',
    hostname: detail.hostname ?? '',
    port: config.port,
    ipFamily: detail.ipv6 ? 'IPv6' : undefined,
    stringToSend: config.stringtosend,
    stringToExpect: config.stringtoexpect,
  };
}

function normalizeDns(detail: PingdomCheckDetail): NormalizedDnsCheck {
  const config = detail.type.dns!;
  const warnings: string[] = [];
  if (detail.ipv6) {
    warnings.push('pingdom ipv6=true; Checkly DnsMonitor has no IP family option, the query runs over the default network.');
  }
  return {
    ...uptimeBase(detail, warnings),
    pingdomType: 'dns',
    query: detail.hostname ?? '',
    nameServer: config.nameserver,
    expectedIp: config.expectedip,
  };
}

function normalizeIcmp(detail: PingdomCheckDetail): NormalizedIcmpCheck {
  const warnings: string[] = [];
  const hostname = detail.hostname ?? '';
  if (!hostname) {
    warnings.push('pingdom ping check has no hostname; IcmpMonitor target will be empty and needs manual fix.');
  }
  return {
    ...uptimeBase(detail, warnings),
    pingdomType: 'ping',
    hostname,
    ipFamily: detail.ipv6 ? 'IPv6' : undefined,
  };
}

function normalizeUnsupported(
  detail: PingdomCheckDetail,
  pingdomType: 'udp' | 'smtp' | 'pop3' | 'imap',
): NormalizedUnsupportedCheck {
  const reasons: Record<string, string> = {
    udp: 'Checkly has no UDP monitor — this check cannot be migrated.',
    smtp: 'Checkly has no SMTP monitor — this check cannot be migrated.',
    pop3: 'Checkly has no POP3 monitor — this check cannot be migrated.',
    imap: 'Checkly has no IMAP monitor — this check cannot be migrated.',
  };
  return {
    ...uptimeBase(detail, [reasons[pingdomType]]),
    pingdomType,
    reason: reasons[pingdomType],
    rawType: (detail.type as unknown as Record<string, Record<string, unknown>>)[pingdomType],
  };
}

function normalizeUptimeCheckRaw(detail: PingdomCheckDetail): NormalizedUptimeCheck | null {
  if (!detail?.type || typeof detail.type !== 'object') return null;
  if (detail.type.http) return normalizeHttp(detail);
  if (detail.type.httpcustom) return normalizeHttpCustom(detail);
  if (detail.type.tcp) return normalizeTcp(detail);
  if (detail.type.dns) return normalizeDns(detail);
  if (detail.type.udp) return normalizeUnsupported(detail, 'udp');
  if (detail.type.ping) return normalizeIcmp(detail);
  if (detail.type.smtp) return normalizeUnsupported(detail, 'smtp');
  if (detail.type.pop3) return normalizeUnsupported(detail, 'pop3');
  if (detail.type.imap) return normalizeUnsupported(detail, 'imap');
  return null;
}

/** Stamp public/private classification onto a normalized check. Private checks
 * drop their public locations and run only from the suggested Private Location. */
function applyLocationClassification<T extends NormalizedUptimeCheck | NormalizedTransactionCheck>(
  check: T,
  target: string,
  extraTargets: Array<string | undefined> = [],
): T {
  const cls = classifyTargets([target, ...extraTargets]);
  check.target = target;
  check.locationType = cls.locationType;
  check.privateLocations = cls.privateLocations;
  if (cls.locationType === 'private') {
    check.privateReason = cls.privateReason;
    check.locations = [];
  }
  return check;
}

function normalizeUptimeCheck(detail: PingdomCheckDetail): NormalizedUptimeCheck | null {
  const n = normalizeUptimeCheckRaw(detail);
  if (!n) return null;
  switch (n.pingdomType) {
    case 'http':
    case 'httpcustom':
      return applyLocationClassification(n, (n as NormalizedHttpCheck).request.url);
    case 'tcp': {
      const t = n as NormalizedTcpCheck;
      return applyLocationClassification(n, `${t.hostname}:${t.port}`);
    }
    case 'dns': {
      const d = n as NormalizedDnsCheck;
      return applyLocationClassification(n, d.query, [d.nameServer]);
    }
    case 'ping': {
      const p = n as NormalizedIcmpCheck;
      return applyLocationClassification(n, p.hostname);
    }
    default:
      return applyLocationClassification(n, detail.hostname ?? '');
  }
}

function normalizeTransactionCheck(detail: PingdomTmsCheckDetail): NormalizedTransactionCheck {
  const rawTags = Array.isArray(detail.tags) ? detail.tags : [];
  const tags = rawTags
    .map((t) => (typeof t === 'string' ? t : t?.name))
    .filter((t): t is string => Boolean(t));
  const autoTags = rawTags
    .filter((t): t is { name: string; type?: string } => typeof t === 'object' && t?.type === 'a')
    .map((t) => t.name);
  const warnings: string[] = [];
  const frequencyMinutes = detail.interval ?? 10;
  if (detail.severity_level) tags.push(`severity:${String(detail.severity_level).toLowerCase()}`);
  return {
    pingdomId: String(detail.id),
    name: detail.name,
    pingdomType: 'tms',
    tags,
    autoTags,
    locations: mapTmsRegionToChecklyLocations(detail.region),
    originalLocations: detail.region ? [`region:${detail.region}`] : [],
    locationType: 'public',
    privateLocations: [],
    status: detail.status,
    frequencyMinutes,
    sendNotificationWhenDown: detail.send_notification_when_down,
    activated: detail.active !== false,
    warnings,
    alerting: normalizeAlerting(
      {
        sendNotificationWhenDown: detail.send_notification_when_down,
        frequencyMinutes,
        customMessage: detail.custom_message,
        severity: detail.severity_level,
        contactIds: detail.contact_ids,
        teamIds: detail.team_ids,
        integrationIds: detail.integration_ids,
      },
      warnings,
    ),
    tmsType: detail.type ?? 'script',
    steps: detail.steps ?? [],
    metadata: detail.metadata,
    severity: detail.severity_level,
  };
}

async function main() {
  const exportsDir = await getExportsDir();

  const uptimePath = `${exportsDir}/pingdom-uptime-export.json`;
  const tmsPath = `${exportsDir}/pingdom-transaction-export.json`;

  if (!existsSync(uptimePath) || !existsSync(tmsPath)) {
    console.error(
      `Missing export files. Run "npm run export" first.\n  expected: ${uptimePath}\n  expected: ${tmsPath}`,
    );
    process.exit(1);
  }

  const uptimeRaw = JSON.parse(await readFile(uptimePath, 'utf-8')) as UptimeExport;
  const tmsRaw = JSON.parse(await readFile(tmsPath, 'utf-8')) as TransactionExport;

  const uptimeNormalized: NormalizedUptimeCheck[] = [];
  for (const d of uptimeRaw.checks) {
    const n = normalizeUptimeCheck(d);
    if (!n) {
      console.warn(`  Warning: unknown pingdom check type for id ${d?.id ?? '?'}; skipping.`);
      continue;
    }
    uptimeNormalized.push(n);
  }

  const tmsNormalized: NormalizedTransactionCheck[] = tmsRaw.checks.map((d) => {
    const n = normalizeTransactionCheck(d);
    const urls = (n.steps ?? [])
      .map((st) => st.args?.url)
      .filter((u): u is string => typeof u === 'string' && u.length > 0);
    return applyLocationClassification(n, urls[0] ?? '', urls.slice(1));
  });

  // Resolve contacts/teams/integrations into shared Checkly channels (fills alerting.channelVars).
  const alertingPath = `${exportsDir}/pingdom-alerting-export.json`;
  const alertingExport = existsSync(alertingPath)
    ? (JSON.parse(await readFile(alertingPath, 'utf-8')) as AlertingExport)
    : null;
  const integrations = await loadIntegrationConfigs();
  const plan = buildAlertPlan(
    [
      ...uptimeNormalized.map((c) => ({
        key: `uptime:${c.pingdomId}`,
        kind: 'uptime' as const,
        pingdomId: c.pingdomId,
        name: c.name,
        tags: c.tags,
        locationType: c.locationType,
        alerting: c.alerting,
        warnings: c.warnings,
      })),
      ...tmsNormalized.map((c) => ({
        key: `tms:${c.pingdomId}`,
        kind: 'tms' as const,
        pingdomId: c.pingdomId,
        name: c.name,
        tags: c.tags,
        locationType: c.locationType,
        alerting: c.alerting,
        warnings: c.warnings,
      })),
    ],
    alertingExport,
    integrations.configs,
    integrations.file,
  );

  await mkdir(exportsDir, { recursive: true });
  await writeFile(`${exportsDir}/alert-plan.json`, JSON.stringify(plan, null, 2), 'utf-8');
  await writeFile(
    `${exportsDir}/pingdom-integrations.template.json`,
    JSON.stringify(renderIntegrationsTemplate(plan), null, 2),
    'utf-8',
  );
  const uptimeOut: NormalizedUptimeExport = {
    generatedAt: new Date().toISOString(),
    totalCount: uptimeNormalized.length,
    checks: uptimeNormalized,
  };
  const tmsOut: NormalizedTransactionExport = {
    generatedAt: new Date().toISOString(),
    totalCount: tmsNormalized.length,
    checks: tmsNormalized,
  };

  await writeFile(`${exportsDir}/normalized-uptime.json`, JSON.stringify(uptimeOut, null, 2), 'utf-8');
  await writeFile(`${exportsDir}/normalized-transaction.json`, JSON.stringify(tmsOut, null, 2), 'utf-8');

  const typeCounts: Record<string, number> = {};
  for (const c of uptimeNormalized) typeCounts[c.pingdomType] = (typeCounts[c.pingdomType] ?? 0) + 1;

  console.log(`Normalized ${uptimeNormalized.length} uptime checks:`);
  for (const [k, v] of Object.entries(typeCounts)) console.log(`  - ${k}: ${v}`);
  console.log(`Normalized ${tmsNormalized.length} transaction checks.`);
  console.log(
    `Alert plan: ${plan.channels.length} alert channel(s), ${plan.maintenanceWindows.length} maintenance window(s).`,
  );
  const pending = plan.integrations.filter((i) => i.status === 'needs-input');
  console.log(
    `Integrations: ${plan.integrations.length} used, ${plan.integrations.length - pending.length} configured, ${pending.length} need input` +
      (pending.length ? ` (fill in ${exportsDir}/pingdom-integrations.template.json)` : ''),
  );
  for (const w of plan.warnings) console.warn(`  Warning: ${w}`);
  const privateCount = [...uptimeNormalized, ...tmsNormalized].filter((c) => c.locationType === 'private').length;
  if (privateCount) {
    console.log(`${privateCount} check(s) target internal hosts and were routed to a private location.`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
