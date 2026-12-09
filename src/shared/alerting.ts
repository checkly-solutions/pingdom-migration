/**
 * Pingdom alerting → Checkly alert channels, escalation, reminders and maintenance windows.
 *
 * Channel model: one Checkly channel per unique Pingdom notification target
 * (email address, SMS number, integration ID). Every check that alerted that
 * target in Pingdom subscribes to the same channel, so 15 checks sharing
 * 3 contacts become 15 checks subscribed to the same 3 channels.
 *
 * Checkly sets `sendRecovery` and `sslExpiry` per channel, while Pingdom sets
 * `notifywhenbackup` and `ssl_down_days_before` per check. When checks that share
 * a target disagree on those, the target is split into one channel per variant.
 *
 * Integrations: Pingdom's API returns only integration IDs. When an optional mapping
 * file says what an ID is (Slack, PagerDuty, Opsgenie, MS Teams, webhook) a real
 * channel is generated; otherwise a placeholder webhook keeps the check ↔ integration
 * link and the report lists what is still needed.
 */

import { sanitizeIdentifier } from './utils.ts';
import type {
  AlertChannelSpec,
  AlertingExport,
  IntegrationConfig,
  IntegrationStatus,
  AlertPlan,
  MaintenanceWindowSpec,
  NormalizedAlerting,
  PingdomContact,
  PingdomTeam,
} from './types.ts';

/* ------------------------------------------------------------------ settings */

const REMINDER_INTERVALS = [1, 2, 3, 4, 5, 10, 15, 30];
/** Checkly's "unlimited" reminder amount; Pingdom repeats until the check recovers. */
const UNLIMITED_REMINDERS = 100000;

function toIdList(v: unknown): number[] {
  if (!Array.isArray(v)) return [];
  return v
    .map((x) => (typeof x === 'object' && x !== null ? (x as { id?: unknown }).id : x))
    .map((x) => Number(x))
    .filter((n) => Number.isFinite(n));
}

function snapReminderInterval(minutes: number): number {
  let best = REMINDER_INTERVALS[0];
  for (const i of REMINDER_INTERVALS) {
    if (Math.abs(i - minutes) < Math.abs(best - minutes)) best = i;
  }
  return best;
}

export interface RawAlertingInput {
  sendNotificationWhenDown?: number;
  notifyAgainEvery?: number;
  frequencyMinutes: number;
  notifyWhenBackUp?: boolean;
  sslDownDaysBefore?: number;
  customMessage?: string;
  severity?: string;
  contactIds?: unknown;
  teamIds?: unknown;
  integrationIds?: unknown;
}

/** Build the per-check alert settings, pushing a warning for anything adjusted. */
export function normalizeAlerting(input: RawAlertingInput, warnings: string[]): NormalizedAlerting {
  const sendDown = input.sendNotificationWhenDown;
  const failedRunThreshold = Math.max(1, Math.min(5, sendDown ?? 1));
  if (typeof sendDown === 'number' && sendDown > 5) {
    warnings.push(
      `pingdom sendnotificationwhendown=${sendDown}; Checkly failedRunThreshold maxes out at 5, so alerts fire after 5 consecutive failures.`,
    );
  }

  let reminders: NormalizedAlerting['reminders'];
  const again = input.notifyAgainEvery ?? 0;
  if (again > 0) {
    const minutes = again * (input.frequencyMinutes || 5);
    const interval = snapReminderInterval(minutes);
    reminders = { amount: UNLIMITED_REMINDERS, interval };
    if (interval !== minutes) {
      warnings.push(
        `pingdom notifyagainevery=${again} results (~${minutes} min); Checkly reminders run every ${interval} min (allowed: ${REMINDER_INTERVALS.join(', ')}).`,
      );
    }
  }

  let sslExpiryDays: number | undefined;
  if (typeof input.sslDownDaysBefore === 'number' && input.sslDownDaysBefore > 0) {
    sslExpiryDays = Math.max(1, Math.min(30, input.sslDownDaysBefore));
    if (sslExpiryDays !== input.sslDownDaysBefore) {
      warnings.push(
        `pingdom ssl_down_days_before=${input.sslDownDaysBefore}; Checkly SSL expiry alerts allow 1-30 days, using ${sslExpiryDays}.`,
      );
    }
  }

  return {
    failedRunThreshold,
    sendNotificationWhenDown: sendDown,
    reminders,
    notifyAgainEvery: again || undefined,
    notifyWhenBackUp: input.notifyWhenBackUp !== false,
    sslExpiryDays,
    customMessage: input.customMessage || undefined,
    severity: String(input.severity ?? 'high').toLowerCase() === 'low' ? 'low' : 'high',
    contactIds: toIdList(input.contactIds),
    teamIds: toIdList(input.teamIds),
    integrationIds: toIdList(input.integrationIds),
    channelVars: [],
  };
}

/* ------------------------------------------------------------------ channel plan */

interface PlanCheck {
  key: string; // uptime:<id> | tms:<id>
  pingdomId: string;
  kind: 'uptime' | 'tms';
  name: string;
  tags: string[];
  locationType: 'public' | 'private';
  alerting: NormalizedAlerting;
  warnings: string[];
}

interface Target {
  kind: 'email' | 'sms' | 'integration';
  address?: string;
  phoneNumber?: string;
  integrationId?: number;
  source: string;
}

function targetBaseKey(t: Target): string {
  if (t.kind === 'email') return `email:${t.address!.toLowerCase()}`;
  if (t.kind === 'sms') return `sms:${t.phoneNumber}`;
  return `integration:${t.integrationId}`;
}

function targetsForContact(
  contact: PingdomContact,
  severity: 'high' | 'low',
  source: string,
  warnings: Set<string>,
): Target[] {
  const out: Target[] = [];
  const nt = contact.notification_targets ?? {};
  // A Pingdom check of severity X notifies only targets configured for severity X.
  const matches = (s?: string) => !s || s.toLowerCase() === severity;
  for (const e of nt.email ?? []) {
    if (e.address && matches(e.severity)) out.push({ kind: 'email', address: e.address, source });
  }
  for (const s of nt.sms ?? []) {
    if (!s.number || !matches(s.severity)) continue;
    const digits = `${s.country_code ?? ''}${s.number}`.replace(/[^0-9]/g, '');
    out.push({ kind: 'sms', phoneNumber: `+${digits}`, source });
  }
  const push = [...(nt.apns ?? []), ...(nt.agcm ?? [])].filter((p) => matches(p.severity));
  if (push.length) {
    warnings.add(
      `contact "${contact.name}" (${contact.id}) has mobile push targets; Checkly has no push channel, so those are not migrated.`,
    );
  }
  return out;
}

function slugForVar(s: string): string {
  return sanitizeIdentifier(s.toLowerCase()).slice(0, 60);
}

/* ------------------------------------------------------------------ integrations */

/** Required fields per integration type (beyond `type`). */
export const INTEGRATION_REQUIRED: Record<string, string[]> = {
  slack: ['url'],
  pagerduty: ['serviceKey'],
  opsgenie: ['apiKey', 'region', 'priority'],
  msteams: ['url'],
  webhook: ['url'],
};

/** Example entry per type, used in the template file and the report. */
export const INTEGRATION_EXAMPLES: Record<string, IntegrationConfig> = {
  slack: { type: 'slack', name: 'Ops Slack', url: 'https://hooks.slack.com/services/...', channel: '#alerts' },
  pagerduty: { type: 'pagerduty', name: 'PagerDuty prod', serviceKey: '<integration key>', account: '<account>', serviceName: '<service>' },
  opsgenie: { type: 'opsgenie', name: 'Opsgenie', apiKey: '<api key>', region: 'US', priority: 'P2' },
  msteams: { type: 'msteams', name: 'Teams', url: 'https://<tenant>.webhook.office.com/...' },
  webhook: { type: 'webhook', name: 'Custom hook', url: 'https://example.com/hook', method: 'POST', headers: { Authorization: 'Bearer ...' } },
};

/** Missing required fields for a config; ['type'] when the type is unknown or unset. */
export function integrationMissing(cfg: IntegrationConfig | undefined): string[] {
  const type = String(cfg?.type ?? '').toLowerCase();
  const required = INTEGRATION_REQUIRED[type];
  if (!required) return ['type'];
  const missing = required.filter((f) => {
    const v = (cfg as Record<string, unknown>)[f];
    return typeof v !== 'string' || !v.trim() || /^<.*>$/.test(v.trim()) || v.includes('...');
  });
  if (type === 'opsgenie') {
    if (cfg?.region && !['EU', 'US'].includes(String(cfg.region).toUpperCase())) missing.push('region (EU|US)');
    if (cfg?.priority && !/^P[1-5]$/i.test(String(cfg.priority))) missing.push('priority (P1-P5)');
  }
  return missing;
}

/**
 * Resolve every check's Pingdom contacts, teams and integrations into a deduplicated
 * set of Checkly channels and write the channel variable names back onto each check.
 */
export function buildAlertPlan(
  checks: PlanCheck[],
  alertingExport: AlertingExport | null,
  integrationConfigs: Record<string, IntegrationConfig> = {},
  integrationsFile?: string,
): AlertPlan {
  const globalWarnings = new Set<string>();
  const contacts = new Map<number, PingdomContact>();
  const teams = new Map<number, PingdomTeam>();
  for (const c of alertingExport?.contacts ?? []) contacts.set(c.id, c);
  for (const t of alertingExport?.teams ?? []) teams.set(t.id, t);

  // Team membership from both sides: team.members and contact.teams.
  const teamMembers = new Map<number, Set<number>>();
  for (const t of teams.values()) {
    teamMembers.set(t.id, new Set(toIdList(t.members)));
  }
  for (const c of contacts.values()) {
    for (const tid of toIdList(c.teams)) {
      if (!teamMembers.has(tid)) teamMembers.set(tid, new Set());
      teamMembers.get(tid)!.add(c.id);
    }
  }

  if (!alertingExport) {
    globalWarnings.add(
      'exports/pingdom-alerting-export.json not found; contacts and teams were not resolved. Re-run "npm run export".',
    );
  }

  // variant key -> { target, sendRecovery, ssl, checks, sources }
  interface Variant {
    base: string;
    target: Target;
    sendRecovery: boolean;
    ssl?: number;
    checks: Set<string>;
    sources: Set<string>;
  }
  const variants = new Map<string, Variant>();
  const checkVariantKeys = new Map<string, string[]>();

  for (const check of checks) {
    const a = check.alerting;
    const targets: Target[] = [];

    const contactIds = new Set(a.contactIds);
    for (const tid of a.teamIds) {
      const members = teamMembers.get(tid);
      const teamName = teams.get(tid)?.name ?? `team ${tid}`;
      if (!members) {
        if (alertingExport) check.warnings.push(`pingdom team ${tid} not found in /alerting/teams; its members are not subscribed.`);
        continue;
      }
      for (const m of members) {
        const contact = contacts.get(m);
        if (!contact) continue;
        if (contact.paused) {
          check.warnings.push(`pingdom contact "${contact.name}" (team ${teamName}) is paused in Pingdom and was not subscribed.`);
          continue;
        }
        targets.push(...targetsForContact(contact, a.severity, `team:${teamName}/${contact.name}`, globalWarnings));
      }
    }
    for (const cid of contactIds) {
      const contact = contacts.get(cid);
      if (!contact) {
        if (alertingExport) check.warnings.push(`pingdom contact ${cid} not found in /alerting/contacts; not subscribed.`);
        continue;
      }
      if (contact.paused) {
        check.warnings.push(`pingdom contact "${contact.name}" is paused in Pingdom and was not subscribed.`);
        continue;
      }
      targets.push(...targetsForContact(contact, a.severity, `contact:${contact.name}`, globalWarnings));
    }
    for (const iid of a.integrationIds) {
      targets.push({ kind: 'integration', integrationId: iid, source: `integration:${iid}` });
    }

    if ((contactIds.size || a.teamIds.length) && !targets.some((t) => t.kind !== 'integration')) {
      check.warnings.push(
        `pingdom contacts/teams resolved to no ${a.severity}-severity email or SMS targets; check has no contact alert channels.`,
      );
    }

    const keys: string[] = [];
    for (const t of targets) {
      const base = targetBaseKey(t);
      // SSL expiry only matters for channels of checks that monitor a certificate.
      const key = `${base}|r${a.notifyWhenBackUp ? 1 : 0}|s${a.sslExpiryDays ?? 0}`;
      let v = variants.get(key);
      if (!v) {
        v = { base, target: t, sendRecovery: a.notifyWhenBackUp, ssl: a.sslExpiryDays, checks: new Set(), sources: new Set() };
        variants.set(key, v);
      }
      v.checks.add(check.key);
      v.sources.add(t.source);
      if (!keys.includes(key)) keys.push(key);
    }
    checkVariantKeys.set(check.key, keys);
  }

  // Name variants; suffix only when a target has more than one variant.
  const variantsPerBase = new Map<string, Variant[]>();
  for (const v of variants.values()) {
    const list = variantsPerBase.get(v.base) ?? [];
    list.push(v);
    variantsPerBase.set(v.base, list);
  }
  const varNameByKey = new Map<string, string>();
  const channels: AlertChannelSpec[] = [];
  const usedNames = new Set<string>();
  for (const [key, v] of [...variants.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const t = v.target;
    let name =
      t.kind === 'email'
        ? `email_${slugForVar(t.address!)}`
        : t.kind === 'sms'
          ? `sms_${slugForVar(t.phoneNumber!)}`
          : `integration_${t.integrationId}`;
    const siblings = variantsPerBase.get(v.base)!;
    if (siblings.length > 1) {
      if (new Set(siblings.map((s) => s.sendRecovery)).size > 1) name += v.sendRecovery ? '_recovery' : '_norecovery';
      if (new Set(siblings.map((s) => s.ssl ?? 0)).size > 1) name += v.ssl ? `_ssl${v.ssl}d` : '_nossl';
    }
    let unique = name;
    let n = 2;
    while (usedNames.has(unique)) unique = `${name}_${n++}`;
    usedNames.add(unique);
    varNameByKey.set(key, unique);
    const integration = t.kind === 'integration' ? integrationConfigs[String(t.integrationId)] : undefined;
    channels.push({
      varName: unique,
      logicalId: `pingdom-${unique.replace(/_/g, '-')}`,
      kind: t.kind,
      address: t.address,
      phoneNumber: t.phoneNumber,
      integrationId: t.integrationId,
      integration,
      sendRecovery: v.sendRecovery,
      sslExpiry: Boolean(v.ssl),
      sslExpiryThreshold: v.ssl,
      sources: [...v.sources].sort(),
      checks: [...v.checks].sort(),
      placeholder: t.kind === 'integration' && integrationMissing(integration).length > 0,
    });
  }

  for (const check of checks) {
    check.alerting.channelVars = (checkVariantKeys.get(check.key) ?? []).map((k) => varNameByKey.get(k)!);
  }

  // Per-integration status: every ID any migrated check used, configured or not.
  const checkLabel = new Map(checks.map((c) => [c.key, `${c.key} ${c.name}`]));
  const integrationIds = [...new Set(checks.flatMap((c) => c.alerting.integrationIds))].sort((a, b) => a - b);
  const integrations: IntegrationStatus[] = integrationIds.map((id) => {
    const config = integrationConfigs[String(id)] ?? {};
    const missing = integrationMissing(config);
    const own = channels.filter((c) => c.kind === 'integration' && c.integrationId === id);
    return {
      integrationId: id,
      config,
      status: missing.length ? 'needs-input' : 'configured',
      missing,
      usedBy: [...new Set(own.flatMap((c) => c.checks))].sort().map((k) => checkLabel.get(k) ?? k),
      channelVars: own.map((c) => c.varName),
    };
  });
  for (const key of Object.keys(integrationConfigs)) {
    if (!integrationIds.includes(Number(key))) {
      globalWarnings.add(`integrations file lists integration ${key}, but no migrated check uses it; ignored.`);
    }
  }

  const maintenanceWindows = buildMaintenanceWindows(checks, alertingExport, globalWarnings);

  return {
    generatedAt: new Date().toISOString(),
    alertingExportFound: Boolean(alertingExport),
    channels,
    integrations,
    integrationsFile,
    maintenanceWindows,
    warnings: [...globalWarnings],
  };
}

/* ------------------------------------------------------------------ maintenance */

const REPEAT_UNITS: Record<string, 'DAY' | 'WEEK' | 'MONTH'> = { day: 'DAY', week: 'WEEK', month: 'MONTH' };

function buildMaintenanceWindows(
  checks: PlanCheck[],
  alertingExport: AlertingExport | null,
  warnings: Set<string>,
): MaintenanceWindowSpec[] {
  const out: MaintenanceWindowSpec[] = [];
  const now = Date.now() / 1000;
  const byKey = new Map(checks.map((c) => [c.key, c]));

  for (const w of alertingExport?.maintenance ?? []) {
    const unit = REPEAT_UNITS[String(w.recurrencetype ?? 'none').toLowerCase()];
    const lastEnd = unit ? (w.effectiveto || Infinity) : w.to;
    if (lastEnd < now) continue; // window is over

    const members = [
      ...toIdList(w.checks?.uptime).map((id) => byKey.get(`uptime:${id}`)),
      ...toIdList(w.checks?.tms).map((id) => byKey.get(`tms:${id}`)),
    ].filter((c): c is PlanCheck => Boolean(c));
    if (!members.length) continue;

    for (const lt of ['public', 'private'] as const) {
      const scoped = members.filter((c) => c.locationType === lt);
      if (!scoped.length) continue;
      const spec: MaintenanceWindowSpec = {
        logicalId: `pingdom-maintenance-${w.id}-${lt}`,
        name: (w.description || `Pingdom maintenance ${w.id}`).slice(0, 200),
        locationType: lt,
        tags: [...new Set(scoped.map((c) => maintenanceTag(c)))].sort(),
        startsAt: new Date(w.from * 1000).toISOString(),
        endsAt: new Date(w.to * 1000).toISOString(),
        pingdomId: w.id,
      };
      if (unit) {
        spec.repeatUnit = unit;
        spec.repeatInterval = Math.max(1, w.repeatevery || 1);
        if (w.effectiveto) spec.repeatEndsAt = new Date(w.effectiveto * 1000).toISOString();
      }
      out.push(spec);
    }
    if (String(w.recurrencetype ?? 'none').toLowerCase() !== 'none' && !unit) {
      warnings.add(`pingdom maintenance ${w.id} has unknown recurrence "${w.recurrencetype}"; migrated as a one-off window.`);
    }
  }
  return out;
}

/** Unique per-check tag that maintenance windows target. */
export function maintenanceTag(c: { kind?: 'uptime' | 'tms'; pingdomType?: string; pingdomId: string }): string {
  const kind = c.kind ?? (c.pingdomType === 'tms' ? 'tms' : 'uptime');
  return `pingdom_${kind}_id:${c.pingdomId}`;
}

/* ------------------------------------------------------------------ code generation */

/**
 * Retry strategy. Kept separate from alerting: Pingdom re-tests a failing check from
 * another probe before marking it down, which maps to one retry from a different region.
 * Alert timing (failedRunThreshold) and reminders are set by alertEscalationPolicy.
 */
export const PINGDOM_RETRY_STRATEGY = `RetryStrategyBuilder.singleRetry({
    baseBackoffSeconds: 30,
    sameRegion: false,
  })`;

/** Import line for the channels a check subscribes to (path relative to __checks__/<type>/<lt>/). */
export function alertChannelImport(alerting: NormalizedAlerting): string {
  if (!alerting.channelVars.length) return '';
  return `import { ${alerting.channelVars.join(', ')} } from "../../../default_resources/alertChannels";`;
}

/** retryStrategy / alertEscalationPolicy / alertChannels lines (2-space indent). */
export function alertingLines(alerting: NormalizedAlerting): string {
  const reminders = alerting.reminders
    ? `, {\n    amount: ${alerting.reminders.amount},\n    interval: ${alerting.reminders.interval},\n  }`
    : '';
  const lines = [
    `  retryStrategy: ${PINGDOM_RETRY_STRATEGY},`,
    `  alertEscalationPolicy: AlertEscalationBuilder.runBasedEscalation(${alerting.failedRunThreshold}${reminders}),`,
    `  alertChannels: [${alerting.channelVars.join(', ')}],`,
  ];
  return lines.join('\n');
}

/** Comment block describing the Pingdom alerting source of a check. */
export function alertingComment(alerting: NormalizedAlerting): string {
  const parts: string[] = [];
  const src: string[] = [];
  if (alerting.contactIds.length) src.push(`contacts ${alerting.contactIds.join(', ')}`);
  if (alerting.teamIds.length) src.push(`teams ${alerting.teamIds.join(', ')}`);
  if (alerting.integrationIds.length) src.push(`integrations ${alerting.integrationIds.join(', ')}`);
  parts.push(`// Pingdom alerting: ${src.length ? src.join('; ') : 'no contacts, teams or integrations'} (severity ${alerting.severity})`);
  if (alerting.customMessage) {
    parts.push(`// Pingdom custom alert message (no Checkly equivalent): ${alerting.customMessage.replace(/\r?\n/g, ' ')}`);
  }
  return parts.join('\n');
}

/* ------------------------------------------------------------------ default_resources files */

function q(s: string): string {
  return JSON.stringify(s);
}

export function renderAlertChannelsTs(plan: AlertPlan | null): string {
  const channels = plan?.channels ?? [];
  const ctor = (c: AlertChannelSpec): string => {
    if (c.kind === 'email') return 'EmailAlertChannel';
    if (c.kind === 'sms') return 'SmsAlertChannel';
    if (c.placeholder) return 'WebhookAlertChannel';
    return INTEGRATION_CTORS[String(c.integration?.type).toLowerCase()] ?? 'WebhookAlertChannel';
  };
  const imports = [...new Set(channels.map(ctor))].sort();

  const L: string[] = [];
  L.push('/**');
  L.push(' * Alert channels generated from Pingdom contacts, teams and integrations.');
  L.push(' * One channel per unique Pingdom notification target; checks import the ones they');
  L.push(' * alerted in Pingdom. See exports/alert-plan.json for the full mapping.');
  L.push(' *');
  L.push(' * Pingdom integrations (integration_<id>) are generated from the integrations mapping');
  L.push(' * file when it describes them. The ones marked TODO are placeholders: the Pingdom API');
  L.push(' * returns only the integration ID. Fill in exports/pingdom-integrations.template.json');
  L.push(' * (see migration-report.md → Integrations) and re-run, or edit them here before deploying.');
  L.push(' */');
  if (imports.length) L.push(`import { ${imports.join(', ')} } from "checkly/constructs";`);
  L.push('');

  for (const c of channels) {
    L.push(`// From: ${c.sources.join(', ')}`);
    L.push(`// Used by ${c.checks.length} check(s): ${c.checks.join(', ')}`);
    const common = [
      `  sendFailure: true,`,
      `  sendRecovery: ${c.sendRecovery},`,
      `  sendDegraded: false,`,
      `  sslExpiry: ${c.sslExpiry},`,
      ...(c.sslExpiry ? [`  sslExpiryThreshold: ${c.sslExpiryThreshold},`] : []),
    ];
    if (c.kind === 'email') {
      L.push(`export const ${c.varName} = new EmailAlertChannel(${q(c.logicalId)}, {`);
      L.push(`  address: ${q(c.address!)},`);
    } else if (c.kind === 'sms') {
      L.push(`export const ${c.varName} = new SmsAlertChannel(${q(c.logicalId)}, {`);
      L.push(`  phoneNumber: ${q(c.phoneNumber!)},`);
    } else {
      L.push(...integrationLines(c, ctor(c)));
    }
    L.push(...common);
    L.push('});');
    L.push('');
  }

  L.push(`export const allAlertChannels = [${channels.map((c) => c.varName).join(', ')}];`);
  L.push('');
  return L.join('\n');
}

const INTEGRATION_CTORS: Record<string, string> = {
  slack: 'SlackAlertChannel',
  pagerduty: 'PagerdutyAlertChannel',
  opsgenie: 'OpsgenieAlertChannel',
  msteams: 'MSTeamsAlertChannel',
  webhook: 'WebhookAlertChannel',
};

/** Opening lines (`export const x = new Ctor(id, {` + type-specific props) for an integration channel. */
function integrationLines(c: AlertChannelSpec, ctorName: string): string[] {
  const cfg = c.integration ?? {};
  const label = cfg.name ? `${cfg.name} (Pingdom integration ${c.integrationId})` : `Pingdom integration ${c.integrationId}`;
  const L: string[] = [];
  if (c.placeholder) {
    const missing = integrationMissing(cfg);
    const known = cfg.type ? `type "${cfg.type}"` : 'unknown type';
    L.push(`// TODO: Pingdom integration ${c.integrationId} (${known}${cfg.name ? `, "${cfg.name}"` : ''}); missing: ${missing.join(', ')}.`);
    L.push('// Placeholder webhook so the check subscriptions are kept. Replace before deploying.');
    if (cfg.notes) L.push(`// Notes: ${cfg.notes}`);
    L.push(`export const ${c.varName} = new WebhookAlertChannel(${q(c.logicalId)}, {`);
    L.push(`  name: ${q(`${label} (TODO)`)},`);
    L.push(`  url: ${q(`https://example.com/TODO-pingdom-integration-${c.integrationId}`)},`);
    L.push(`  method: "POST",`);
    return L;
  }
  if (cfg.notes) L.push(`// Notes: ${cfg.notes}`);
  L.push(`export const ${c.varName} = new ${ctorName}(${q(c.logicalId)}, {`);
  switch (ctorName) {
    case 'SlackAlertChannel':
      L.push(`  url: ${q(cfg.url!)},`);
      if (cfg.channel) L.push(`  channel: ${q(cfg.channel)},`);
      break;
    case 'PagerdutyAlertChannel':
      L.push(`  serviceKey: ${q(cfg.serviceKey!)},`);
      if (cfg.account) L.push(`  account: ${q(cfg.account)},`);
      if (cfg.serviceName) L.push(`  serviceName: ${q(cfg.serviceName)},`);
      break;
    case 'OpsgenieAlertChannel':
      L.push(`  name: ${q(label)},`);
      L.push(`  apiKey: ${q(cfg.apiKey!)},`);
      L.push(`  region: ${q(String(cfg.region).toUpperCase())},`);
      L.push(`  priority: ${q(String(cfg.priority).toUpperCase())},`);
      break;
    case 'MSTeamsAlertChannel':
      L.push(`  name: ${q(label)},`);
      L.push(`  url: ${q(cfg.url!)},`);
      break;
    default:
      L.push(`  name: ${q(label)},`);
      L.push(`  url: ${q(cfg.url!)},`);
      L.push(`  method: ${q(String(cfg.method || 'POST').toUpperCase())},`);
      if (cfg.headers && Object.keys(cfg.headers).length) {
        L.push(`  headers: ${JSON.stringify(Object.entries(cfg.headers).map(([key, value]) => ({ key, value })))},`);
      }
  }
  return L;
}

/** exports/pingdom-integrations.template.json: every integration ID with what is known so far. */
export function renderIntegrationsTemplate(plan: AlertPlan): Record<string, unknown> {
  const out: Record<string, unknown> = {
    _instructions:
      'Fill in each integration (type + required fields), save as pingdom-integrations.json in the migrator folder (or point PINGDOM_INTEGRATIONS_FILE at it), then re-run: npm run convert:api && npm run add:defaults && npm run generate:report. Keys starting with _ are ignored.',
    _requiredFields: INTEGRATION_REQUIRED,
    _examples: INTEGRATION_EXAMPLES,
  };
  for (const i of plan.integrations) {
    out[String(i.integrationId)] = {
      type: i.config.type ?? '',
      name: i.config.name ?? '',
      ...Object.fromEntries(Object.entries(i.config).filter(([k]) => k !== 'type' && k !== 'name')),
      _status: i.status,
      _missing: i.missing,
      _usedBy: i.usedBy,
    };
  }
  return out;
}

export function renderMaintenanceWindowsTs(windows: MaintenanceWindowSpec[]): string {
  const L: string[] = [];
  L.push('/**');
  L.push(' * Maintenance windows migrated from Pingdom (GET /maintenance).');
  L.push(' * Each window targets its checks by their pingdom_<uptime|tms>_id:<id> tag.');
  L.push(' */');
  L.push('import { MaintenanceWindow } from "checkly/constructs";');
  L.push('');
  for (const w of windows) {
    L.push(`new MaintenanceWindow(${q(w.logicalId)}, {`);
    L.push(`  name: ${q(w.name)},`);
    L.push(`  tags: ${JSON.stringify(w.tags)},`);
    L.push(`  startsAt: new Date(${q(w.startsAt)}),`);
    L.push(`  endsAt: new Date(${q(w.endsAt)}),`);
    if (w.repeatUnit) {
      L.push(`  repeatUnit: ${q(w.repeatUnit)},`);
      L.push(`  repeatInterval: ${w.repeatInterval},`);
      if (w.repeatEndsAt) L.push(`  repeatEndsAt: new Date(${q(w.repeatEndsAt)}),`);
    }
    L.push('});');
    L.push('');
  }
  if (!windows.length) L.push('export {};');
  return L.join('\n');
}
