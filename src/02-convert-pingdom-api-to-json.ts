/**
 * Step 02 — normalize Pingdom API responses into typed, generator-friendly shapes.
 *
 * Reads:
 *   exports/pingdom-uptime-export.json
 *   exports/pingdom-transaction-export.json
 *
 * Writes:
 *   exports/normalized-uptime.json
 *   exports/normalized-transaction.json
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
import type {
  NormalizedDnsCheck,
  NormalizedHttpCheck,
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

function pingdomStatusToActivated(status?: string, pingdomActive?: boolean): boolean {
  if (typeof pingdomActive === 'boolean') return pingdomActive;
  if (!status) return true;
  // 'paused' → deactivated. Everything else (up/down/unknown) stays activated so
  // the migrated check can show the problem in Checkly. Step 07 can override this.
  return status !== 'paused';
}

function normalizeHttp(detail: PingdomCheckDetail): NormalizedHttpCheck | NormalizedUnsupportedCheck {
  const warnings: string[] = [];
  const tags = flattenPingdomTags(detail.tags);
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
    pingdomId: String(detail.id),
    name: detail.name,
    pingdomType: 'http',
    tags,
    locations: mapUptimeProbeFiltersToChecklyLocations(detail.probe_filters),
    originalLocations: detail.probe_filters ?? [],
    locationType: 'public',
    privateLocations: [],
    status: detail.status,
    frequencyMinutes: detail.resolution ?? 5,
    responseTimeThresholdMs:
      typeof detail.responsetime_threshold === 'number' ? detail.responsetime_threshold : undefined,
    sendNotificationWhenDown: detail.sendnotificationwhendown,
    activated: pingdomStatusToActivated(detail.status),
    warnings,
    request: {
      url,
      method,
      headers: filteredHeaders,
      body: hasPostData ? config.postdata : undefined,
      basicAuth,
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
  const tags = flattenPingdomTags(detail.tags);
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
    pingdomId: String(detail.id),
    name: detail.name,
    pingdomType: 'httpcustom',
    tags,
    locations: mapUptimeProbeFiltersToChecklyLocations(detail.probe_filters),
    originalLocations: detail.probe_filters ?? [],
    locationType: 'public',
    privateLocations: [],
    status: detail.status,
    frequencyMinutes: detail.resolution ?? 5,
    responseTimeThresholdMs:
      typeof detail.responsetime_threshold === 'number' ? detail.responsetime_threshold : undefined,
    sendNotificationWhenDown: detail.sendnotificationwhendown,
    activated: pingdomStatusToActivated(detail.status),
    warnings,
    request: { url, method: 'GET', headers: [], basicAuth },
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
    pingdomId: String(detail.id),
    name: detail.name,
    pingdomType: 'tcp',
    tags: flattenPingdomTags(detail.tags),
    locations: mapUptimeProbeFiltersToChecklyLocations(detail.probe_filters),
    originalLocations: detail.probe_filters ?? [],
    locationType: 'public',
    privateLocations: [],
    status: detail.status,
    frequencyMinutes: detail.resolution ?? 5,
    responseTimeThresholdMs:
      typeof detail.responsetime_threshold === 'number' ? detail.responsetime_threshold : undefined,
    sendNotificationWhenDown: detail.sendnotificationwhendown,
    activated: pingdomStatusToActivated(detail.status),
    warnings,
    hostname: detail.hostname ?? '',
    port: config.port,
    stringToSend: config.stringtosend,
    stringToExpect: config.stringtoexpect,
  };
}

function normalizeDns(detail: PingdomCheckDetail): NormalizedDnsCheck {
  const config = detail.type.dns!;
  return {
    pingdomId: String(detail.id),
    name: detail.name,
    pingdomType: 'dns',
    tags: flattenPingdomTags(detail.tags),
    locations: mapUptimeProbeFiltersToChecklyLocations(detail.probe_filters),
    originalLocations: detail.probe_filters ?? [],
    locationType: 'public',
    privateLocations: [],
    status: detail.status,
    frequencyMinutes: detail.resolution ?? 5,
    responseTimeThresholdMs:
      typeof detail.responsetime_threshold === 'number' ? detail.responsetime_threshold : undefined,
    sendNotificationWhenDown: detail.sendnotificationwhendown,
    activated: pingdomStatusToActivated(detail.status),
    warnings: [],
    query: detail.hostname ?? '',
    nameServer: config.nameserver,
    expectedIp: config.expectedip,
  };
}

function normalizeUnsupported(
  detail: PingdomCheckDetail,
  pingdomType: 'udp' | 'ping' | 'smtp' | 'pop3' | 'imap',
): NormalizedUnsupportedCheck {
  const reasons: Record<string, string> = {
    udp: 'Checkly has no UDP monitor — this check cannot be migrated.',
    ping: 'Not auto-migrated yet — recreate manually as a Checkly IcmpMonitor (ICMP monitors are supported by checkly >= 7.x).',
    smtp: 'Checkly has no SMTP monitor — this check cannot be migrated.',
    pop3: 'Checkly has no POP3 monitor — this check cannot be migrated.',
    imap: 'Checkly has no IMAP monitor — this check cannot be migrated.',
  };
  return {
    pingdomId: String(detail.id),
    name: detail.name,
    pingdomType,
    tags: flattenPingdomTags(detail.tags),
    locations: mapUptimeProbeFiltersToChecklyLocations(detail.probe_filters),
    originalLocations: detail.probe_filters ?? [],
    locationType: 'public',
    privateLocations: [],
    status: detail.status,
    frequencyMinutes: detail.resolution ?? 5,
    responseTimeThresholdMs:
      typeof detail.responsetime_threshold === 'number' ? detail.responsetime_threshold : undefined,
    sendNotificationWhenDown: detail.sendnotificationwhendown,
    activated: pingdomStatusToActivated(detail.status),
    warnings: [reasons[pingdomType]],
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
  if (detail.type.ping) return normalizeUnsupported(detail, 'ping');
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
    default:
      return applyLocationClassification(n, detail.hostname ?? '');
  }
}

function normalizeTransactionCheck(detail: PingdomTmsCheckDetail): NormalizedTransactionCheck {
  const tags = Array.isArray(detail.tags)
    ? (detail.tags as unknown as Array<string | { name: string }>).map((t) =>
        typeof t === 'string' ? t : t?.name,
      ).filter((t): t is string => Boolean(t))
    : [];
  return {
    pingdomId: String(detail.id),
    name: detail.name,
    pingdomType: 'tms',
    tags,
    locations: mapTmsRegionToChecklyLocations(detail.region),
    originalLocations: detail.region ? [`region:${detail.region}`] : [],
    locationType: 'public',
    privateLocations: [],
    status: detail.status,
    frequencyMinutes: detail.interval ?? 10,
    sendNotificationWhenDown: detail.send_notification_when_down,
    activated: detail.active !== false,
    warnings: [],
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

  await mkdir(exportsDir, { recursive: true });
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
  const privateCount = [...uptimeNormalized, ...tmsNormalized].filter((c) => c.locationType === 'private').length;
  if (privateCount) {
    console.log(`${privateCount} check(s) target internal hosts and were routed to a private location.`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
