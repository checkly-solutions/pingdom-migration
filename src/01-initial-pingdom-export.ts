/**
 * Step 01 — export everything from Pingdom.
 *
 * Writes three JSON files under <output>/exports/:
 *   - pingdom-uptime-export.json      (all /checks with full per-check detail)
 *   - pingdom-transaction-export.json (all /tms/check with full per-check detail)
 *   - pingdom-alerting-export.json    (/alerting/contacts, /alerting/teams, /maintenance)
 *
 * Reads optional filters from env:
 *   PINGDOM_TAGS_TO_MIGRATE   OR-filter by Pingdom tag names (case-insensitive)
 *   PINGDOM_CHECK_IDS         inline list or path to file (one per line).
 *                             Prefix with `uptime:` / `tms:` to scope, bare = uptime.
 *   PINGDOM_CHECKS_FILE       path to a saved GET /checks response, e.g. from
 *                               curl -sH "Authorization: Bearer $PINGDOM_API_TOKEN" \
 *                                 "https://api.pingdom.com/api/3.1/checks?include_tags=true" > pingdom-checks.json
 *                             Used as the uptime check index instead of calling /checks.
 *                             Per-check detail (/checks/{id}) is still fetched, because the
 *                             list endpoint omits headers, assertions, auth and probe filters.
 */

import 'dotenv/config';
import { mkdir, writeFile, readFile } from 'fs/promises';
import { existsSync } from 'fs';
import { clientFromEnv } from './shared/pingdom-client.ts';
import { getExportsDir } from './shared/output-config.ts';
import { auditChecklyTypes, logAuditResult } from './shared/checkly-types-check.ts';
import type {
  AlertingExport,
  PingdomContact,
  PingdomMaintenanceWindow,
  PingdomTeam,
  PingdomCheckDetail,
  PingdomCheckListItem,
  PingdomTmsCheckDetail,
  PingdomTmsCheckListItem,
  UptimeExport,
  TransactionExport,
} from './shared/types.ts';

interface IdFilter {
  uptime: Set<number>;
  tms: Set<number>;
  requested: boolean;
}

async function parseIdFilter(): Promise<IdFilter> {
  const raw = process.env.PINGDOM_CHECK_IDS?.trim();
  const out: IdFilter = { uptime: new Set(), tms: new Set(), requested: false };
  if (!raw) return out;
  out.requested = true;

  let tokens: string[] = [];
  if (existsSync(raw)) {
    const file = await readFile(raw, 'utf-8');
    tokens = file.split(/\r?\n/);
  } else {
    tokens = raw.split(/[,\s]+/);
  }
  for (const rawToken of tokens) {
    const token = rawToken.trim();
    if (!token) continue;
    let scope: 'uptime' | 'tms' = 'uptime';
    let id = token;
    if (token.includes(':')) {
      const [prefix, rest] = token.split(':', 2);
      if (prefix === 'uptime' || prefix === 'tms') {
        scope = prefix;
        id = rest;
      }
    }
    const n = parseInt(id, 10);
    if (!Number.isFinite(n)) {
      console.warn(`  Warning: ignoring non-numeric check id token "${token}"`);
      continue;
    }
    out[scope].add(n);
  }
  return out;
}

function parseTagFilter(): Set<string> {
  const raw = process.env.PINGDOM_TAGS_TO_MIGRATE?.trim();
  const tags = new Set<string>();
  if (!raw) return tags;
  for (const t of raw.split(',')) {
    const normalized = t.trim().toLowerCase();
    if (normalized) tags.add(normalized);
  }
  return tags;
}

function tagListMatches(tagNames: string[], filter: Set<string>): boolean {
  if (filter.size === 0) return true;
  for (const t of tagNames) {
    if (filter.has(t.toLowerCase())) return true;
  }
  return false;
}

async function exportUptime(idFilter: IdFilter, tagFilter: Set<string>): Promise<UptimeExport> {
  const client = clientFromEnv();
  const checksFile = process.env.PINGDOM_CHECKS_FILE?.trim();
  let index: PingdomCheckListItem[];
  if (checksFile) {
    if (!existsSync(checksFile)) {
      console.error(`PINGDOM_CHECKS_FILE not found: ${checksFile}`);
      process.exit(1);
    }
    console.log(`Reading Pingdom uptime check index from ${checksFile}...`);
    const parsed = JSON.parse(await readFile(checksFile, 'utf-8')) as
      | { checks?: PingdomCheckListItem[]; error?: { errormessage?: string } }
      | PingdomCheckListItem[];
    if (!Array.isArray(parsed) && parsed.error) {
      console.error(`PINGDOM_CHECKS_FILE contains an API error: ${parsed.error.errormessage ?? JSON.stringify(parsed.error)}`);
      process.exit(1);
    }
    index = Array.isArray(parsed) ? parsed : (parsed.checks ?? []);
  } else {
    console.log('Fetching Pingdom uptime check index...');
    const idx = await client.get<{ checks: PingdomCheckListItem[] }>('/checks', {
      include_tags: true,
      limit: 25000,
    });
    index = idx.checks ?? [];
  }
  console.log(`  ${index.length} uptime checks found in account`);

  const filtered = index.filter((c) => {
    const names = (c.tags ?? []).map((t) => t.name);
    if (!tagListMatches(names, tagFilter)) return false;
    if (idFilter.requested && idFilter.uptime.size > 0 && !idFilter.uptime.has(c.id)) return false;
    return true;
  });
  console.log(`  ${filtered.length} after filter`);

  const details: PingdomCheckDetail[] = [];
  let i = 0;
  for (const summary of filtered) {
    i += 1;
    try {
      const detail = await client.get<{ check: PingdomCheckDetail }>(`/checks/${summary.id}`, {
        include_teams: true,
      });
      if (detail?.check) details.push(detail.check);
    } catch (err) {
      console.warn(`  Warning: failed to fetch uptime check ${summary.id}: ${(err as Error).message}`);
    }
    if (i % 25 === 0) console.log(`  fetched ${i}/${filtered.length} uptime check details...`);
  }

  if (idFilter.requested && idFilter.uptime.size > 0) {
    const have = new Set(details.map((d) => d.id));
    const missing = [...idFilter.uptime].filter((id) => !have.has(id));
    if (missing.length) console.warn(`  Warning: requested uptime IDs not found: ${missing.join(', ')}`);
  }

  return { exportedAt: new Date().toISOString(), totalCount: details.length, checks: details };
}

async function exportTransaction(idFilter: IdFilter, tagFilter: Set<string>): Promise<TransactionExport> {
  const client = clientFromEnv();
  console.log('Fetching Pingdom transaction (TMS) check index...');
  const idx = await client.get<{ checks: PingdomTmsCheckListItem[] }>('/tms/check', {
    extended_tags: true,
    limit: 1000,
  });
  const index = idx.checks ?? [];
  console.log(`  ${index.length} transaction checks found`);

  const filtered = index.filter((c) => {
    const names = (c.tags ?? [])
      .map((t) => (typeof t === 'string' ? t : t?.name))
      .filter((t): t is string => Boolean(t));
    if (!tagListMatches(names, tagFilter)) return false;
    if (idFilter.requested && idFilter.tms.size > 0 && !idFilter.tms.has(c.id)) return false;
    return true;
  });
  console.log(`  ${filtered.length} after filter`);

  const details: PingdomTmsCheckDetail[] = [];
  let i = 0;
  for (const summary of filtered) {
    i += 1;
    try {
      const detail = await client.get<{ check: PingdomTmsCheckDetail }>(`/tms/check/${summary.id}`);
      if (detail?.check) details.push(detail.check);
    } catch (err) {
      console.warn(`  Warning: failed to fetch TMS check ${summary.id}: ${(err as Error).message}`);
    }
    if (i % 25 === 0) console.log(`  fetched ${i}/${filtered.length} TMS check details...`);
  }

  if (idFilter.requested && idFilter.tms.size > 0) {
    const have = new Set(details.map((d) => d.id));
    const missing = [...idFilter.tms].filter((id) => !have.has(id));
    if (missing.length) console.warn(`  Warning: requested TMS IDs not found: ${missing.join(', ')}`);
  }

  return { exportedAt: new Date().toISOString(), totalCount: details.length, checks: details };
}

/** Account-level alerting data the per-check contact/team/maintenance IDs point at. */
async function exportAlerting(): Promise<AlertingExport> {
  const client = clientFromEnv();
  const errors: string[] = [];
  async function fetchList<T>(path: string, key: string): Promise<T[]> {
    try {
      const res = await client.get<Record<string, T[]>>(path);
      return res?.[key] ?? [];
    } catch (err) {
      const msg = `failed to fetch ${path}: ${(err as Error).message}`;
      console.warn(`  Warning: ${msg}`);
      errors.push(msg);
      return [];
    }
  }
  console.log('Fetching Pingdom alerting contacts, teams and maintenance windows...');
  const contacts = await fetchList<PingdomContact>('/alerting/contacts', 'contacts');
  const teams = await fetchList<PingdomTeam>('/alerting/teams', 'teams');
  const maintenance = await fetchList<PingdomMaintenanceWindow>('/maintenance', 'maintenance');
  console.log(`  ${contacts.length} contacts, ${teams.length} teams, ${maintenance.length} maintenance windows`);
  return { exportedAt: new Date().toISOString(), contacts, teams, maintenance, errors };
}

async function main() {
  const exportsDir = await getExportsDir();
  await mkdir(exportsDir, { recursive: true });

  // Passive audit against Checkly's live construct list. Warns if Checkly
  // ships a construct this migrator does not know about. Never fatal.
  const audit = await auditChecklyTypes();
  logAuditResult(audit);

  const idFilter = await parseIdFilter();
  const tagFilter = parseTagFilter();

  if (idFilter.requested) {
    console.log(`PINGDOM_CHECK_IDS: uptime=${idFilter.uptime.size}, tms=${idFilter.tms.size}`);
  }
  if (tagFilter.size) console.log(`PINGDOM_TAGS_TO_MIGRATE: ${[...tagFilter].join(', ')}`);

  const skipTms = idFilter.requested && idFilter.tms.size === 0 && idFilter.uptime.size > 0;
  const skipUptime = idFilter.requested && idFilter.uptime.size === 0 && idFilter.tms.size > 0;

  const uptime = skipUptime
    ? { exportedAt: new Date().toISOString(), totalCount: 0, checks: [] }
    : await exportUptime(idFilter, tagFilter);
  const transaction = skipTms
    ? { exportedAt: new Date().toISOString(), totalCount: 0, checks: [] }
    : await exportTransaction(idFilter, tagFilter);

  const alerting = await exportAlerting();

  await writeFile(`${exportsDir}/pingdom-uptime-export.json`, JSON.stringify(uptime, null, 2), 'utf-8');
  await writeFile(`${exportsDir}/pingdom-alerting-export.json`, JSON.stringify(alerting, null, 2), 'utf-8');
  await writeFile(`${exportsDir}/pingdom-transaction-export.json`, JSON.stringify(transaction, null, 2), 'utf-8');

  console.log(`\nWrote ${exportsDir}/pingdom-uptime-export.json (${uptime.totalCount} checks)`);
  console.log(`Wrote ${exportsDir}/pingdom-transaction-export.json (${transaction.totalCount} checks)`);
  console.log(
    `Wrote ${exportsDir}/pingdom-alerting-export.json (${alerting.contacts.length} contacts, ${alerting.teams.length} teams, ${alerting.maintenance.length} maintenance windows)`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
