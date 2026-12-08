/**
 * Step 07 — opt-in: deactivate migrated checks whose Pingdom status is not "up".
 *
 * Driven by env:  PINGDOM_CHECK_STATUS=true  (any other value = skip).
 *
 * Reads:
 *   exports/normalized-uptime.json
 *   exports/normalized-transaction.json
 *   <output>/__checks__/**\/*.check.ts
 *
 * Mutates each generated file in place:
 *   - sets `activated: false`
 *   - adds a `failingInPingdom` or `pausedInPingdom` tag
 *   - prepends an explanatory comment
 *
 * Writes:
 *   exports/status-overrides.json  (list of checks touched, for the migration report)
 */

import 'dotenv/config';
import { readFile, writeFile, readdir } from 'fs/promises';
import { existsSync } from 'fs';
import { join } from 'path';
import { getExportsDir, getOutputRoot } from './shared/output-config.ts';
import { sanitizeFilename } from './shared/utils.ts';
import type {
  NormalizedTransactionExport,
  NormalizedUptimeExport,
} from './shared/types.ts';

interface Override {
  pingdomId: string;
  name: string;
  pingdomStatus: string;
  tag: 'failingInPingdom' | 'pausedInPingdom' | 'unknownInPingdom';
  file: string;
}

function tagForStatus(status: string): Override['tag'] | null {
  const s = status.toLowerCase();
  if (s === 'up') return null;
  if (s === 'paused') return 'pausedInPingdom';
  if (s === 'down' || s === 'unconfirmed_down') return 'failingInPingdom';
  return 'unknownInPingdom';
}

async function walk(dir: string): Promise<string[]> {
  if (!existsSync(dir)) return [];
  const out: string[] = [];
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...(await walk(full)));
    else if (entry.isFile() && full.endsWith('.check.ts')) out.push(full);
  }
  return out;
}

function applyOverride(source: string, tag: Override['tag'], status: string): string {
  const explanation = `// NOTE: deactivated by step 07 — Pingdom status was "${status}" when migrated.\n`;

  let next = source;

  // Flip `activated: true` → `activated: false` (first occurrence, inside `new ApiCheck(...)/TcpMonitor/...`)
  next = next.replace(/(\n\s*activated:\s*)true\b/, `$1false`);

  // Append the status tag to the first `tags: [...]` array literal.
  next = next.replace(/(tags:\s*\[)((?:.|\n)*?)(\])/, (_m, open, body, close) => {
    const trimmed = (body as string).trimEnd();
    const comma = trimmed.length > 0 && !trimmed.endsWith(',') ? ',' : '';
    return `${open}${trimmed}${comma}"${tag}"${close}`;
  });

  // Prepend explanation if not already present
  if (!next.startsWith(explanation)) next = explanation + next;

  return next;
}

async function main() {
  if (process.env.PINGDOM_CHECK_STATUS !== 'true') {
    console.log('PINGDOM_CHECK_STATUS != "true" — skipping status override.');
    return;
  }

  const exportsDir = await getExportsDir();
  const root = await getOutputRoot();

  const uptimePath = `${exportsDir}/normalized-uptime.json`;
  const tmsPath = `${exportsDir}/normalized-transaction.json`;
  if (!existsSync(uptimePath) || !existsSync(tmsPath)) {
    console.error('Normalized exports missing — run "npm run convert:api" first.');
    process.exit(1);
  }

  const uptime = JSON.parse(await readFile(uptimePath, 'utf-8')) as NormalizedUptimeExport;
  const tms = JSON.parse(await readFile(tmsPath, 'utf-8')) as NormalizedTransactionExport;

  const files = await walk(`${root}/__checks__`);

  const overrides: Override[] = [];

  async function processCheck(
    pingdomId: string,
    name: string,
    status: string | undefined,
  ): Promise<void> {
    if (!status) return;
    const tag = tagForStatus(status);
    if (!tag) return;

    const slug = sanitizeFilename(name, pingdomId);
    const matches = files.filter((f) => f.endsWith(`${slug}.check.ts`));
    for (const file of matches) {
      const src = await readFile(file, 'utf-8');
      // Skip files for a different check that happen to share a slug suffix
      // (we require the migration_check_id tag or logicalId to carry the id).
      if (!src.includes(pingdomId)) continue;
      const next = applyOverride(src, tag, status);
      if (next !== src) {
        await writeFile(file, next, 'utf-8');
        overrides.push({ pingdomId, name, pingdomStatus: status, tag, file });
      }
    }
  }

  for (const c of uptime.checks) await processCheck(c.pingdomId, c.name, c.status);
  for (const c of tms.checks) {
    // TMS status is 'successful' | 'failing' | 'unknown'
    const normalized =
      c.status === 'failing' ? 'down' : c.status === 'unknown' ? 'unknown' : c.status === 'successful' ? 'up' : c.status;
    await processCheck(c.pingdomId, c.name, normalized);
  }

  await writeFile(
    `${exportsDir}/status-overrides.json`,
    JSON.stringify({ generatedAt: new Date().toISOString(), overrides }, null, 2),
    'utf-8',
  );

  console.log(`PINGDOM_CHECK_STATUS=true — deactivated ${overrides.length} checks.`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
