/**
 * Step 04b — generate Checkly TcpMonitor constructs from normalized Pingdom TCP checks.
 *
 * Reads:
 *   exports/tcp-checks.json
 *
 * Writes:
 *   __checks__/tcp/{public,private}/<slug>.check.ts
 *   __checks__/tcp/{public,private}/index.ts
 *
 * Supports CHECKLY_TCP_PROJECT_NAME: when set, the TCP constructs land in a
 * separate standalone Checkly project at checkly-migrated/<slug>/ instead of
 * inline with the main migration.
 */

import 'dotenv/config';
import { readFile, writeFile, mkdir } from 'fs/promises';
import { existsSync } from 'fs';
import { getExportsDir, getOutputRoot } from './shared/output-config.ts';
import {
  convertFrequencyMinutes,
  escapeString,
  filterAndRemapTags,
  generateLogicalId,
  responseTimeBounds,
  sanitizeFilename,
} from './shared/utils.ts';
import { groupRef, locationLines, locationTypeOf } from './shared/location-classifier.ts';
import { alertChannelImport, alertingComment, alertingLines, maintenanceTag } from './shared/alerting.ts';
import type { NormalizedTcpCheck } from './shared/types.ts';

function constructSource(check: NormalizedTcpCheck, includeGroupImport: boolean): string {
  const logicalId = `tcp-${generateLogicalId(check.name)}-${check.pingdomId}`;
  const sanitizedTags = filterAndRemapTags(check.tags, new Set(check.autoTags ?? []));
  const extraTags = [...new Set([...sanitizedTags, 'source:pingdom', `migration_check_id:${check.pingdomId}`, maintenanceTag(check)])];
  const { max, degraded } = responseTimeBounds(check.responseTimeThresholdMs ?? 15000);
  const frequency = convertFrequencyMinutes(check.frequencyMinutes);
  const warningBlock = check.warnings.length
    ? `\n// WARNING(s) during migration:\n${check.warnings.map((w) => `//   - ${w}`).join('\n')}\n`
    : '';
  const group = groupRef(check);
  const groupImport = includeGroupImport ? `${group.importLine}\n` : '';
  const groupLine = includeGroupImport ? `  group: ${group.name},\n` : '';

  return `/**
 * Migrated from Pingdom check: ${check.pingdomId} — ${check.name}
 */${warningBlock}
${alertingComment(check.alerting)}
import {
  TcpMonitor,
  Frequency,
  RetryStrategyBuilder,
  AlertEscalationBuilder,
} from "checkly/constructs";
${alertChannelImport(check.alerting)}
${groupImport}

new TcpMonitor("${logicalId}", {
  name: "${escapeString(check.name)}",
  tags: ${JSON.stringify(extraTags)},
  request: {
    hostname: "${escapeString(check.hostname)}",
    port: ${check.port},${check.ipFamily ? `\n    ipFamily: "${check.ipFamily}",` : ''}
  },
  frequency: Frequency.${frequency},
${locationLines(check)}
  degradedResponseTime: ${degraded},
  maxResponseTime: ${max},
  activated: ${check.activated},
  muted: false,
${alertingLines(check.alerting)}
${groupLine}});
`;
}

async function main() {
  const exportsDir = await getExportsDir();
  const inPath = `${exportsDir}/tcp-checks.json`;
  if (!existsSync(inPath)) {
    console.error(`${inPath} missing — run "npm run filter-transaction" first.`);
    process.exit(1);
  }
  const data = JSON.parse(await readFile(inPath, 'utf-8')) as { checks: NormalizedTcpCheck[] };

  const standalone = (process.env.CHECKLY_TCP_PROJECT_NAME ?? '').trim();
  let root: string;
  if (standalone) {
    const slug = standalone
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '-')
      .replace(/-+/g, '-')
      .replace(/^-|-$/g, '');
    root = `./checkly-migrated/${slug}`;
    console.log(`CHECKLY_TCP_PROJECT_NAME set — writing TCP monitors to ${root}`);
  } else {
    root = await getOutputRoot();
  }

  const seen = new Set<string>();
  const indexExports: Record<'public' | 'private', string[]> = { public: [], private: [] };
  for (const lt of ['public', 'private'] as const) {
    await mkdir(`${root}/__checks__/tcp/${lt}`, { recursive: true });
  }
  for (const check of data.checks) {
    let slug = sanitizeFilename(check.name, check.pingdomId);
    if (seen.has(slug)) slug = `${slug}-${check.pingdomId}`;
    seen.add(slug);
    const lt = locationTypeOf(check);
    await writeFile(`${root}/__checks__/tcp/${lt}/${slug}.check.ts`, constructSource(check, !standalone), 'utf-8');
    indexExports[lt].push(`export * from "./${slug}.check";`);
  }
  for (const lt of ['public', 'private'] as const) {
    const body = indexExports[lt].length ? indexExports[lt].join('\n') + '\n' : 'export {};\n';
    await writeFile(`${root}/__checks__/tcp/${lt}/index.ts`, body, 'utf-8');
  }

  console.log(
    `Wrote ${data.checks.length} TcpMonitor constructs (public: ${indexExports.public.length}, private: ${indexExports.private.length})`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
