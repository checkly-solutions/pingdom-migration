/**
 * Step 06 — wrap each generated Playwright spec in a Checkly BrowserCheck construct.
 *
 * Reads:
 *   exports/transaction-checks.json
 *
 * Writes:
 *   __checks__/browser/{public,private}/<slug>.check.ts
 *   __checks__/browser/{public,private}/index.ts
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
  sanitizeFilename,
} from './shared/utils.ts';
import { groupRef, locationLines, locationTypeOf } from './shared/location-classifier.ts';
import { alertChannelImport, alertingComment, alertingLines, maintenanceTag } from './shared/alerting.ts';
import type { NormalizedTransactionCheck, NormalizedTransactionExport } from './shared/types.ts';

function constructSource(check: NormalizedTransactionCheck, slug: string): string {
  const logicalId = `browser-${generateLogicalId(check.name)}-${check.pingdomId}`;
  const tags = [
    ...new Set([
      ...filterAndRemapTags(check.tags, new Set(check.autoTags ?? [])),
      'source:pingdom',
      `migration_check_id:${check.pingdomId}`, maintenanceTag(check),
      `tms_type:${check.tmsType}`,
    ]),
  ];

  return `/**
 * Migrated from Pingdom TMS check: ${check.pingdomId} — ${check.name}
 */
${alertingComment(check.alerting)}
import {
  BrowserCheck,
  Frequency,
  RetryStrategyBuilder,
  AlertEscalationBuilder,
} from "checkly/constructs";
${alertChannelImport(check.alerting)}
${groupRef(check).importLine}

new BrowserCheck("${logicalId}", {
  name: "${escapeString(check.name)}",
  tags: ${JSON.stringify(tags)},
  code: {
    entrypoint: "../../../tests/browser/${locationTypeOf(check)}/${slug}.spec.ts",
  },
  frequency: Frequency.${convertFrequencyMinutes(check.frequencyMinutes)},
${locationLines(check)}
  activated: ${check.activated},
  muted: false,
  runParallel: true,
${alertingLines(check.alerting)}
  group: ${groupRef(check).name},
});
`;
}

async function main() {
  const exportsDir = await getExportsDir();
  const root = await getOutputRoot();
  const inPath = `${exportsDir}/transaction-checks.json`;
  if (!existsSync(inPath)) {
    console.error(`${inPath} missing — run "npm run filter-transaction" first.`);
    process.exit(1);
  }
  const data = JSON.parse(await readFile(inPath, 'utf-8')) as NormalizedTransactionExport;

  const seen = new Set<string>();
  const indexExports: Record<'public' | 'private', string[]> = { public: [], private: [] };
  for (const lt of ['public', 'private'] as const) {
    await mkdir(`${root}/__checks__/browser/${lt}`, { recursive: true });
  }
  for (const check of data.checks) {
    let slug = sanitizeFilename(check.name, check.pingdomId);
    if (seen.has(slug)) slug = `${slug}-${check.pingdomId}`;
    seen.add(slug);
    const lt = locationTypeOf(check);
    await writeFile(`${root}/__checks__/browser/${lt}/${slug}.check.ts`, constructSource(check, slug), 'utf-8');
    indexExports[lt].push(`export * from "./${slug}.check";`);
  }
  for (const lt of ['public', 'private'] as const) {
    const body = indexExports[lt].length ? indexExports[lt].join('\n') + '\n' : 'export {};\n';
    await writeFile(`${root}/__checks__/browser/${lt}/index.ts`, body, 'utf-8');
  }

  console.log(
    `Wrote ${data.checks.length} BrowserCheck constructs (public: ${indexExports.public.length}, private: ${indexExports.private.length})`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
