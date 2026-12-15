/**
 * Step 04d — generate Checkly IcmpMonitor constructs from normalized Pingdom ping checks.
 *
 * Reads:
 *   exports/icmp-checks.json
 *
 * Writes:
 *   __checks__/icmp/{public,private}/<slug>.check.ts
 *   __checks__/icmp/{public,private}/index.ts
 *
 * Pingdom's ping check type has no per-check config: the whole check is "ping
 * this host". `detail.hostname` → `request.hostname`; `detail.ipv6` →
 * `ipFamily: "IPv6"`. Everything else (frequency, response-time threshold,
 * alerting, tags, locations, maintenance windows) comes from the common
 * normalized base, same as every other Pingdom check type.
 *
 * Supports CHECKLY_ICMP_PROJECT_NAME for standalone project output, mirroring
 * the 04b/04c TCP/DNS layout.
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
import type { NormalizedIcmpCheck } from './shared/types.ts';

function constructSource(check: NormalizedIcmpCheck, includeGroupImport: boolean): string {
  const logicalId = `icmp-${generateLogicalId(check.name)}-${check.pingdomId}`;
  const sanitizedTags = filterAndRemapTags(check.tags, new Set(check.autoTags ?? []));
  const extraTags = [
    ...new Set([
      ...sanitizedTags,
      'source:pingdom',
      `migration_check_id:${check.pingdomId}`,
      maintenanceTag(check),
    ]),
  ];
  const { max, degraded } = responseTimeBounds(check.responseTimeThresholdMs ?? 15000);
  const frequency = convertFrequencyMinutes(check.frequencyMinutes);
  const warningBlock = check.warnings.length
    ? `\n// WARNING(s) during migration:\n${check.warnings.map((w) => `//   - ${w}`).join('\n')}\n`
    : '';
  const group = groupRef(check);
  const groupImport = includeGroupImport ? `${group.importLine}\n` : '';
  const groupLine = includeGroupImport ? `  group: ${group.name},\n` : '';
  const ipFamilyLine = check.ipFamily ? `\n    ipFamily: "${check.ipFamily}",` : '';

  return `/**
 * Migrated from Pingdom check: ${check.pingdomId} — ${check.name}
 */${warningBlock}
${alertingComment(check.alerting)}
import {
  IcmpMonitor,
  Frequency,
  RetryStrategyBuilder,
  AlertEscalationBuilder,
} from "checkly/constructs";
${alertChannelImport(check.alerting)}
${groupImport}

new IcmpMonitor("${logicalId}", {
  name: "${escapeString(check.name)}",
  tags: ${JSON.stringify(extraTags)},
  request: {
    hostname: "${escapeString(check.hostname)}",${ipFamilyLine}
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
  const inPath = `${exportsDir}/icmp-checks.json`;
  if (!existsSync(inPath)) {
    console.error(`${inPath} missing — run "npm run filter-transaction" first.`);
    process.exit(1);
  }
  const data = JSON.parse(await readFile(inPath, 'utf-8')) as { checks: NormalizedIcmpCheck[] };

  const standalone = (process.env.CHECKLY_ICMP_PROJECT_NAME ?? '').trim();
  let root: string;
  if (standalone) {
    const slug = standalone
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '-')
      .replace(/-+/g, '-')
      .replace(/^-|-$/g, '');
    root = `./checkly-migrated/${slug}`;
    console.log(`CHECKLY_ICMP_PROJECT_NAME set — writing ICMP monitors to ${root}`);
  } else {
    root = await getOutputRoot();
  }

  const seen = new Set<string>();
  const indexExports: Record<'public' | 'private', string[]> = { public: [], private: [] };
  for (const lt of ['public', 'private'] as const) {
    await mkdir(`${root}/__checks__/icmp/${lt}`, { recursive: true });
  }
  for (const check of data.checks) {
    let slug = sanitizeFilename(check.name, check.pingdomId);
    if (seen.has(slug)) slug = `${slug}-${check.pingdomId}`;
    seen.add(slug);
    const lt = locationTypeOf(check);
    await writeFile(`${root}/__checks__/icmp/${lt}/${slug}.check.ts`, constructSource(check, !standalone), 'utf-8');
    indexExports[lt].push(`export * from "./${slug}.check";`);
  }
  for (const lt of ['public', 'private'] as const) {
    const body = indexExports[lt].length ? indexExports[lt].join('\n') + '\n' : 'export {};\n';
    await writeFile(`${root}/__checks__/icmp/${lt}/index.ts`, body, 'utf-8');
  }

  console.log(
    `Wrote ${data.checks.length} IcmpMonitor constructs (public: ${indexExports.public.length}, private: ${indexExports.private.length})`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
