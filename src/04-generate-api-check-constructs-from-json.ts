/**
 * Step 04 — generate Checkly ApiCheck constructs from normalized Pingdom http/httpcustom checks.
 *
 * Reads:
 *   exports/http-checks.json
 *
 * Writes:
 *   __checks__/api/{public,private}/<slug>.check.ts
 *   __checks__/api/{public,private}/index.ts
 *
 * Pingdom has no private locations, but checks that target internal hosts are
 * classified `private` in step 02 and land under `private/` with `privateLocations`.
 */

import 'dotenv/config';
import { readFile, writeFile, mkdir } from 'fs/promises';
import { existsSync } from 'fs';
import { getExportsDir, getOutputRoot } from './shared/output-config.ts';
import {
  convertFrequencyMinutes,
  detectBodyType,
  escapeString,
  escapeTemplateLiteral,
  filterAndRemapTags,
  generateLogicalId,
  responseTimeBounds,
  sanitizeFilename,
} from './shared/utils.ts';
import { groupRef, locationLines, locationTypeOf } from './shared/location-classifier.ts';
import { alertChannelImport, alertingComment, alertingLines, maintenanceTag } from './shared/alerting.ts';
import type { NormalizedHttpCheck } from './shared/types.ts';

function assertionsBlock(check: NormalizedHttpCheck): string {
  const lines: string[] = [];
  if (check.assertions.statusCode) {
    lines.push(`AssertionBuilder.statusCode().equals(${check.assertions.statusCode})`);
  }
  if (check.assertions.shouldContain) {
    lines.push(`AssertionBuilder.textBody().contains("${escapeString(check.assertions.shouldContain)}")`);
  }
  if (check.assertions.shouldNotContain) {
    lines.push(`AssertionBuilder.textBody().notContains("${escapeString(check.assertions.shouldNotContain)}")`);
  }
  return lines.map((l) => `      ${l},`).join('\n');
}

function headersBlock(headers: Array<{ key: string; value: string }>): string {
  if (!headers.length) return '';
  const entries = headers
    .map((h) => `      { key: "${escapeString(h.key)}", value: "${escapeString(h.value)}" }`)
    .join(',\n');
  return `    headers: [\n${entries}\n    ],`;
}

function basicAuthBlock(basicAuth?: { username: string; password: string }): string {
  if (!basicAuth) return '';
  return `    basicAuth: { username: "${escapeString(basicAuth.username)}", password: "${escapeString(basicAuth.password)}" },`;
}

function bodyBlock(body: string | undefined, bodyType: string): string {
  if (!body) return '';
  return `    body: \`${escapeTemplateLiteral(body)}\`,\n    bodyType: "${bodyType}",`;
}

/** Optional request lines (headers, auth, body, TLS, IP family), blank ones omitted. */
function requestExtras(check: NormalizedHttpCheck, bodyType: string): string {
  return [
    headersBlock(check.request.headers),
    basicAuthBlock(check.request.basicAuth),
    bodyBlock(check.request.body, bodyType),
    check.request.skipSSL ? '    skipSSL: true,' : '',
    check.request.ipFamily ? `    ipFamily: "${check.request.ipFamily}",` : '',
  ]
    .filter(Boolean)
    .join('\n');
}

function constructSource(check: NormalizedHttpCheck): string {
  const logicalId = `api-${generateLogicalId(check.name)}-${check.pingdomId}`;
  const sanitizedTags = filterAndRemapTags(check.tags, new Set(check.autoTags ?? []));
  const migrationTag = `migration_check_id:${check.pingdomId}`;
  const sourceTag = `source:pingdom`;
  const warningTag = check.warnings.length ? ' (see warnings)' : '';

  const extraTags = [...new Set([...sanitizedTags, sourceTag, migrationTag, maintenanceTag(check)])];
  const tagsLiteral = JSON.stringify(extraTags);

  const { max, degraded } = responseTimeBounds(check.responseTimeThresholdMs ?? 15000);
  const frequency = convertFrequencyMinutes(check.frequencyMinutes);
  const bodyType = detectBodyType(check.request.headers, Boolean(check.request.body));

  const header = `/**
 * Migrated from Pingdom check: ${check.pingdomId} — ${check.name}${warningTag}
 */`;

  const warnings = check.warnings.length
    ? `\n// WARNING(s) during migration:\n${check.warnings.map((w) => `//   - ${w}`).join('\n')}\n`
    : '';

  return `${header}${warnings}
${alertingComment(check.alerting)}
import {
  ApiCheck,
  AssertionBuilder,
  Frequency,
  RetryStrategyBuilder,
  AlertEscalationBuilder,
} from "checkly/constructs";
${alertChannelImport(check.alerting)}
${groupRef(check).importLine}

new ApiCheck("${logicalId}", {
  name: "${escapeString(check.name)}",
  tags: ${tagsLiteral},
  request: {
    url: "${escapeString(check.request.url)}",
    method: "${check.request.method}",
    assertions: [
${assertionsBlock(check)}
    ],
${requestExtras(check, bodyType)}
  },
  frequency: Frequency.${frequency},
${locationLines(check)}
  degradedResponseTime: ${degraded},
  maxResponseTime: ${max},
  activated: ${check.activated},
  muted: false,
${alertingLines(check.alerting)}
  group: ${groupRef(check).name},
});
`;
}

async function main() {
  const exportsDir = await getExportsDir();
  const root = await getOutputRoot();
  const inPath = `${exportsDir}/http-checks.json`;
  if (!existsSync(inPath)) {
    console.error(`${inPath} missing — run "npm run filter-transaction" first.`);
    process.exit(1);
  }
  const data = JSON.parse(await readFile(inPath, 'utf-8')) as {
    checks: NormalizedHttpCheck[];
  };

  const indexExports: Record<'public' | 'private', string[]> = { public: [], private: [] };
  const seen = new Set<string>();

  for (const lt of ['public', 'private'] as const) {
    await mkdir(`${root}/__checks__/api/${lt}`, { recursive: true });
  }

  for (const check of data.checks) {
    let slug = sanitizeFilename(check.name, check.pingdomId);
    if (seen.has(slug)) slug = `${slug}-${check.pingdomId}`;
    seen.add(slug);

    const lt = locationTypeOf(check);
    await writeFile(`${root}/__checks__/api/${lt}/${slug}.check.ts`, constructSource(check), 'utf-8');
    indexExports[lt].push(`export * from "./${slug}.check";`);
  }

  for (const lt of ['public', 'private'] as const) {
    const body = indexExports[lt].length ? indexExports[lt].join('\n') + '\n' : 'export {};\n';
    await writeFile(`${root}/__checks__/api/${lt}/index.ts`, body, 'utf-8');
  }

  console.log(
    `Wrote ${data.checks.length} ApiCheck constructs (public: ${indexExports.public.length}, private: ${indexExports.private.length})`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
