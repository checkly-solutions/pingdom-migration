/**
 * Step 04 — generate Checkly constructs for normalized Pingdom http/httpcustom checks.
 *
 * Reads:
 *   exports/http-checks.json
 *
 * Writes:
 *   __checks__/ssl/{public,private}/<slug>.check.ts
 *   __checks__/ssl/{public,private}/index.ts
 *   __checks__/url/{public,private}/<slug>.check.ts
 *   __checks__/url/{public,private}/index.ts
 *   __checks__/api/{public,private}/<slug>.check.ts
 *   __checks__/api/{public,private}/index.ts
 *
 * Routing (see src/shared/http-routing.ts for the predicates). Precedence,
 * narrowest first:
 *   - cert-only shape (HTTPS, bare URL path, no content assertion,
 *     ssl_down_days_before set)
 *       → SslMonitor  (the operator asked for cert-expiry monitoring)
 *   - GET + no headers + no body + no basic auth + no content assertion
 *       → UrlMonitor  (cheaper, lighter — the right primitive for pure URL reachability)
 *   - anything else
 *       → ApiCheck    (headers, body, auth, or shouldcontain/shouldnotcontain)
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
import { shouldBeSslMonitor, shouldBeUrlMonitor } from './shared/http-routing.ts';
import type { NormalizedHttpCheck } from './shared/types.ts';

type TargetKind = 'api' | 'url' | 'ssl';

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

function commonHeader(check: NormalizedHttpCheck): { header: string; warnings: string; tagsLiteral: string } {
  const sanitizedTags = filterAndRemapTags(check.tags, new Set(check.autoTags ?? []));
  const migrationTag = `migration_check_id:${check.pingdomId}`;
  const sourceTag = `source:pingdom`;
  const warningTag = check.warnings.length ? ' (see warnings)' : '';

  const extraTags = [...new Set([...sanitizedTags, sourceTag, migrationTag, maintenanceTag(check)])];
  const tagsLiteral = JSON.stringify(extraTags);

  const header = `/**
 * Migrated from Pingdom check: ${check.pingdomId} — ${check.name}${warningTag}
 */`;

  const warnings = check.warnings.length
    ? `\n// WARNING(s) during migration:\n${check.warnings.map((w) => `//   - ${w}`).join('\n')}\n`
    : '';

  return { header, warnings, tagsLiteral };
}

function apiCheckSource(check: NormalizedHttpCheck): string {
  const logicalId = `api-${generateLogicalId(check.name)}-${check.pingdomId}`;
  const { header, warnings, tagsLiteral } = commonHeader(check);
  const { max, degraded } = responseTimeBounds(check.responseTimeThresholdMs ?? 15000);
  const frequency = convertFrequencyMinutes(check.frequencyMinutes);
  const bodyType = detectBodyType(check.request.headers, Boolean(check.request.body));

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

function sslMonitorSource(check: NormalizedHttpCheck): string {
  const logicalId = `ssl-${generateLogicalId(check.name)}-${check.pingdomId}`;
  const { header, warnings: warningBlock, tagsLiteral } = commonHeader(check);
  const { max, degraded } = responseTimeBounds(check.responseTimeThresholdMs ?? 15000);
  const frequency = convertFrequencyMinutes(check.frequencyMinutes);

  // shouldBeSslMonitor guarantees a valid HTTPS URL; parse for hostname + port.
  const urlObj = new URL(check.request.url);
  const hostname = urlObj.hostname;
  const port = urlObj.port ? Number(urlObj.port) : 443;
  const expiryDays = check.alerting.sslExpiryDays!;

  // verify_certificate: false is contradictory alongside ssl_down_days_before,
  // but if both were set on the source carry the "be lenient on chain" intent
  // across as skipChainValidation and note it.
  const skipChain = check.request.skipSSL
    ? '    skipChainValidation: true, // Pingdom verify_certificate was false — contradicts cert monitoring, but preserved as-is\n'
    : '';

  return `${header}${warningBlock}
${alertingComment(check.alerting)}
import {
  SslMonitor,
  SslAssertionBuilder,
  Frequency,
  RetryStrategyBuilder,
  AlertEscalationBuilder,
} from "checkly/constructs";
${alertChannelImport(check.alerting)}
${groupRef(check).importLine}

new SslMonitor("${logicalId}", {
  name: "${escapeString(check.name)}",
  tags: ${tagsLiteral},
  request: {
    hostname: "${escapeString(hostname)}",
    port: ${port},
  },
  sslConfig: {
    alertDaysBeforeExpiry: ${expiryDays},
${skipChain}  },
  assertions: [
    SslAssertionBuilder.certificate("daysUntilExpiry").greaterThan(${expiryDays}),
  ],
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

function urlMonitorSource(check: NormalizedHttpCheck): string {
  const logicalId = `url-${generateLogicalId(check.name)}-${check.pingdomId}`;
  const { header, warnings, tagsLiteral } = commonHeader(check);
  const { max, degraded } = responseTimeBounds(check.responseTimeThresholdMs ?? 15000);
  const frequency = convertFrequencyMinutes(check.frequencyMinutes);

  // Pingdom sets statusCode: 200 on every normalized http check; preserve the
  // explicit assertion so the UrlMonitor has the same success criterion as the
  // source. If something downstream ever omits it, default to < 400.
  const statusAssertion = check.assertions.statusCode
    ? `UrlAssertionBuilder.statusCode().equals(${check.assertions.statusCode})`
    : `UrlAssertionBuilder.statusCode().lessThan(400)`;

  const requestLines = [
    `    url: "${escapeString(check.request.url)}",`,
    `    followRedirects: true,`,
    check.request.skipSSL ? `    skipSSL: true,` : '',
    check.request.ipFamily ? `    ipFamily: "${check.request.ipFamily}",` : '',
    `    assertions: [`,
    `      ${statusAssertion},`,
    `    ],`,
  ]
    .filter(Boolean)
    .join('\n');

  return `${header}${warnings}
${alertingComment(check.alerting)}
import {
  UrlMonitor,
  UrlAssertionBuilder,
  Frequency,
  RetryStrategyBuilder,
  AlertEscalationBuilder,
} from "checkly/constructs";
${alertChannelImport(check.alerting)}
${groupRef(check).importLine}

new UrlMonitor("${logicalId}", {
  name: "${escapeString(check.name)}",
  tags: ${tagsLiteral},
  request: {
${requestLines}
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

  type Counts = Record<'public' | 'private', string[]>;
  const indexExports: Record<TargetKind, Counts> = {
    ssl: { public: [], private: [] },
    url: { public: [], private: [] },
    api: { public: [], private: [] },
  };
  const seen: Record<TargetKind, Set<string>> = {
    ssl: new Set<string>(),
    url: new Set<string>(),
    api: new Set<string>(),
  };

  for (const target of ['ssl', 'url', 'api'] as const) {
    for (const lt of ['public', 'private'] as const) {
      await mkdir(`${root}/__checks__/${target}/${lt}`, { recursive: true });
    }
  }

  for (const check of data.checks) {
    // Narrowest match first: cert-only → SslMonitor; bare GET → UrlMonitor; else ApiCheck.
    const target: TargetKind = shouldBeSslMonitor(check)
      ? 'ssl'
      : shouldBeUrlMonitor(check)
        ? 'url'
        : 'api';

    let slug = sanitizeFilename(check.name, check.pingdomId);
    if (seen[target].has(slug)) slug = `${slug}-${check.pingdomId}`;
    seen[target].add(slug);

    const lt = locationTypeOf(check);
    const source =
      target === 'ssl'
        ? sslMonitorSource(check)
        : target === 'url'
          ? urlMonitorSource(check)
          : apiCheckSource(check);
    await writeFile(`${root}/__checks__/${target}/${lt}/${slug}.check.ts`, source, 'utf-8');
    indexExports[target][lt].push(`export * from "./${slug}.check";`);
  }

  for (const target of ['ssl', 'url', 'api'] as const) {
    for (const lt of ['public', 'private'] as const) {
      const body = indexExports[target][lt].length
        ? indexExports[target][lt].join('\n') + '\n'
        : 'export {};\n';
      await writeFile(`${root}/__checks__/${target}/${lt}/index.ts`, body, 'utf-8');
    }
  }

  const sslTotal = indexExports.ssl.public.length + indexExports.ssl.private.length;
  const urlTotal = indexExports.url.public.length + indexExports.url.private.length;
  const apiTotal = indexExports.api.public.length + indexExports.api.private.length;
  console.log(
    `Wrote ${data.checks.length} http check constructs — ` +
      `SslMonitor: ${sslTotal} (public: ${indexExports.ssl.public.length}, private: ${indexExports.ssl.private.length}), ` +
      `UrlMonitor: ${urlTotal} (public: ${indexExports.url.public.length}, private: ${indexExports.url.private.length}), ` +
      `ApiCheck: ${apiTotal} (public: ${indexExports.api.public.length}, private: ${indexExports.api.private.length})`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
