/**
 * Step 05 — convert Pingdom TMS transaction scripts into Playwright `.spec.ts` files.
 *
 * Reads:
 *   exports/transaction-checks.json
 *
 * Writes:
 *   tests/browser/{public,private}/<slug>.spec.ts
 *   exports/transaction-step-warnings.json   (list of unrecognized fn values for reporting)
 *
 * Pingdom TMS is a DSL — each step has an `fn` (go_to, click, fill, ...) and an `args`
 * object. We map the well-documented fns to Playwright and emit a `// TODO:` block with
 * the raw payload for anything we don't recognize so humans can finish the translation.
 *
 * TMS also has a per-check `metadata.authentications.httpAuthentications` list of
 * (host, credentials) pairs that apply browser-wide. We emit those as a `page.route`
 * HTTP-basic-auth header interception at the start of the test.
 */

import 'dotenv/config';
import { readFile, writeFile, mkdir } from 'fs/promises';
import { existsSync } from 'fs';
import { getExportsDir, getOutputRoot } from './shared/output-config.ts';
import { escapeTemplateLiteral, sanitizeFilename } from './shared/utils.ts';
import { locationTypeOf } from './shared/location-classifier.ts';
import type {
  NormalizedTransactionCheck,
  NormalizedTransactionExport,
  PingdomTmsStep,
} from './shared/types.ts';

interface StepWarning {
  pingdomId: string;
  checkName: string;
  stepIndex: number;
  fn: string;
  args: Record<string, string | undefined>;
}

function arg(step: PingdomTmsStep, name: string): string | undefined {
  return step.args?.[name];
}

function pwLocator(selector?: string): string {
  if (!selector) return `page.locator('')`;
  // If selector starts with "name=X" or "id=X", use Playwright shortcuts; otherwise CSS.
  const trimmed = selector.trim();
  const nameMatch = trimmed.match(/^name=['"]?(.+?)['"]?$/i);
  if (nameMatch) return `page.locator('[name=${JSON.stringify(nameMatch[1]).slice(1, -1)}]')`;
  const idMatch = trimmed.match(/^id=['"]?(.+?)['"]?$/i);
  if (idMatch) return `page.locator('#${idMatch[1]}')`;
  const textMatch = trimmed.match(/^text=['"]?(.+?)['"]?$/i);
  if (textMatch) return `page.getByText(${JSON.stringify(textMatch[1])})`;
  return `page.locator(${JSON.stringify(trimmed)})`;
}

/**
 * Convert a single Pingdom TMS step to Playwright code (as an array of statements).
 * Returns null when the fn is unknown; the caller emits a TODO block in that case.
 */
function translateStep(step: PingdomTmsStep): string[] | null {
  const fn = (step.fn || '').toLowerCase();
  switch (fn) {
    case 'go_to': {
      const url = arg(step, 'url') ?? '';
      return [`await page.goto(${JSON.stringify(url)});`];
    }
    case 'click':
    case 'click_element': {
      return [`await ${pwLocator(arg(step, 'element'))}.click();`];
    }
    case 'fill':
    case 'fill_input': {
      const value = arg(step, 'value') ?? arg(step, 'input') ?? '';
      // When `input` is used as the selector, `value` is the text; when both are selectors
      // like historical Pingdom behavior, the value is in `value`.
      const selector = arg(step, 'input') ?? arg(step, 'element') ?? '';
      return [`await ${pwLocator(selector)}.fill(${JSON.stringify(value)});`];
    }
    case 'submit':
    case 'submit_form': {
      const selector = arg(step, 'form') ?? arg(step, 'element') ?? '';
      return [
        `// pingdom 'submit_form' — Playwright submits the parent form of this element`,
        `await ${pwLocator(selector)}.evaluate((el) => (el.closest('form') ?? el as HTMLFormElement).submit());`,
      ];
    }
    case 'check':
    case 'check_checkbox': {
      return [`await ${pwLocator(arg(step, 'checkbox') ?? arg(step, 'element'))}.check();`];
    }
    case 'uncheck':
    case 'uncheck_checkbox': {
      return [`await ${pwLocator(arg(step, 'checkbox') ?? arg(step, 'element'))}.uncheck();`];
    }
    case 'select_radio':
    case 'radio':
    case 'select_radio_button': {
      return [`await ${pwLocator(arg(step, 'radio') ?? arg(step, 'element'))}.check();`];
    }
    case 'select':
    case 'select_option':
    case 'select_dropdown': {
      const selector = arg(step, 'select') ?? arg(step, 'element') ?? '';
      const option = arg(step, 'option') ?? arg(step, 'value') ?? '';
      return [`await ${pwLocator(selector)}.selectOption(${JSON.stringify(option)});`];
    }
    case 'wait':
    case 'sleep': {
      const seconds = Number(arg(step, 'seconds') ?? '1') || 1;
      return [`await page.waitForTimeout(${Math.max(1, Math.floor(seconds * 1000))});`];
    }
    case 'wait_for_element': {
      return [`await ${pwLocator(arg(step, 'element'))}.waitFor({ state: 'visible' });`];
    }
    case 'wait_for_element_to_disappear': {
      return [`await ${pwLocator(arg(step, 'element'))}.waitFor({ state: 'detached' });`];
    }
    case 'basic_auth': {
      // Credentials apply via extra HTTP headers injected into page context.
      const username = arg(step, 'username') ?? '';
      const password = arg(step, 'password') ?? '';
      const encoded = `Buffer.from(${JSON.stringify(`${username}:${password}`)}).toString('base64')`;
      return [
        `// pingdom 'basic_auth' — attached as an Authorization header for subsequent requests`,
        `await page.setExtraHTTPHeaders({ Authorization: 'Basic ' + ${encoded} });`,
      ];
    }
    case 'contains':
    case 'check_for_content':
    case 'content_contains': {
      const value = arg(step, 'value') ?? arg(step, 'input') ?? '';
      return [`await expect(page.locator('body')).toContainText(${JSON.stringify(value)});`];
    }
    case 'does_not_contain':
    case 'check_for_no_content':
    case 'content_does_not_contain': {
      const value = arg(step, 'value') ?? arg(step, 'input') ?? '';
      return [`await expect(page.locator('body')).not.toContainText(${JSON.stringify(value)});`];
    }
    case 'url':
    case 'url_contains':
    case 'check_current_url': {
      const value = arg(step, 'value') ?? arg(step, 'url') ?? '';
      return [
        `await expect.poll(() => page.url()).toContain(${JSON.stringify(value)});`,
      ];
    }
    case 'screenshot': {
      return [`await page.screenshot({ fullPage: true });`];
    }
    default:
      return null;
  }
}

function buildSpec(check: NormalizedTransactionCheck): { source: string; warnings: StepWarning[] } {
  const warnings: StepWarning[] = [];
  const lines: string[] = [];

  // Metadata-level viewport + basic auth
  const vp = check.metadata;
  const width = vp?.width ?? 1280;
  const height = vp?.height ?? 720;
  lines.push(`  await page.setViewportSize({ width: ${width}, height: ${height} });`);
  const auths = vp?.authentications?.httpAuthentications ?? [];
  if (auths.length) {
    for (const auth of auths) {
      const u = auth.credentials?.userName ?? '';
      const p = auth.credentials?.password ?? '';
      const host = auth.host ?? '';
      lines.push(
        `  // basic auth for ${host}`,
        `  await page.setExtraHTTPHeaders({ Authorization: 'Basic ' + Buffer.from(${JSON.stringify(
          `${u}:${p}`,
        )}).toString('base64') });`,
      );
    }
  }

  check.steps.forEach((step, i) => {
    lines.push(``);
    lines.push(`  // Step ${i + 1}: ${step.fn}`);
    const translated = translateStep(step);
    if (translated) {
      for (const line of translated) lines.push(`  ${line}`);
      return;
    }
    warnings.push({
      pingdomId: check.pingdomId,
      checkName: check.name,
      stepIndex: i,
      fn: step.fn,
      args: step.args ?? {},
    });
    lines.push(`  // TODO: unsupported pingdom TMS fn "${step.fn}".`);
    lines.push(`  //       Raw args: ${JSON.stringify(step.args ?? {})}`);
    lines.push(`  //       Translate this manually before running.`);
  });

  const describe = escapeTemplateLiteral(check.name);
  const source = `/**
 * Migrated from Pingdom TMS check: ${check.pingdomId} — ${check.name}
 * TMS type: ${check.tmsType}
 */
import { test, expect } from "@playwright/test";

test.describe(\`${describe}\`, () => {
  test(\`${describe}\`, async ({ page }) => {
${lines.join('\n')}
  });
});
`;
  return { source, warnings };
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

  const outDir = `${root}/tests/browser/{public,private}`;
  for (const lt of ['public', 'private'] as const) {
    await mkdir(`${root}/tests/browser/${lt}`, { recursive: true });
  }

  const allWarnings: StepWarning[] = [];
  const seen = new Set<string>();
  for (const check of data.checks) {
    let slug = sanitizeFilename(check.name, check.pingdomId);
    if (seen.has(slug)) slug = `${slug}-${check.pingdomId}`;
    seen.add(slug);
    const { source, warnings } = buildSpec(check);
    await writeFile(`${root}/tests/browser/${locationTypeOf(check)}/${slug}.spec.ts`, source, 'utf-8');
    allWarnings.push(...warnings);
  }

  await writeFile(
    `${exportsDir}/transaction-step-warnings.json`,
    JSON.stringify({ generatedAt: new Date().toISOString(), warnings: allWarnings }, null, 2),
    'utf-8',
  );

  console.log(`Wrote ${data.checks.length} Playwright specs to ${outDir}`);
  if (allWarnings.length) {
    console.log(`  (${allWarnings.length} steps need manual review — see transaction-step-warnings.json)`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
