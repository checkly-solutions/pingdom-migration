/**
 * Runtime check that asks Checkly which construct types are shipping today,
 * and warns the operator if Checkly has added one this migrator does not
 * know how to produce. Called from step 01 (export) before the pipeline
 * does any real work.
 *
 * Source: `https://www.checklyhq.com/docs/llms.txt` — Checkly's official
 * machine-readable documentation index.
 *
 * Failure to reach the network is NEVER fatal.
 */

const LLMS_TXT_URL = 'https://www.checklyhq.com/docs/llms.txt';
const FETCH_TIMEOUT_MS = 8000;

const KNOWN_CHECKLY_TYPES: ReadonlySet<string> = new Set([
  'UrlMonitor',
  'DnsMonitor',
  'TcpMonitor',
  'IcmpMonitor',
  'TracerouteMonitor',
  'GrpcMonitor',
  'SslMonitor',
  'HeartbeatMonitor',
  'ApiCheck',
  'MultiStepCheck',
  'BrowserCheck',
  'PlaywrightCheck',
  'AgenticCheck',
]);

/** What this migrator currently produces. */
const PINGDOM_MIGRATOR_PRODUCES: ReadonlySet<string> = new Set([
  'SslMonitor',   // http (cert-only shape: bare HTTPS URL + ssl_down_days_before set)
  'UrlMonitor',   // http (bare GET, no headers/body/auth/content assertion)
  'ApiCheck',     // http, httpcustom (everything else)
  'TcpMonitor',   // tcp
  'DnsMonitor',   // dns
  'IcmpMonitor',  // ping
  'BrowserCheck', // TMS script / recording
]);

export interface CheckTypeAuditResult {
  reachable: boolean;
  discovered: string[];
  newSinceLastAudit: string[];
  notYetProduced: string[];
  note?: string;
}

export async function auditChecklyTypes(): Promise<CheckTypeAuditResult> {
  const text = await safeFetch(LLMS_TXT_URL);
  if (text === null) {
    return {
      reachable: false,
      discovered: [],
      newSinceLastAudit: [],
      notYetProduced: [],
      note: `Could not reach ${LLMS_TXT_URL} within ${FETCH_TIMEOUT_MS}ms; skipping Checkly-type audit.`,
    };
  }
  const discovered = extractConstructNames(text);
  const newSinceLastAudit = discovered.filter(n => !KNOWN_CHECKLY_TYPES.has(n));
  const notYetProduced = discovered.filter(
    n => KNOWN_CHECKLY_TYPES.has(n) && !PINGDOM_MIGRATOR_PRODUCES.has(n),
  );
  return { reachable: true, discovered, newSinceLastAudit, notYetProduced };
}

export function logAuditResult(result: CheckTypeAuditResult): void {
  console.log('='.repeat(60));
  console.log('Checkly Construct Audit');
  console.log('='.repeat(60));
  if (!result.reachable) {
    console.log(result.note);
    return;
  }
  console.log(`  Discovered ${result.discovered.length} Checkly construct(s) in the live docs index.`);
  if (result.newSinceLastAudit.length > 0) {
    console.log('');
    console.log('  ⚠ Checkly ships construct(s) this migrator does not know about:');
    for (const name of result.newSinceLastAudit) console.log(`    - ${name}`);
    console.log('');
    console.log('  Update src/shared/checkly-types-check.ts (KNOWN_CHECKLY_TYPES) and decide');
    console.log('  whether any Pingdom check type should map to the new construct(s).');
  }
  if (result.notYetProduced.length > 0) {
    console.log('');
    console.log('  Checkly constructs that this migrator does not yet produce (expected if no source equivalent):');
    for (const name of result.notYetProduced) console.log(`    - ${name}`);
  }
}

export function extractConstructNames(text: string): string[] {
  const names = new Set<string>();
  const bracketPattern = /\[([A-Z][A-Za-z]+(?:Monitor|Check))\s+Construct\]/g;
  let match: RegExpExecArray | null;
  while ((match = bracketPattern.exec(text)) !== null) names.add(match[1]);
  const barePattern = /\b([A-Z][a-zA-Z]+(?:Monitor|Check))\b/g;
  while ((match = barePattern.exec(text)) !== null) {
    const name = match[1];
    if (name === 'Monitor' || name === 'Check') continue;
    names.add(name);
  }
  return Array.from(names).sort();
}

async function safeFetch(url: string): Promise<string | null> {
  try {
    const resp = await fetch(url, {
      method: 'GET',
      headers: { Accept: 'text/plain, text/markdown, */*' },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!resp.ok) return null;
    return await resp.text();
  } catch {
    return null;
  }
}
