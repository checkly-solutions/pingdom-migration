/**
 * Step 03 — split the normalized exports into per-category JSON files that
 * downstream generators can consume one at a time.
 *
 * Reads:
 *   exports/normalized-uptime.json
 *   exports/normalized-transaction.json
 *
 * Writes:
 *   exports/http-checks.json
 *   exports/tcp-checks.json
 *   exports/dns-checks.json
 *   exports/icmp-checks.json
 *   exports/unsupported-checks.json
 *   exports/transaction-checks.json  (passthrough of the TMS file)
 */

import 'dotenv/config';
import { readFile, writeFile } from 'fs/promises';
import { existsSync } from 'fs';
import { getExportsDir } from './shared/output-config.ts';
import type {
  NormalizedDnsCheck,
  NormalizedHttpCheck,
  NormalizedIcmpCheck,
  NormalizedTcpCheck,
  NormalizedTransactionExport,
  NormalizedUnsupportedCheck,
  NormalizedUptimeExport,
} from './shared/types.ts';

async function main() {
  const exportsDir = await getExportsDir();
  const uptimePath = `${exportsDir}/normalized-uptime.json`;
  const tmsPath = `${exportsDir}/normalized-transaction.json`;

  if (!existsSync(uptimePath) || !existsSync(tmsPath)) {
    console.error(`Normalized exports missing — run "npm run convert:api" first.`);
    process.exit(1);
  }

  const uptime = JSON.parse(await readFile(uptimePath, 'utf-8')) as NormalizedUptimeExport;
  const transaction = JSON.parse(await readFile(tmsPath, 'utf-8')) as NormalizedTransactionExport;

  const http: NormalizedHttpCheck[] = [];
  const tcp: NormalizedTcpCheck[] = [];
  const dns: NormalizedDnsCheck[] = [];
  const icmp: NormalizedIcmpCheck[] = [];
  const unsupported: NormalizedUnsupportedCheck[] = [];

  for (const c of uptime.checks) {
    switch (c.pingdomType) {
      case 'http':
      case 'httpcustom':
        http.push(c as NormalizedHttpCheck);
        break;
      case 'tcp':
        tcp.push(c as NormalizedTcpCheck);
        break;
      case 'dns':
        dns.push(c as NormalizedDnsCheck);
        break;
      case 'ping':
        icmp.push(c as NormalizedIcmpCheck);
        break;
      default:
        unsupported.push(c as NormalizedUnsupportedCheck);
    }
  }

  const stamp = () => new Date().toISOString();
  await writeFile(
    `${exportsDir}/http-checks.json`,
    JSON.stringify({ generatedAt: stamp(), totalCount: http.length, checks: http }, null, 2),
  );
  await writeFile(
    `${exportsDir}/tcp-checks.json`,
    JSON.stringify({ generatedAt: stamp(), totalCount: tcp.length, checks: tcp }, null, 2),
  );
  await writeFile(
    `${exportsDir}/dns-checks.json`,
    JSON.stringify({ generatedAt: stamp(), totalCount: dns.length, checks: dns }, null, 2),
  );
  await writeFile(
    `${exportsDir}/icmp-checks.json`,
    JSON.stringify({ generatedAt: stamp(), totalCount: icmp.length, checks: icmp }, null, 2),
  );
  await writeFile(
    `${exportsDir}/unsupported-checks.json`,
    JSON.stringify({ generatedAt: stamp(), totalCount: unsupported.length, checks: unsupported }, null, 2),
  );
  await writeFile(
    `${exportsDir}/transaction-checks.json`,
    JSON.stringify(transaction, null, 2),
  );

  console.log(`HTTP:        ${http.length}`);
  console.log(`TCP:         ${tcp.length}`);
  console.log(`DNS:         ${dns.length}`);
  console.log(`ICMP (ping): ${icmp.length}`);
  console.log(`Unsupported: ${unsupported.length}`);
  console.log(`Transaction: ${transaction.totalCount}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
