/**
 * Step 09 — scaffold the generated project's "default" resources:
 *
 *   default_resources/alertChannels.ts
 *   checkly.config.ts
 *   checkly.public.config.ts
 *   checkly.private.config.ts
 *   package.json
 *   README.md
 *   variables/{env-variables.json, secrets.json, create-variables.ts, delete-variables.ts}
 *   update-mapping.ts
 *
 * Reads:
 *   exports/pingdom-contacts.json  (optional — written here if PINGDOM_SYNC_CONTACTS=true)
 */

import 'dotenv/config';
import { writeFile, mkdir } from 'fs/promises';
import { existsSync } from 'fs';
import { clientFromEnv } from './shared/pingdom-client.ts';
import { getAccountName, getOutputRoot } from './shared/output-config.ts';

async function maybeExportContacts(outPath: string) {
  if (process.env.PINGDOM_SYNC_CONTACTS !== 'true') return null;
  try {
    const client = clientFromEnv();
    const res = await client.get<{ contacts: unknown[] }>('/alerting/contacts');
    await writeFile(outPath, JSON.stringify(res, null, 2), 'utf-8');
    return res.contacts?.length ?? 0;
  } catch (err) {
    console.warn(`  Warning: failed to fetch Pingdom contacts: ${(err as Error).message}`);
    return null;
  }
}

const ALERT_CHANNELS_TS = `import {
  EmailAlertChannel,
  // SlackAlertChannel,
  // WebhookAlertChannel,
  // OpsgenieAlertChannel,
  // PagerdutyAlertChannel,
} from "checkly/constructs";

/**
 * Edit this file to point alerts at your real channels before deploying.
 * The migrated Pingdom contacts, teams, and integrations are exported to
 * exports/pingdom-contacts.json (when PINGDOM_SYNC_CONTACTS=true) — use that
 * list to recreate the right Checkly alert channels here.
 *
 * Examples:
 *   new SlackAlertChannel("slack-alerts", { url: "https://hooks.slack.com/...", channel: "#alerts" })
 *   new WebhookAlertChannel("webhook-alerts", { name: "ops", url: "https://example.com/hook", method: "POST" })
 */

const email = new EmailAlertChannel("migrated-default-email", {
  address: "alerts@example.com",
  sendRecovery: true,
  sendFailure: true,
  sendDegraded: true,
  sslExpiry: true,
  sslExpiryThreshold: 30,
});

export const alertChannels = [email];
`;

function configTs(accountName: string, variant: 'all' | 'public' | 'private') {
  const checkMatch =
    variant === 'public'
      ? '__checks__/**/public/**/*.check.ts'
      : variant === 'private'
        ? '__checks__/**/private/**/*.check.ts'
        : '__checks__/**/**/*.check.ts';
  const suffix = variant === 'all' ? '' : `-${variant}`;
  return `import { defineConfig } from "checkly";

export default defineConfig({
  projectName: "pingdom-migrated-${accountName}${suffix}",
  logicalId: "pingdom-migrated-${accountName}${suffix}",
  checks: {
    activated: true,
    muted: false,
    runtimeId: "2025.04",
    checkMatch: "${checkMatch}",
    ignoreDirectoriesMatch: [],
  },
  cli: {
    runLocation: "us-east-1",
  },
});
`;
}

const PKG_JSON = (accountName: string) => `{
  "name": "pingdom-migration-${accountName}",
  "private": true,
  "scripts": {
    "test:public":   "npx checkly test --config=./checkly.public.config.ts --record",
    "test:private":  "npx checkly test --config=./checkly.private.config.ts --record",
    "deploy:public": "npx checkly deploy --config=./checkly.public.config.ts --force",
    "deploy:private":"npx checkly deploy --config=./checkly.private.config.ts --force",
    "create-variables": "ts-node variables/create-variables.ts",
    "delete-variables": "ts-node variables/delete-variables.ts",
    "update-mapping":   "ts-node update-mapping.ts"
  }
}
`;

const VARIABLES_EMPTY = `{
  "variables": []
}
`;

const CREATE_VARIABLES_TS = `/**
 * POSTs environment-variables.json + secrets.json to the Checkly API.
 * Requires CHECKLY_API_KEY and CHECKLY_ACCOUNT_ID in env.
 */

import 'dotenv/config';
import { readFile } from 'fs/promises';

const API = "https://api.checklyhq.com/v1";

async function main() {
  const key = process.env.CHECKLY_API_KEY;
  const account = process.env.CHECKLY_ACCOUNT_ID;
  if (!key || !account) {
    console.error('CHECKLY_API_KEY and CHECKLY_ACCOUNT_ID are required.');
    process.exit(1);
  }
  const headers = {
    Authorization: \`Bearer \${key}\`,
    'x-checkly-account': account,
    'Content-Type': 'application/json',
  };

  async function upsert(file: string, secret: boolean) {
    try {
      const raw = JSON.parse(await readFile(file, 'utf-8')) as { variables: Array<{ key: string; value: string; secret?: boolean }> };
      for (const v of raw.variables ?? []) {
        const body = JSON.stringify({ key: v.key, value: v.value, secret: secret || Boolean(v.secret), locked: false });
        const res = await fetch(\`\${API}/variables\`, { method: 'POST', headers, body });
        if (!res.ok) {
          const t = await res.text();
          console.warn(\`  \${v.key}: \${res.status} \${t.slice(0, 200)}\`);
        } else {
          console.log(\`  + \${v.key}\`);
        }
      }
    } catch (err) {
      console.warn(\`  Could not read \${file}: \${(err as Error).message}\`);
    }
  }

  await upsert('variables/env-variables.json', false);
  await upsert('variables/secrets.json', true);
}

main().catch((err) => { console.error(err); process.exit(1); });
`;

const DELETE_VARIABLES_TS = `/**
 * Deletes every variable listed in env-variables.json + secrets.json
 * from the target Checkly account.
 */

import 'dotenv/config';
import { readFile } from 'fs/promises';

const API = "https://api.checklyhq.com/v1";

async function main() {
  const key = process.env.CHECKLY_API_KEY;
  const account = process.env.CHECKLY_ACCOUNT_ID;
  if (!key || !account) {
    console.error('CHECKLY_API_KEY and CHECKLY_ACCOUNT_ID are required.');
    process.exit(1);
  }
  const headers = {
    Authorization: \`Bearer \${key}\`,
    'x-checkly-account': account,
  };

  async function delMany(file: string) {
    try {
      const raw = JSON.parse(await readFile(file, 'utf-8')) as { variables: Array<{ key: string }> };
      for (const v of raw.variables ?? []) {
        const res = await fetch(\`\${API}/variables/\${encodeURIComponent(v.key)}\`, { method: 'DELETE', headers });
        if (res.ok) console.log(\`  - \${v.key}\`);
        else console.warn(\`  \${v.key}: \${res.status}\`);
      }
    } catch (err) {
      console.warn(\`  Could not read \${file}: \${(err as Error).message}\`);
    }
  }

  await delMany('variables/env-variables.json');
  await delMany('variables/secrets.json');
}

main().catch((err) => { console.error(err); process.exit(1); });
`;

const UPDATE_MAPPING_TS = `/**
 * Backfill migration-mapping.csv with the Checkly UUID for each deployed check.
 * Matches by the migration_check_id:<pingdom-id> tag the generators attach to every check.
 */

import 'dotenv/config';
import { readFile, writeFile } from 'fs/promises';

const API = "https://api.checklyhq.com/v1";

async function main() {
  const key = process.env.CHECKLY_API_KEY;
  const account = process.env.CHECKLY_ACCOUNT_ID;
  if (!key || !account) { console.error('CHECKLY_API_KEY and CHECKLY_ACCOUNT_ID required.'); process.exit(1); }
  const headers = { Authorization: \`Bearer \${key}\`, 'x-checkly-account': account };

  const csv = await readFile('migration-mapping.csv', 'utf-8');
  const [headerLine, ...rows] = csv.split('\\n');
  const cols = headerLine.split(',');
  const idColumn = cols.indexOf('pingdom_id');
  const uuidCol = cols.indexOf('checkly_uuid');
  if (idColumn === -1 || uuidCol === -1) { console.error('migration-mapping.csv missing required columns'); process.exit(1); }

  // Fetch all checks up to 1000 at a time
  const out: string[] = [];
  const uuidByPingdomId = new Map<string, string>();
  let page = 1;
  // paginate until an empty page
  // eslint-disable-next-line no-constant-condition
  while (true) {
    const res = await fetch(\`\${API}/checks?limit=100&page=\${page}\`, { headers });
    if (!res.ok) { console.warn(\`  checks list \${page}: \${res.status}\`); break; }
    const list = (await res.json()) as Array<{ id: string; tags?: string[] }>;
    if (!Array.isArray(list) || list.length === 0) break;
    for (const c of list) {
      for (const tag of c.tags ?? []) {
        const m = tag.match(/^migration_check_id:(.+)$/);
        if (m) uuidByPingdomId.set(m[1], c.id);
      }
    }
    page += 1;
    if (list.length < 100) break;
  }

  out.push(headerLine);
  for (const row of rows) {
    if (!row.trim()) { out.push(row); continue; }
    const parts = row.split(',');
    const found = uuidByPingdomId.get(parts[idColumn]);
    if (found) parts[uuidCol] = found;
    out.push(parts.join(','));
  }
  await writeFile('migration-mapping.csv', out.join('\\n'), 'utf-8');
  console.log(\`Updated \${uuidByPingdomId.size} checkly_uuid values in migration-mapping.csv\`);
}

main().catch((err) => { console.error(err); process.exit(1); });
`;

const README = (accountName: string) => `# Checkly Project — \`${accountName}\` (migrated from Pingdom)

This folder is a self-contained Checkly project generated from a Pingdom account.
Every check is tagged \`source:pingdom\` and \`migration_check_id:<pingdom_id>\` for traceability.

## 1. Install
\`\`\`bash
npm install -g checkly
\`\`\`

## 2. Review the migration report
\`migration-report.md\` lists:
- what converted / what was skipped (and why)
- unsupported Pingdom check types (UDP, PING, SMTP, POP3, IMAP — none migrated)
- transaction-check steps that need manual review
- which checks were deactivated because they were \`down\` or \`paused\` in Pingdom

## 3. Credentials
Set these in your shell (or an \`.env\` file):
\`\`\`bash
export CHECKLY_API_KEY=cu_***
export CHECKLY_ACCOUNT_ID=00000000-0000-0000-0000-000000000000
\`\`\`

## 4. (Optional) Import env variables
\`\`\`bash
npm run create-variables
\`\`\`

## 5. Configure alert channels
Edit \`default_resources/alertChannels.ts\` — ships with a placeholder email channel.

## 6. Dry-run and deploy
\`\`\`bash
npm run test:public       # test without deploying
npm run deploy:public     # deploys all checks (groups start deactivated)
\`\`\`

## 7. Enable the group
Groups are created deactivated so nothing fires until you flip them on.
Open [Checkly → Groups](https://app.checklyhq.com/checks) and activate
\`Pingdom Migrated Public Checks\`.

## 8. Backfill UUIDs (optional)
After a successful deploy:
\`\`\`bash
npm run update-mapping
\`\`\`
This writes each deployed check's Checkly UUID into \`migration-mapping.csv\`.
`;

async function main() {
  const root = await getOutputRoot();
  const accountName = await getAccountName();

  await mkdir(`${root}/default_resources`, { recursive: true });
  await mkdir(`${root}/variables`, { recursive: true });

  await writeFile(`${root}/default_resources/alertChannels.ts`, ALERT_CHANNELS_TS, 'utf-8');

  await writeFile(`${root}/checkly.config.ts`, configTs(accountName, 'all'), 'utf-8');
  await writeFile(`${root}/checkly.public.config.ts`, configTs(accountName, 'public'), 'utf-8');
  await writeFile(`${root}/checkly.private.config.ts`, configTs(accountName, 'private'), 'utf-8');

  await writeFile(`${root}/package.json`, PKG_JSON(accountName), 'utf-8');
  await writeFile(`${root}/update-mapping.ts`, UPDATE_MAPPING_TS, 'utf-8');

  if (!existsSync(`${root}/variables/env-variables.json`)) {
    await writeFile(`${root}/variables/env-variables.json`, VARIABLES_EMPTY, 'utf-8');
  }
  if (!existsSync(`${root}/variables/secrets.json`)) {
    await writeFile(`${root}/variables/secrets.json`, VARIABLES_EMPTY, 'utf-8');
  }
  await writeFile(`${root}/variables/create-variables.ts`, CREATE_VARIABLES_TS, 'utf-8');
  await writeFile(`${root}/variables/delete-variables.ts`, DELETE_VARIABLES_TS, 'utf-8');

  await writeFile(`${root}/README.md`, README(accountName), 'utf-8');

  const contactsCount = await maybeExportContacts(`${root}/exports/pingdom-contacts.json`);
  if (contactsCount != null) {
    console.log(`Exported ${contactsCount} Pingdom contacts to exports/pingdom-contacts.json`);
  }

  console.log(`Default resources written under ${root}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
