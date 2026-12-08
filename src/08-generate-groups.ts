/**
 * Step 08 — generate CheckGroup definitions for public/private splits.
 *
 * Writes:
 *   __checks__/groups/public/group.check.ts
 *   __checks__/groups/private/group.check.ts
 *
 * Pingdom has no private concept but we still emit the private group so the
 * generated Checkly config files can reference both without conditional logic.
 */

import 'dotenv/config';
import { writeFile, mkdir } from 'fs/promises';
import { getOutputRoot } from './shared/output-config.ts';

const PUBLIC_GROUP = `import { CheckGroupV2 } from "checkly/constructs";

export const public_locations_group = new CheckGroupV2(
  "pingdom-migrated-public-checks",
  {
    name: "Pingdom Migrated Public Checks",
    activated: false,
    tags: ["migrated", "source:pingdom", "public"],
  }
);
`;

const PRIVATE_GROUP = `import { CheckGroupV2 } from "checkly/constructs";

export const private_locations_group = new CheckGroupV2(
  "pingdom-migrated-private-checks",
  {
    name: "Pingdom Migrated Private Checks",
    activated: false,
    tags: ["migrated", "source:pingdom", "private"],
  }
);
`;

async function main() {
  const base = `${await getOutputRoot()}/__checks__/groups`;
  await mkdir(`${base}/public`, { recursive: true });
  await mkdir(`${base}/private`, { recursive: true });
  await writeFile(`${base}/public/group.check.ts`, PUBLIC_GROUP, 'utf-8');
  await writeFile(`${base}/private/group.check.ts`, PRIVATE_GROUP, 'utf-8');
  console.log(`Wrote groups to ${base}/{public,private}/group.check.ts`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
