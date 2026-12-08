/**
 * Shared output configuration for the migration pipeline.
 *
 * Resolves the Checkly account name in this order:
 *   1. CHECKLY_ACCOUNT_NAME env variable
 *   2. .account-name cache file
 *   3. Interactive prompt (writes cache for subsequent pipeline steps)
 *
 * Returns the output root path: ./checkly-migrated/<account-name>
 */

import { readFile, writeFile } from 'fs/promises';
import { existsSync } from 'fs';
import * as readline from 'readline';

const CACHE_FILE = './.account-name';
let cachedOutputRoot: string | null = null;

function prompt(question: string): Promise<string> {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => {
    rl.question(question, (answer) => {
      rl.close();
      resolve(answer.trim());
    });
  });
}

function sanitizeAccountName(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
}

export async function getOutputRoot(): Promise<string> {
  if (cachedOutputRoot) return cachedOutputRoot;

  let raw = process.env.CHECKLY_ACCOUNT_NAME?.trim() || '';

  if (!raw && existsSync(CACHE_FILE)) {
    const cached = (await readFile(CACHE_FILE, 'utf-8')).trim();
    if (cached) raw = cached;
  }

  if (!raw) raw = await prompt('Enter account name (e.g. acme): ');

  if (!raw) {
    console.error('Account name is required. Set CHECKLY_ACCOUNT_NAME in .env or pass it when prompted.');
    process.exit(1);
  }

  const accountName = sanitizeAccountName(raw);
  console.log(`Using account name: ${accountName}`);

  await writeFile(CACHE_FILE, accountName, 'utf-8');

  cachedOutputRoot = `./checkly-migrated/${accountName}`;
  return cachedOutputRoot;
}

export async function getAccountName(): Promise<string> {
  const root = await getOutputRoot();
  return root.split('/').pop()!;
}

export async function getExportsDir(): Promise<string> {
  const root = await getOutputRoot();
  return `${root}/exports`;
}
