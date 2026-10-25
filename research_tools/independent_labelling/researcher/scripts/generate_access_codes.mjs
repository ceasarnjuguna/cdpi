#!/usr/bin/env node
// RESEARCHER-ONLY. Generates reviewer access codes and the server-side
// configuration. NOT RUN for production until deployment is authorised.
//
//   node researcher/scripts/generate_access_codes.mjs --ids RV-A7,RV-K2 --confirm-create-credentials
//
// Output:
//  * researcher/private/access-codes-<timestamp>.txt   codes to deliver (git-ignored; delete after delivery)
//  * stdout: values to paste into Vercel environment variables (Production only):
//      ACCESS_PEPPER, SESSION_SECRET, REVIEWER_ACCESS (hashes only, never codes)
// Codes: 5 groups of 5 Crockford Base32 characters (~125 bits), e.g. K7Q2M-9KXPH-4HDVA-…
import { createHmac, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford: no I, L, O, U
export const normalise = (c) => c.toUpperCase().replace(/[\s-]/g, '');
export function makeCode(bytes = randomBytes(25)) {
  const chars = [...bytes].map((b) => ALPHABET[b % 32]).join(''); // 256 % 32 == 0: unbiased
  return chars.match(/.{5}/g).join('-');
}
export function hashCode(pepper, code) {
  return createHmac('sha256', pepper).update(normalise(code)).digest('hex');
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const ids = (process.argv[process.argv.indexOf('--ids') + 1] || '').split(',').filter(Boolean);
  if (!process.argv.includes('--confirm-create-credentials') || ids.length === 0) {
    console.error('Refusing: pass --ids RV-A7,RV-K2 and --confirm-create-credentials (only when deployment is authorised).');
    process.exit(2);
  }
  if (ids.some((i) => !/^[A-Za-z0-9][A-Za-z0-9_-]{1,23}$/.test(i)) || new Set(ids).size !== ids.length) {
    console.error('Reviewer IDs must be unique pseudonyms like RV-A7.');
    process.exit(2);
  }
  const pepper = randomBytes(32).toString('base64url');
  const sessionSecret = randomBytes(32).toString('base64url');
  const codes = ids.map((id) => ({ id, code: makeCode() }));
  const access = codes.map(({ id, code }) => ({ id, hash: hashCode(pepper, code) }));
  const root = join(dirname(fileURLToPath(import.meta.url)), '..', 'private');
  mkdirSync(root, { recursive: true });
  const file = join(root, `access-codes-${new Date().toISOString().replace(/[:.]/g, '')}.txt`);
  writeFileSync(
    file,
    `PRIVATE: deliver each code to ONE reviewer through a separate channel, then delete this file.\n\n${codes.map((c) => `${c.id}: ${c.code}`).join('\n')}\n`,
    { flag: 'wx', mode: 0o600 },
  );
  console.log(`Codes written to ${file} (mode 600).\n`);
  console.log('Set these as Vercel Production environment variables (Sensitive):');
  console.log(`ACCESS_PEPPER=${pepper}`);
  console.log(`SESSION_SECRET=${sessionSecret}`);
  console.log(`REVIEWER_ACCESS=${JSON.stringify(access)}`);
}
