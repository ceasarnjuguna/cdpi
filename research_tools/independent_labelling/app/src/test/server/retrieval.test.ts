// @vitest-environment node
// The researcher's retrieval tool must pick the same authoritative version as the server.
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { authoritative } from '../../../server/submission';

const script = join(__dirname, '../../../../researcher/scripts/fetch_submissions.mjs');

describe.skipIf(!existsSync(script))('researcher retrieval rule', () => {
  it('matches the server rule on every ordering and deadline', async () => {
    const mod = (await import(/* @vite-ignore */ script)) as { authoritative: typeof authoritative };
    const rs = [
      { received_at: '2026-11-01T10:00:00.000Z', integrity_sha256: 'c'.repeat(64) },
      { received_at: '2026-11-02T10:00:00.000Z', integrity_sha256: 'a'.repeat(64) },
      { received_at: '2026-11-02T10:00:00.000Z', integrity_sha256: 'b'.repeat(64) },
      { received_at: '2026-11-05T10:00:00.000Z', integrity_sha256: 'd'.repeat(64) },
    ];
    for (const deadline of [null, '2026-11-03T00:00:00.000Z', '2026-11-01T12:00:00.000Z', '2026-10-01T00:00:00.000Z'])
      for (const order of [rs, [...rs].reverse(), [rs[2], rs[0], rs[3], rs[1]]])
        expect(mod.authoritative(order, deadline)?.integrity_sha256 ?? null).toBe(authoritative(order, deadline)?.integrity_sha256 ?? null);
  });
});

const gen = join(__dirname, '../../../../researcher/scripts/generate_access_codes.mjs');
describe.skipIf(!existsSync(gen))('access-code generator', () => {
  it('produces high-entropy codes whose hashes the server accepts', async () => {
    const { makeCode, hashCode } = (await import(/* @vite-ignore */ gen)) as { makeCode: () => string; hashCode: (p: string, c: string) => string };
    const { verifyAccessCode } = await import('../../../server/access');
    const { testConfig } = await import('./helpers');
    const codes = new Set(Array.from({ length: 200 }, () => makeCode()));
    expect(codes.size).toBe(200);
    const code = [...codes][0];
    expect(code).toMatch(/^[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){4}$/);
    const pepper = 'generator-test-pepper-0123456789abcdef';
    const cfg = { ...(await testConfig('/tmp/unused')), accessPepper: pepper, reviewers: [{ id: 'RV-GEN', hash: hashCode(pepper, code) }] };
    expect(await verifyAccessCode(cfg, code.toLowerCase())).toBe('RV-GEN');
    expect(await verifyAccessCode(cfg, [...codes][1])).toBeNull();
  });
});
