// @vitest-environment node
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import manifest from '../../../server/generated/manifest.json';
import { meGet, submitPost } from '../../../server/handlers';
import { authoritative, handleSubmission, type Receipt } from '../../../server/submission';
import { buildManifest } from '../../../scripts/gen-manifest.mjs';
import { CONSENT_VERSION } from '../../content/consent';
import { canonicalJson, sha256Hex } from '../../lib/canonical';
import { cookieFor, envelope, finalExportJson, get, post, setupEnv, type Env } from './helpers';

let env: Env;
beforeEach(async () => {
  env = await setupEnv();
});
afterEach(() => env.cleanup());

const files = (sub: string) => {
  try {
    return readdirSync(join(env.dir, sub)).sort();
  } catch {
    return [];
  }
};

async function submitAs(reviewer: string, exportJson: string, cookieReviewer = reviewer) {
  const cookie = await cookieFor(env.cfg, cookieReviewer);
  return submitPost(post('/api/submit', await envelope(exportJson), cookie));
}

/** Re-sign an export after mutating it (so only the targeted rule fails). */
async function resign(exportJson: string, mutate: (x: Record<string, unknown>) => void): Promise<string> {
  const x = JSON.parse(exportJson);
  mutate(x);
  const { integrity: _i, ...body } = x;
  x.integrity = { algorithm: 'sha256/canonical-json', sha256: await sha256Hex(canonicalJson(body)) };
  return JSON.stringify(x);
}

describe('manifest', () => {
  it('matches the frozen dataset and deployed rubric', () => {
    const { note: _n, ...fresh } = buildManifest();
    const { note: _m, ...stored } = manifest;
    expect(stored).toEqual(fresh);
    expect(manifest.dataset_sha256).toBe('2cbe44b81c8ca0079dfae1be314988e03f0dc3f7aa27135fa2629e00f1d2474e');
  });
});

describe('valid submission', () => {
  it('stores the export byte-for-byte with a separate receipt', async () => {
    const json = await finalExportJson('RV-TEST-A');
    const res = await submitAs('RV-TEST-A', json);
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.result).toBe('received');
    expect(body.receipt_persisted).toBe(true);
    const sha = JSON.parse(json).integrity.sha256;
    expect(files('submissions/RV-TEST-A')).toEqual([`${sha}.json`]);
    expect(readFileSync(join(env.dir, 'submissions/RV-TEST-A', `${sha}.json`), 'utf8')).toBe(json); // exact bytes
    const receipt: Receipt = JSON.parse(readFileSync(join(env.dir, 'receipts/RV-TEST-A', `${sha}.json`), 'utf8'));
    expect(receipt).toMatchObject({
      reviewer: 'RV-TEST-A',
      integrity_sha256: sha,
      dataset_sha256: manifest.dataset_sha256,
      rubric_sha256: manifest.rubric_sha256,
      consent: { version: CONSENT_VERSION },
      store: 'fs',
    });
    expect(receipt.body_sha256).toBe(await sha256Hex(json));
    expect(Object.keys(receipt)).not.toContain('ip');
    expect(JSON.stringify(receipt)).not.toMatch(/user-agent|x-forwarded|cookie/i);
  });

  it('returns the original receipt for a duplicate upload without storing anything new', async () => {
    const json = await finalExportJson('RV-TEST-A');
    const first = await (await submitAs('RV-TEST-A', json)).json();
    const second = await submitAs('RV-TEST-A', json);
    expect(second.status).toBe(200);
    const b = await second.json();
    expect(b.result).toBe('already-received');
    expect(b.receipt).toEqual(first.receipt);
    expect(files('submissions/RV-TEST-A')).toHaveLength(1);
    expect(files('receipts/RV-TEST-A')).toHaveLength(1);
  });

  it('handles concurrent identical uploads as one submission and one receipt', async () => {
    const json = await finalExportJson('RV-TEST-A');
    const results = await Promise.all(Array.from({ length: 6 }, () => submitAs('RV-TEST-A', json)));
    const statuses = results.map((r) => r.status).sort();
    expect(statuses.filter((s) => s === 201)).toHaveLength(1);
    const receipts = await Promise.all(results.map(async (r) => (await r.json()).receipt));
    expect(new Set(receipts.map((r) => JSON.stringify(r))).size).toBe(1);
    expect(files('submissions/RV-TEST-A')).toHaveLength(1);
    expect(files('receipts/RV-TEST-A')).toHaveLength(1);
  });

  it('keeps every resubmitted version (append-only) and picks the latest unambiguously', async () => {
    const v1 = await finalExportJson('RV-TEST-A', '2026-10-21T12:00:00.000Z');
    const v2 = await finalExportJson('RV-TEST-A', '2026-10-21T13:00:00.000Z', ' Revised.');
    const t1 = new Date('2026-10-21T12:00:05.000Z');
    const t2 = new Date('2026-10-21T13:00:05.000Z');
    expect((await handleSubmission(env.cfg, env.store, 'RV-TEST-A', await envelope(v1), () => t1)).status).toBe(201);
    expect((await handleSubmission(env.cfg, env.store, 'RV-TEST-A', await envelope(v2), () => t2)).status).toBe(201);
    expect(files('submissions/RV-TEST-A')).toHaveLength(2);
    const me = await (await meGet(get('/api/me', await cookieFor(env.cfg, 'RV-TEST-A'), 'application/json'))).json();
    expect(me.submissions).toHaveLength(2);
    expect(me.submissions.filter((s: { authoritative: boolean }) => s.authoritative)).toEqual([
      expect.objectContaining({ integrity_sha256: JSON.parse(v2).integrity.sha256 }),
    ]);
  });

  it('competing resubmissions in the same instant resolve deterministically', async () => {
    const v1 = await finalExportJson('RV-TEST-A', '2026-10-21T12:00:00.000Z', ' One.');
    const v2 = await finalExportJson('RV-TEST-A', '2026-10-21T12:00:00.001Z', ' Two.');
    const t = new Date('2026-10-21T14:00:00.000Z');
    await Promise.all([v1, v2].map(async (v) => handleSubmission(env.cfg, env.store, 'RV-TEST-A', await envelope(v), () => t)));
    const rs = [JSON.parse(v1).integrity.sha256, JSON.parse(v2).integrity.sha256].map((s) => ({ received_at: t.toISOString(), integrity_sha256: s }));
    const a = authoritative(rs, null)!;
    const b = authoritative([...rs].reverse(), null)!;
    expect(a.integrity_sha256).toBe(b.integrity_sha256);
    expect(a.integrity_sha256).toBe([...rs].map((r) => r.integrity_sha256).sort()[1]);
  });

  it('ignores versions received after the deadline when choosing the authoritative one', () => {
    const rs = [
      { received_at: '2026-11-01T10:00:00.000Z', integrity_sha256: 'a'.repeat(64) },
      { received_at: '2026-11-03T10:00:00.000Z', integrity_sha256: 'b'.repeat(64) },
    ];
    expect(authoritative(rs, '2026-11-02T00:00:00.000Z')!.integrity_sha256).toBe('a'.repeat(64));
  });
});

describe('rejections', () => {
  it('binds submissions to the signed-in pseudonym (no cross-reviewer submission)', async () => {
    const asB = await finalExportJson('RV-TEST-B');
    const res = await submitAs('RV-TEST-B', asB, 'RV-TEST-A');
    expect(res.status).toBe(400);
    expect((await res.json()).detail).toContain('reviewer code does not match the signed-in reviewer');
    expect(files('submissions/RV-TEST-B')).toHaveLength(0);
    expect(files('submissions/RV-TEST-A')).toHaveLength(0);
  });

  const cases: [string, (x: Record<string, unknown>) => void, string][] = [
    ['different dataset', (x) => (x.dataset_sha256 = '0'.repeat(64)), 'made for a different dataset'],
    ['reordered cases', (x) => (x.case_order = [...(x.case_order as string[])].reverse()), 'case order differs from the frozen dataset'],
    ['different rubric', (x) => (x.rubric_sha256 = 'f'.repeat(64)), 'rubric does not match the deployed rubric'],
    ['provisional rubric status', (x) => (x.rubric_status = 'provisional'), 'rubric status does not match the deployed rubric'],
    ['different app version', (x) => (x.app_version = '0.0.0-other'), 'made with a different version of the application'],
    ['draft', (x) => (x.export_type = 'draft'), 'not a final export'],
    [
      'primary category out of rubric precedence (C primary, B additional)',
      (x) => {
        const r = (x.responses as Record<string, unknown>[])[0];
        Object.assign(r, { primary_category: 'C', additional_categories: ['B'], acl_rules: ['R1'] });
      },
      'CASE-001 is incomplete',
    ],
    ['incomplete case', (x) => ((x.responses as { explanation: string }[])[4].explanation = 'short'), 'CASE-005 is incomplete'],
    ['missing case', (x) => (x.responses as unknown[]).pop(), 'responses missing or incomplete'],
    ['unknown field', (x) => ((x.responses as Record<string, unknown>[])[0].hint = 'x'), 'unknown field hint'],
    ['declarations', (x) => ((x.attestation as Record<string, boolean>).no_ai = false), 'declarations incomplete'],
    [
      'same entry under O3 and O4',
      (x) => {
        const r = (x.responses as Record<string, unknown>[])[0];
        Object.assign(r, {
          opposing_shadow_present: 'yes',
          opposing_shadowed_rules: ['R2'],
          opposing_shadowing_rules: ['R1'],
          redundancy_present: 'yes',
          redundant_rules: ['R2'],
          redundancy_covering_rules: ['R1'],
        });
      },
      'CASE-001 is incomplete',
    ],
  ];
  for (const [name, mutate, expected] of cases) {
    it(`rejects: ${name}`, async () => {
      const json = await resign(await finalExportJson('RV-TEST-A'), mutate);
      const res = await submitAs('RV-TEST-A', json);
      expect(res.status).toBe(400);
      expect(JSON.stringify(await res.json())).toContain(expected);
      expect(files('submissions/RV-TEST-A')).toHaveLength(0);
    });
  }

  it('rejects a tampered export whose integrity hash no longer matches', async () => {
    const x = JSON.parse(await finalExportJson('RV-TEST-A'));
    x.responses[0].primary_category = 'B';
    const res = await submitAs('RV-TEST-A', JSON.stringify(x));
    expect((await res.json()).detail).toContain('integrity check failed');
  });

  it('rejects malformed, oversize, consent-less and stale-consent requests', async () => {
    const cookie = await cookieFor(env.cfg, 'RV-TEST-A');
    expect((await submitPost(post('/api/submit', 'not json', cookie))).status).toBe(400);
    expect((await submitPost(post('/api/submit', JSON.stringify({ export_json: 5 }), cookie))).status).toBe(400);
    expect((await submitPost(post('/api/submit', await envelope('{"x":'), cookie))).status).toBe(400);
    expect((await submitPost(post('/api/submit', 'x'.repeat(700 * 1024), cookie))).status).toBe(413);
    const json = await finalExportJson('RV-TEST-A');
    expect((await submitPost(post('/api/submit', await envelope(json, null), cookie))).status).toBe(400);
    const stale = { version: 'consent-v0', text_sha256: 'a'.repeat(64), accepted_at: '2026-10-21T09:00:00.000Z' };
    expect((await submitPost(post('/api/submit', await envelope(json, stale), cookie))).status).toBe(400);
  });

  it('requires a session inside the Function itself and refuses cross-site posts', async () => {
    const json = await finalExportJson('RV-TEST-A');
    expect((await submitPost(post('/api/submit', await envelope(json)))).status).toBe(401);
    const cookie = await cookieFor(env.cfg, 'RV-TEST-A');
    const xsite = post('/api/submit', await envelope(json), cookie, { origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' });
    expect((await submitPost(xsite)).status).toBe(403);
  });

  it('closes after the deadline or when submissions are closed', async () => {
    const json = await finalExportJson('RV-TEST-A');
    const late = await handleSubmission({ ...env.cfg, deadline: '2026-10-01T00:00:00.000Z' }, env.store, 'RV-TEST-A', await envelope(json));
    expect(late.status).toBe(403);
    const closed = await handleSubmission({ ...env.cfg, submissionsOpen: false }, env.store, 'RV-TEST-A', await envelope(json));
    expect(closed.status).toBe(403);
  });

  it('caps the number of stored versions', async () => {
    const cfg = { ...env.cfg, maxVersions: 2 };
    for (let i = 0; i < 2; i++)
      expect((await handleSubmission(cfg, env.store, 'RV-TEST-A', await envelope(await finalExportJson('RV-TEST-A', `2026-10-21T12:0${i}:00.000Z`)))).status).toBe(201);
    const third = await handleSubmission(cfg, env.store, 'RV-TEST-A', await envelope(await finalExportJson('RV-TEST-A', '2026-10-21T12:09:00.000Z')));
    expect(third.status).toBe(409);
  });
});

describe('storage failures and recovery', () => {
  it('reports a storage outage without storing anything, then succeeds on retry', async () => {
    const json = await finalExportJson('RV-TEST-A');
    env.store.failNextWrites = 1;
    const first = await submitAs('RV-TEST-A', json);
    expect(first.status).toBe(503);
    expect((await first.json()).error).toMatch(/still saved in this browser/);
    expect(files('submissions/RV-TEST-A')).toHaveLength(0);
    expect((await submitAs('RV-TEST-A', json)).status).toBe(201);
  });

  it('survives a failed receipt write and repairs the receipt on retry', async () => {
    const json = await finalExportJson('RV-TEST-A');
    env.store.failWritesMatching = /^receipts\//;
    const first = await submitAs('RV-TEST-A', json);
    expect(first.status).toBe(201);
    expect((await first.json()).receipt_persisted).toBe(false);
    expect(files('submissions/RV-TEST-A')).toHaveLength(1);
    expect(files('receipts/RV-TEST-A')).toHaveLength(0);
    env.store.failWritesMatching = null;
    const retry = await submitAs('RV-TEST-A', json);
    const b = await retry.json();
    expect(retry.status).toBe(200);
    expect(b.result).toBe('already-received');
    expect(b.receipt.repaired).toBe(true);
    expect(files('receipts/RV-TEST-A')).toHaveLength(1);
  });
});

describe('reviewer isolation', () => {
  it('/api/me returns only the signed-in reviewer’s own receipts', async () => {
    await submitAs('RV-TEST-A', await finalExportJson('RV-TEST-A'));
    await submitAs('RV-TEST-B', await finalExportJson('RV-TEST-B'));
    const meA = await (await meGet(get('/api/me', await cookieFor(env.cfg, 'RV-TEST-A'), 'application/json'))).json();
    const meB = await (await meGet(get('/api/me', await cookieFor(env.cfg, 'RV-TEST-B'), 'application/json'))).json();
    expect(meA.reviewer).toBe('RV-TEST-A');
    expect(meA.submissions).toHaveLength(1);
    expect(meB.submissions).toHaveLength(1);
    expect(meA.submissions[0].integrity_sha256).not.toBe(meB.submissions[0].integrity_sha256);
    expect(JSON.stringify(meA)).not.toContain('RV-TEST-B');
    expect((await meGet(get('/api/me', undefined, 'application/json'))).status).toBe(401);
  });
});
