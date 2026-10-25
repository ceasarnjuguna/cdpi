// Test-only helpers for server tests. TEST identities and secrets only.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import manifest from '../../../server/generated/manifest.json';
import { hmacHex } from '../../../server/crypto';
import { normaliseCode } from '../../../server/access';
import type { ServerConfig } from '../../../server/env';
import { resetConfigForTests } from '../../../server/handlers';
import { FsStore, setStoreForTests } from '../../../server/storage';
import { issueToken, cookieName } from '../../../server/session';
import { consentHash } from '../../../server/submission';
import { CONSENT_VERSION } from '../../content/consent';
import { PRACTICE } from '../../data/practice';
import { DATASET } from '../../lib/dataset';
import { buildExport } from '../../lib/exchange';
import { newSession, reducer } from '../../lib/session';
import type { Session } from '../../lib/types';
import { completeResponse } from '../fixtures';

export const TEST_CODES = { 'RV-TEST-A': 'TEST-ONLY-ALPHA-7Q2M-9KXP-4HDV', 'RV-TEST-B': 'TEST-ONLY-BRAVO-3ZN8-6WJC-1FTR' } as const;
export const SECRET = 'test-only-session-secret-0123456789abcdef';
export const PEPPER = 'test-only-access-pepper-0123456789abcdef';

export async function testConfig(dir: string, over: Partial<ServerConfig> = {}): Promise<ServerConfig> {
  const reviewers = await Promise.all(
    Object.entries(TEST_CODES).map(async ([id, code]) => ({ id, hash: await hmacHex(PEPPER, normaliseCode(code)) })),
  );
  return {
    sessionSecret: SECRET,
    accessPepper: PEPPER,
    reviewers,
    tokenVersion: '1',
    sessionDays: 14,
    submissionsOpen: true,
    deadline: null,
    maxVersions: 10,
    cookieSecure: true,
    store: { kind: 'fs', dir },
    ...over,
  };
}

export interface Env {
  dir: string;
  cfg: ServerConfig;
  store: FsStore;
  cleanup: () => void;
}

export async function setupEnv(over: Partial<ServerConfig> = {}): Promise<Env> {
  const dir = mkdtempSync(join(tmpdir(), 'cdpi-store-'));
  const cfg = await testConfig(dir, over);
  const store = new FsStore(dir);
  resetConfigForTests(cfg);
  setStoreForTests(store);
  return {
    dir,
    cfg,
    store,
    cleanup: () => {
      resetConfigForTests(null);
      setStoreForTests(null);
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

export async function cookieFor(cfg: ServerConfig, reviewer: string): Promise<string> {
  const { token } = await issueToken(cfg, reviewer);
  return `${cookieName(cfg)}=${token}`;
}

export function completeSession(reviewer: string, explanationSuffix = ''): Session {
  let s = newSession(DATASET, '2026-10-21T09:00:00.000Z');
  s = reducer(s, { type: 'setReviewer', code: reviewer });
  for (const k of ['independent', 'no_tool_outputs', 'no_ai', 'local_only_understood'] as const)
    s = reducer(s, { type: 'setAttestation', patch: { [k]: true }, now: '2026-10-21T09:00:00.000Z' });
  for (const p of PRACTICE) {
    s = { ...s, practice: { ...s.practice, [p.case.case_id]: completeResponse(p.case.case_id) } };
    s = reducer(s, { type: 'submitPractice', caseId: p.case.case_id, now: '2026-10-21T09:00:00.000Z' });
  }
  const responses: Session['responses'] = {};
  for (const c of DATASET.cases)
    responses[c.case_id] = completeResponse(c.case_id, { explanation: `Dummy test explanation for ${c.case_id}.${explanationSuffix}` });
  return { ...s, responses };
}

export async function finalExportJson(reviewer: string, exportedAt = '2026-10-21T12:00:00.000Z', suffix = ''): Promise<string> {
  const e = await buildExport(completeSession(reviewer, suffix), DATASET, 'final', manifest.rubric_sha256, exportedAt);
  return JSON.stringify(e, null, 2) + '\n';
}

export async function consent() {
  return { version: CONSENT_VERSION, text_sha256: await consentHash(), accepted_at: '2026-10-21T09:00:00.000Z' };
}

export async function envelope(exportJson: string, c?: unknown): Promise<string> {
  return JSON.stringify({ export_json: exportJson, consent: c === undefined ? await consent() : c });
}

export function post(path: string, body: string, cookie?: string, headers: Record<string, string> = {}): Request {
  return new Request(`https://review.example.test${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      origin: 'https://review.example.test',
      'sec-fetch-site': 'same-origin',
      ...(cookie ? { cookie } : {}),
      ...headers,
    },
    body,
  });
}

export function get(path: string, cookie?: string, accept = 'text/html'): Request {
  return new Request(`https://review.example.test${path}`, { headers: { accept, ...(cookie ? { cookie } : {}) } });
}
