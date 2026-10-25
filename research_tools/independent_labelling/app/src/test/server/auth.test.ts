// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createLimiter, normaliseCode, verifyAccessCode } from '../../../server/access';
import { readConfig, ConfigError } from '../../../server/env';
import { gate } from '../../../server/gate';
import { limiter, sessionPost } from '../../../server/handlers';
import { issueToken, verifyToken } from '../../../server/session';
import { cookieFor, get, post, setupEnv, TEST_CODES, type Env } from './helpers';

// Report 010: the 0.4.0 release build is final, so the unfinished-instrument guard below is exercised
// against a simulated unfinished consent (a pending value, so not final). The real build's finality is
// asserted, unmocked, in src/test/release.test.ts.
vi.mock('../../../src/content/consent', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/content/consent')>();
  return {
    ...real,
    consentText: () => `${real.consentText()}\n[TO BE SUPPLIED: simulated pending value]`,
    consentFinal: () => false,
    instrumentFinal: () => false,
  };
});

let env: Env;
beforeEach(async () => {
  env = await setupEnv();
  limiter.reset('unknown');
});
afterEach(() => env.cleanup());

describe('session tokens', () => {
  it('issues a token bound to the pseudonym and verifies it', async () => {
    const { token } = await issueToken(env.cfg, 'RV-TEST-A');
    const p = await verifyToken(env.cfg, token);
    expect(p?.sub).toBe('RV-TEST-A');
    expect(p!.exp - p!.iat).toBe(14 * 86400);
  });

  it('rejects tampered, expired, wrong-version, revoked and malformed tokens', async () => {
    const { token } = await issueToken(env.cfg, 'RV-TEST-A');
    const [v, payload, sig] = token.split('.');
    const forged = JSON.parse(Buffer.from(payload, 'base64url').toString());
    forged.sub = 'RV-TEST-B';
    const forgedPayload = Buffer.from(JSON.stringify(forged)).toString('base64url');
    expect(await verifyToken(env.cfg, `${v}.${forgedPayload}.${sig}`)).toBeNull();
    expect(await verifyToken(env.cfg, token.slice(0, -2) + 'AA')).toBeNull();
    expect(await verifyToken(env.cfg, token, Date.now() + 15 * 86400_000)).toBeNull();
    expect(await verifyToken({ ...env.cfg, tokenVersion: '2' }, token)).toBeNull();
    expect(await verifyToken({ ...env.cfg, reviewers: env.cfg.reviewers.filter((r) => r.id !== 'RV-TEST-A') }, token)).toBeNull();
    expect(await verifyToken({ ...env.cfg, sessionSecret: 'another-secret-another-secret-xxxxxx' }, token)).toBeNull();
    for (const bad of ['', 'abc', 'v1..', 'v2.a.b', 'v1.!!.!!', 'x'.repeat(5000)]) expect(await verifyToken(env.cfg, bad)).toBeNull();
  });
});

describe('access codes', () => {
  it('maps each code to its own pseudonym, tolerant of spaces, hyphens and case', async () => {
    expect(await verifyAccessCode(env.cfg, TEST_CODES['RV-TEST-A'])).toBe('RV-TEST-A');
    expect(await verifyAccessCode(env.cfg, TEST_CODES['RV-TEST-B'].toLowerCase().replace(/-/g, ' '))).toBe('RV-TEST-B');
    expect(normaliseCode(' ab-cd ef ')).toBe('ABCDEF');
  });

  it('rejects wrong, short, non-string and near-miss codes', async () => {
    for (const c of ['', 'short', 'TEST-ONLY-ALPHA-7Q2M-9KXP-4HDW', null, 42, { code: 'x' }])
      expect(await verifyAccessCode(env.cfg, c)).toBeNull();
  });

  it('throttles repeated failures per client and globally', () => {
    const l = createLimiter(3, 60_000, 5);
    for (let i = 0; i < 3; i++) l.fail('ip1', 1000);
    expect(l.check('ip1', 2000).allowed).toBe(false);
    expect(l.check('ip1', 2000).retryAfterSec).toBeGreaterThan(0);
    expect(l.check('ip2', 2000).allowed).toBe(true);
    l.fail('ip2', 2000);
    l.fail('ip3', 2000);
    expect(l.check('ip4', 2000).allowed).toBe(false); // global cap reached
    expect(l.check('ip1', 62_000).allowed).toBe(true); // window passed
  });

  it('sign-in sets a secure HttpOnly SameSite=Strict cookie and never echoes the code', async () => {
    const log = vi.spyOn(console, 'log');
    const err = vi.spyOn(console, 'error');
    const res = await sessionPost(post('/api/session', JSON.stringify({ code: TEST_CODES['RV-TEST-A'] })));
    expect(res.status).toBe(200);
    const cookie = res.headers.get('set-cookie')!;
    expect(cookie).toMatch(/^__Host-cdpi_session=v1\./);
    for (const a of ['HttpOnly', 'SameSite=Strict', 'Secure', 'Path=/', 'Max-Age=1209600']) expect(cookie).toContain(a);
    const body = await res.text();
    expect(body).toContain('RV-TEST-A');
    expect(body).not.toContain(TEST_CODES['RV-TEST-A']);
    for (const call of [...log.mock.calls, ...err.mock.calls]) expect(JSON.stringify(call)).not.toContain('ALPHA');
  });

  it('wrong codes get a uniform 401, then 429 after repeated failures', async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 9; i++) {
      const r = await sessionPost(post('/api/session', JSON.stringify({ code: `WRONG-CODE-${i}-XXXXXXXXXXXX` }), undefined, { 'x-forwarded-for': '203.0.113.9' }));
      statuses.push(r.status);
      if (r.status === 401) expect(await r.json()).toEqual({ error: 'That access code was not recognised.' });
    }
    expect(statuses.slice(0, 8).every((s) => s === 401)).toBe(true);
    expect(statuses[8]).toBe(429);
    limiter.reset('203.0.113.9');
  }, 15_000);

  it('refuses cross-site sign-in requests', async () => {
    const r = await sessionPost(
      post('/api/session', JSON.stringify({ code: TEST_CODES['RV-TEST-A'] }), undefined, { origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' }),
    );
    expect(r.status).toBe(403);
  });
});

describe('access gate (middleware)', () => {
  const PROTECTED = [
    '/', '/index.html', '/assets/index-abc123.js', '/assets/index-abc123.css', '/assets/index-abc123.js.map',
    '/src/data/cases.json', '/RUBRIC-v0.2.md', '/RUBRIC-v1.0.md', '/anything', '/api/me', '/api/submit',
    '/login/../assets/index-abc123.js', '/login/%2e%2e/assets/index-abc123.js', '/login/..%2fassets/index.js',
    '/%61ssets/index.js', '//assets/index.js', '/LOGIN/', '/login/../index.html', '/login/login.js.map', '/login/other.js',
  ];

  it('blocks every non-public path without a session', async () => {
    for (const p of PROTECTED) {
      const html = await gate(get(p));
      const js = await gate(get(p, undefined, '*/*'));
      expect(html, p).not.toBe('next');
      expect(js, p).not.toBe('next');
      const r = js as Response;
      expect([401, 302], p).toContain(r.status);
      expect(r.headers.get('cache-control')).toBe('no-store');
    }
  });

  it('redirects page navigations to the sign-in page', async () => {
    const r = (await gate(get('/'))) as Response;
    expect(r.status).toBe(302);
    expect(r.headers.get('location')).toBe('/login/');
    expect(((await gate(get('/api/me', undefined, 'application/json'))) as Response).status).toBe(401);
  });

  it('serves only the exact public sign-in files', async () => {
    for (const p of ['/login', '/login/', '/login/index.html', '/login/login.js', '/login/login.css', '/robots.txt'])
      expect(await gate(get(p)), p).toBe('next');
    expect(await gate(post('/api/session', '{}'))).toBe('next');
    expect(await gate(new Request('https://review.example.test/api/session', { method: 'GET' }))).not.toBe('next');
  });

  it('lets a valid session through, but not with tampered or suspicious paths', async () => {
    const cookie = await cookieFor(env.cfg, 'RV-TEST-A');
    for (const p of ['/', '/assets/index-abc123.js', '/api/me']) expect(await gate(get(p, cookie)), p).toBe('next');
    expect(await gate(get('/login/..%2fassets/x.js', cookie))).not.toBe('next');
    // Always alter the last signature character (replacing it with a fixed 'x' was a no-op when it already was 'x').
    expect(await gate(get('/', cookie.replace(/.$/, (c) => (c === 'x' ? 'y' : 'x'))))).not.toBe('next');
  });

  it('fails closed when the server is not configured', async () => {
    const { resetConfigForTests } = await import('../../../server/handlers');
    resetConfigForTests(null);
    const saved = { ...process.env };
    delete process.env.SESSION_SECRET;
    const r = (await gate(get('/'))) as Response;
    expect(r.status).toBe(503);
    process.env = saved;
  });

  it('refuses simulated storage and insecure cookies on Vercel', () => {
    const base = { SESSION_SECRET: 'x'.repeat(40), ACCESS_PEPPER: 'y'.repeat(40), REVIEWER_ACCESS: JSON.stringify([{ id: 'RV-A7', hash: 'a'.repeat(64) }]) };
    expect(() => readConfig({ ...base, SUBMISSION_STORE: 'fs:/tmp/x', VERCEL: '1' })).toThrow(ConfigError);
    expect(() => readConfig({ ...base, COOKIE_SECURE: 'false', VERCEL_ENV: 'preview' })).toThrow(ConfigError);
    expect(readConfig(base).store).toEqual({ kind: 'vercel-blob' });
    expect(() => readConfig({ ...base, REVIEWER_ACCESS: '[{"id":"bad id","hash":"x"}]' })).toThrow(ConfigError);
  });

  it('refuses to run an unfinished instrument as a Vercel production deployment (Report 009)', async () => {
    const base = { SESSION_SECRET: 'x'.repeat(40), ACCESS_PEPPER: 'y'.repeat(40), REVIEWER_ACCESS: JSON.stringify([{ id: 'RV-A7', hash: 'a'.repeat(64) }]) };
    const deadline = { SUBMISSION_DEADLINE: '2026-12-01T23:59:00Z' };
    // The current build is unfinished: consent values are still pending.
    const { instrumentFinal, consentFinal, consentText } = await import('../../../src/content/consent');
    expect(consentFinal()).toBe(false);
    expect(consentText()).toContain('[TO BE SUPPLIED:');
    expect(instrumentFinal()).toBe(false);
    expect(() => readConfig({ ...base, ...deadline, VERCEL: '1', VERCEL_ENV: 'production' })).toThrow(/instrument not final/);
    // Preview deployments and local runs may test the unfinished instrument.
    expect(readConfig({ ...base, VERCEL: '1', VERCEL_ENV: 'preview' }).store.kind).toBe('vercel-blob');
    expect(readConfig(base).store.kind).toBe('vercel-blob');
    // An explicitly marked TEST project may run it in its production environment.
    expect(() => readConfig({ ...base, VERCEL: '1', VERCEL_ENV: 'production', UNFINISHED_INSTRUMENT_TEST_ONLY: 'true' })).not.toThrow();
    // A final instrument still needs a deadline in production.
    expect(() => readConfig({ ...base, VERCEL: '1', VERCEL_ENV: 'production' }, true)).toThrow(/SUBMISSION_DEADLINE is required/);
    expect(readConfig({ ...base, ...deadline, VERCEL: '1', VERCEL_ENV: 'production' }, true).deadline).toBe(deadline.SUBMISSION_DEADLINE);
  });

  it('fails closed (503) at the gate when production runs an unfinished instrument', async () => {
    const { resetConfigForTests } = await import('../../../server/handlers');
    resetConfigForTests(null);
    const saved = { ...process.env };
    const complete = {
      SESSION_SECRET: 'x'.repeat(40),
      ACCESS_PEPPER: 'y'.repeat(40),
      REVIEWER_ACCESS: JSON.stringify([{ id: 'RV-A7', hash: 'a'.repeat(64) }]),
      SUBMISSION_DEADLINE: '2026-12-01T23:59:00Z',
      VERCEL: '1',
    };
    Object.assign(process.env, complete, { VERCEL_ENV: 'preview' });
    expect(((await gate(get('/'))) as Response).status).toBe(302); // configured: unauthenticated → sign-in
    resetConfigForTests(null);
    Object.assign(process.env, { VERCEL_ENV: 'production' });
    const r = (await gate(get('/'))) as Response;
    expect(r.status).toBe(503);
    const api = (await gate(post('/api/session', JSON.stringify({ code: 'x' })))) as Response | 'next';
    // The sign-in endpoint is public at the gate; its handler reads the same config and fails closed too.
    if (api === 'next') {
      const res = await sessionPost(post('/api/session', JSON.stringify({ code: 'TEST-ONLY-ALPHA-7Q2M-9KXP-4HDV' })));
      expect(res.status).toBe(503);
    } else expect(api.status).toBe(503);
    process.env = saved;
    resetConfigForTests(env.cfg);
  });
});
