// Request handlers behind the Vercel Functions in /api and the middleware.
// Kept here (not in /api) so tests and the local server use the same code.

import { clientKey, createLimiter, verifyAccessCode } from './access.js';
import { ConfigError, getConfig, resetConfigForTests, type ServerConfig } from './env.js';
import { json, readLimited, sameOriginWrite } from './http.js';
import { clearCookie, issueToken, requireSession, sessionCookie } from './session.js';
import { storeFor } from './storage.js';
import { authoritative, CONSENT_INFO, handleSubmission, listReceipts, MAX_ENVELOPE_BYTES } from './submission.js';

/** Re-exported so existing callers and tests keep one source of configuration. */
export const config = getConfig;
export { resetConfigForTests };

export const limiter = createLimiter();
const FAIL_DELAY_MS = 400;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function misconfigured(e: unknown): Response {
  // Never reveal configuration details to clients.
  if (e instanceof ConfigError) return json(503, { error: 'The service is not configured.' });
  throw e;
}

// ----------------------------------------------------------------- /api/session
export async function sessionPost(request: Request): Promise<Response> {
  let cfg: ServerConfig;
  try {
    cfg = config();
  } catch (e) {
    return misconfigured(e);
  }
  if (!sameOriginWrite(request)) return json(403, { error: 'Request refused.' });
  const key = clientKey(request);
  const gate = limiter.check(key);
  if (!gate.allowed)
    return json(429, { error: 'Too many attempts. Please wait and try again later.' }, { 'retry-after': String(gate.retryAfterSec) });
  const text = await readLimited(request, 2048);
  let code: unknown = null;
  try {
    code = text ? JSON.parse(text).code : null;
  } catch {
    code = null;
  }
  const reviewer = await verifyAccessCode(cfg, code);
  if (!reviewer) {
    limiter.fail(key);
    await sleep(FAIL_DELAY_MS);
    return json(401, { error: 'That access code was not recognised.' });
  }
  limiter.reset(key);
  const { token, payload } = await issueToken(cfg, reviewer);
  return json(200, { reviewer, expires_at: new Date(payload.exp * 1000).toISOString() }, { 'set-cookie': sessionCookie(cfg, token) });
}

export async function sessionDelete(request: Request): Promise<Response> {
  let cfg: ServerConfig;
  try {
    cfg = config();
  } catch (e) {
    return misconfigured(e);
  }
  if (!sameOriginWrite(request)) return json(403, { error: 'Request refused.' });
  return json(200, { signed_out: true }, { 'set-cookie': clearCookie(cfg) });
}

// ---------------------------------------------------------------------- /api/me
export async function meGet(request: Request): Promise<Response> {
  let cfg: ServerConfig;
  try {
    cfg = config();
  } catch (e) {
    return misconfigured(e);
  }
  const s = await requireSession(cfg, request);
  if (!s) return json(401, { error: 'Not signed in.' });
  let receipts: Awaited<ReturnType<typeof listReceipts>> = [];
  let storageOk = true;
  try {
    receipts = await listReceipts(storeFor(cfg), s.sub); // this reviewer's own receipts only
  } catch {
    storageOk = false;
  }
  const latest = authoritative(receipts, cfg.deadline);
  return json(200, {
    reviewer: s.sub,
    session_expires_at: new Date(s.exp * 1000).toISOString(),
    submissions_open: cfg.submissionsOpen && !(cfg.deadline && Date.now() > Date.parse(cfg.deadline)),
    deadline: cfg.deadline,
    max_versions: cfg.maxVersions,
    storage_ok: storageOk,
    consent: CONSENT_INFO,
    submissions: receipts
      .sort((a, b) => (a.received_at < b.received_at ? -1 : 1))
      .map((r) => ({
        received_at: r.received_at,
        integrity_sha256: r.integrity_sha256,
        exported_at: r.exported_at,
        authoritative: latest?.integrity_sha256 === r.integrity_sha256,
      })),
  });
}

// ------------------------------------------------------------------ /api/submit
export async function submitPost(request: Request): Promise<Response> {
  let cfg: ServerConfig;
  try {
    cfg = config();
  } catch (e) {
    return misconfigured(e);
  }
  const s = await requireSession(cfg, request); // re-validated here, not only in middleware
  if (!s) return json(401, { error: 'Not signed in.' });
  if (!sameOriginWrite(request)) return json(403, { error: 'Request refused.' });
  const raw = await readLimited(request, MAX_ENVELOPE_BYTES);
  if (raw === null) return json(413, { error: 'Submission too large.' });
  const result = await handleSubmission(cfg, storeFor(cfg), s.sub, raw);
  return json(result.status, result.body);
}
