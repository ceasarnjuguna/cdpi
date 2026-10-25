// Server configuration from environment variables. Server-only: never
// imported by the client bundle (enforced by tests and the leak scanner).
//
// Required in a deployment:
//   SESSION_SECRET    >= 32 random bytes (hex/base64), signs session cookies
//   ACCESS_PEPPER     >= 32 random bytes, keys the access-code hashes
//   REVIEWER_ACCESS   JSON [{"id":"RV-A7","hash":"<hex HMAC-SHA256(pepper, normalised code)>"}]
// Optional:
//   TOKEN_VERSION        bump to invalidate every session (default "1")
//   SESSION_DAYS         default 14
//   SUBMISSIONS_OPEN     "false" closes submission
//   SUBMISSION_DEADLINE  ISO timestamp; later submissions are refused
//   MAX_VERSIONS         default 10 per reviewer
//   COOKIE_SECURE        "false" only for the local http test server
//   SUBMISSION_STORE     "vercel-blob" (default) or "fs:<dir>" (simulated;
//                        refused whenever running on Vercel)
//   UNFINISHED_INSTRUMENT_TEST_ONLY
//                        "true" lets a TEST project's production deployment
//                        run an unfinished instrument (never set it on the
//                        study project; see below)
//
// Unfinished-instrument guard (Report 009): a Vercel PRODUCTION deployment
// refuses to start (fail closed, 503 everywhere) while the consent still has
// researcher-supplied values missing or a non-final version, while the rubric
// is not approved, or without SUBMISSION_DEADLINE. Preview deployments and the
// local test server are unaffected, so the instrument can be tested before it
// is final, but real responses cannot be collected with it by accident.

import { instrumentFinal } from '../src/content/consent.js';

export interface ReviewerEntry {
  id: string;
  hash: string;
}

export interface ServerConfig {
  sessionSecret: string;
  accessPepper: string;
  reviewers: ReviewerEntry[];
  tokenVersion: string;
  sessionDays: number;
  submissionsOpen: boolean;
  deadline: string | null;
  maxVersions: number;
  cookieSecure: boolean;
  store: { kind: 'vercel-blob' } | { kind: 'fs'; dir: string };
}

export class ConfigError extends Error {}

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{1,23}$/;

export function readConfig(env: Record<string, string | undefined> = process.env, instrumentIsFinal: boolean = instrumentFinal()): ServerConfig {
  const need = (k: string) => {
    const v = env[k];
    if (!v) throw new ConfigError(`missing ${k}`);
    return v;
  };
  const sessionSecret = need('SESSION_SECRET');
  const accessPepper = need('ACCESS_PEPPER');
  if (sessionSecret.length < 32 || accessPepper.length < 32) throw new ConfigError('secrets too short');
  let reviewers: ReviewerEntry[];
  try {
    reviewers = JSON.parse(need('REVIEWER_ACCESS'));
  } catch {
    throw new ConfigError('REVIEWER_ACCESS is not valid JSON');
  }
  if (!Array.isArray(reviewers) || reviewers.length === 0) throw new ConfigError('REVIEWER_ACCESS empty');
  const ids = new Set<string>();
  for (const r of reviewers) {
    if (!r || !ID_RE.test(r.id) || !/^[0-9a-f]{64}$/.test(r.hash)) throw new ConfigError('bad REVIEWER_ACCESS entry');
    if (ids.has(r.id)) throw new ConfigError('duplicate reviewer id');
    ids.add(r.id);
  }
  const deadline = env.SUBMISSION_DEADLINE || null;
  if (deadline && Number.isNaN(Date.parse(deadline))) throw new ConfigError('bad SUBMISSION_DEADLINE');
  if (env.VERCEL_ENV === 'production' && env.UNFINISHED_INSTRUMENT_TEST_ONLY !== 'true') {
    if (!instrumentIsFinal) throw new ConfigError('instrument not final (consent values, consent version or rubric status): refusing production');
    if (!deadline) throw new ConfigError('SUBMISSION_DEADLINE is required in production');
  }

  const storeSpec = env.SUBMISSION_STORE || 'vercel-blob';
  let store: ServerConfig['store'];
  if (storeSpec === 'vercel-blob') store = { kind: 'vercel-blob' };
  else if (storeSpec.startsWith('fs:')) {
    if (env.VERCEL || env.VERCEL_ENV) throw new ConfigError('simulated store is not allowed on Vercel');
    store = { kind: 'fs', dir: storeSpec.slice(3) };
  } else throw new ConfigError('bad SUBMISSION_STORE');

  const cookieSecure = env.COOKIE_SECURE !== 'false';
  if (!cookieSecure && (env.VERCEL || env.VERCEL_ENV)) throw new ConfigError('insecure cookies are not allowed on Vercel');

  return {
    sessionSecret,
    accessPepper,
    reviewers,
    tokenVersion: env.TOKEN_VERSION || '1',
    sessionDays: Number(env.SESSION_DAYS || 14),
    submissionsOpen: env.SUBMISSIONS_OPEN !== 'false',
    deadline,
    maxVersions: Number(env.MAX_VERSIONS || 10),
    cookieSecure,
    store,
  };
}

let cfgCache: ServerConfig | null = null;
/** Cached configuration for the running instance (lazy; throws ConfigError if incomplete). */
export function getConfig(): ServerConfig {
  return (cfgCache ??= readConfig());
}
/** Tests / local server only. */
export function resetConfigForTests(cfg: ServerConfig | null) {
  cfgCache = cfg;
}

