// Access-code verification and failed-attempt throttling.
//
// Codes are high-entropy (~100+ bits) so guessing is infeasible even
// without throttling; throttling and a fixed failure delay add defence in
// depth. The in-memory limiter is per Function instance (best effort on
// serverless): a Vercel WAF rate-limit rule on /api/session is recommended
// at deployment. Raw codes are never logged or stored.

import { hmacHex, timingSafeEqualHex } from './crypto.js';
import type { ServerConfig } from './env.js';

export function normaliseCode(code: string): string {
  return code.toUpperCase().replace(/[\s-]/g, '');
}

/** Returns the reviewer pseudonym for a valid code, else null. Constant work per entry. */
export async function verifyAccessCode(cfg: ServerConfig, code: unknown): Promise<string | null> {
  if (typeof code !== 'string') return null;
  const norm = normaliseCode(code);
  if (norm.length < 16 || norm.length > 128) return null;
  const h = await hmacHex(cfg.accessPepper, norm);
  let match: string | null = null;
  for (const r of cfg.reviewers) {
    if (timingSafeEqualHex(h, r.hash) && match === null) match = r.id; // no early exit
  }
  return match;
}

export interface Limiter {
  check(key: string, now?: number): { allowed: boolean; retryAfterSec: number };
  fail(key: string, now?: number): void;
  reset(key: string): void;
}

/** Sliding-window failure limiter: MAX failures per WINDOW per client, plus a global cap. */
export function createLimiter(max = 8, windowMs = 15 * 60_000, globalMax = 200): Limiter {
  const fails = new Map<string, number[]>();
  const global: number[] = [];
  const prune = (arr: number[], now: number) => {
    while (arr.length && now - arr[0] > windowMs) arr.shift();
  };
  return {
    check(key, now = Date.now()) {
      const arr = fails.get(key) ?? [];
      prune(arr, now);
      prune(global, now);
      if (arr.length >= max || global.length >= globalMax) {
        const oldest = arr.length >= max ? arr[0] : global[0];
        return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((oldest + windowMs - now) / 1000)) };
      }
      return { allowed: true, retryAfterSec: 0 };
    },
    fail(key, now = Date.now()) {
      const arr = fails.get(key) ?? [];
      arr.push(now);
      fails.set(key, arr);
      global.push(now);
      if (fails.size > 5000) fails.clear(); // bound memory
    },
    reset(key) {
      fails.delete(key);
    },
  };
}

/** Client key for throttling. Not stored or logged. */
export function clientKey(request: Request): string {
  const fwd = request.headers.get('x-forwarded-for');
  return (fwd ? fwd.split(',')[0] : request.headers.get('x-real-ip') ?? 'unknown').trim().slice(0, 64);
}
