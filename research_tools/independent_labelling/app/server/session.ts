// Pseudonym-bound session tokens carried in an HttpOnly cookie.
// Token: "v1.<base64url(payload)>.<base64url(HMAC-SHA256(secret, "v1."+payload))>"

import { b64url, fromB64url, hmacKey } from './crypto.js';
import type { ServerConfig } from './env.js';

export interface SessionPayload {
  sub: string; // reviewer pseudonym
  iat: number; // seconds
  exp: number; // seconds
  tv: string; // token version
}

const enc = new TextEncoder();
const dec = new TextDecoder();

export function cookieName(cfg: ServerConfig): string {
  return cfg.cookieSecure ? '__Host-cdpi_session' : 'cdpi_session';
}

export async function issueToken(cfg: ServerConfig, sub: string, nowMs = Date.now()): Promise<{ token: string; payload: SessionPayload }> {
  const iat = Math.floor(nowMs / 1000);
  const payload: SessionPayload = { sub, iat, exp: iat + cfg.sessionDays * 86400, tv: cfg.tokenVersion };
  const body = 'v1.' + b64url(enc.encode(JSON.stringify(payload)));
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(cfg.sessionSecret), enc.encode(body)));
  return { token: `${body}.${b64url(sig)}`, payload };
}

export async function verifyToken(cfg: ServerConfig, token: string | null, nowMs = Date.now()): Promise<SessionPayload | null> {
  if (!token || token.length > 1024) return null;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return null;
  const sig = fromB64url(parts[2]);
  const raw = fromB64url(parts[1]);
  if (!sig || !raw) return null;
  // crypto.subtle.verify performs a constant-time comparison.
  const ok = await crypto.subtle.verify('HMAC', await hmacKey(cfg.sessionSecret), sig, enc.encode(`${parts[0]}.${parts[1]}`));
  if (!ok) return null;
  let p: SessionPayload;
  try {
    p = JSON.parse(dec.decode(raw));
  } catch {
    return null;
  }
  if (typeof p.sub !== 'string' || typeof p.exp !== 'number' || typeof p.iat !== 'number') return null;
  if (p.tv !== cfg.tokenVersion) return null;
  if (p.exp * 1000 <= nowMs) return null;
  if (p.iat * 1000 > nowMs + 60_000) return null; // issued in the future
  // The reviewer must still be authorised (revocation = remove from REVIEWER_ACCESS).
  if (!cfg.reviewers.some((r) => r.id === p.sub)) return null;
  return p;
}

export function readCookie(request: Request, name: string): string | null {
  const header = request.headers.get('cookie');
  if (!header) return null;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

export function sessionCookie(cfg: ServerConfig, token: string): string {
  const attrs = [`${cookieName(cfg)}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${cfg.sessionDays * 86400}`];
  if (cfg.cookieSecure) attrs.push('Secure');
  return attrs.join('; ');
}

export function clearCookie(cfg: ServerConfig): string {
  const attrs = [`${cookieName(cfg)}=`, 'Path=/', 'HttpOnly', 'SameSite=Strict', 'Max-Age=0'];
  if (cfg.cookieSecure) attrs.push('Secure');
  return attrs.join('; ');
}

/** Re-validate the session inside a Function (defence in depth). */
export async function requireSession(cfg: ServerConfig, request: Request): Promise<SessionPayload | null> {
  return verifyToken(cfg, readCookie(request, cookieName(cfg)));
}
