// Same-origin API client. The only network calls the app makes:
// GET /api/me, POST /api/submit (explicit Submit only), DELETE /api/session.

import type { ConsentRecord } from '../content/consent';

export interface SubmissionSummary {
  received_at: string;
  integrity_sha256: string;
  exported_at: string;
  authoritative: boolean;
}

export interface Me {
  reviewer: string;
  session_expires_at: string;
  submissions_open: boolean;
  deadline: string | null;
  max_versions: number;
  storage_ok: boolean;
  consent: { version: string };
  submissions: SubmissionSummary[];
}

export interface ReceiptView {
  reviewer: string;
  integrity_sha256: string;
  received_at: string;
  exported_at: string;
}

export type MeResult = { ok: true; me: Me } | { ok: false; reason: 'unauthenticated' | 'network' | 'server' };

export type SubmitResult =
  | { ok: true; duplicate: boolean; receipt: ReceiptView; persisted: boolean }
  | { ok: false; status: number; message: string; detail: string[]; retryable: boolean };

async function withTimeout<T>(ms: number, f: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try {
    return await f(ctl.signal);
  } finally {
    clearTimeout(t);
  }
}

export async function fetchMe(): Promise<MeResult> {
  try {
    const res = await withTimeout(15_000, (signal) =>
      fetch('/api/me', { credentials: 'same-origin', headers: { accept: 'application/json' }, signal }),
    );
    if (res.status === 401) return { ok: false, reason: 'unauthenticated' };
    if (!res.ok) return { ok: false, reason: 'server' };
    return { ok: true, me: (await res.json()) as Me };
  } catch {
    return { ok: false, reason: 'network' };
  }
}

export async function submitFinal(exportJson: string, consent: ConsentRecord): Promise<SubmitResult> {
  try {
    const res = await withTimeout(30_000, (signal) =>
      fetch('/api/submit', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ export_json: exportJson, consent }),
        signal,
      }),
    );
    let body: Record<string, unknown> = {};
    try {
      body = await res.json();
    } catch {
      /* non-JSON error */
    }
    if (res.ok) {
      return {
        ok: true,
        duplicate: body.result === 'already-received',
        receipt: body.receipt as ReceiptView,
        persisted: body.receipt_persisted !== false,
      };
    }
    return {
      ok: false,
      status: res.status,
      message:
        res.status === 401
          ? 'Your session has expired. Sign in again with your access code; your answers are still saved in this browser.'
          : String(body.error ?? 'The submission was not accepted.'),
      detail: Array.isArray(body.detail) ? (body.detail as string[]) : [],
      retryable: res.status >= 500 || res.status === 429 || res.status === 401,
    };
  } catch {
    return {
      ok: false,
      status: 0,
      message: 'Could not reach the server. Your answers are still saved in this browser.',
      detail: [],
      retryable: true,
    };
  }
}

export async function signOut(): Promise<void> {
  try {
    await fetch('/api/session', { method: 'DELETE', credentials: 'same-origin', headers: { 'content-type': 'application/json' } });
  } catch {
    /* ignore */
  }
}
