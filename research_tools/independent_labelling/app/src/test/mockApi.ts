// Test helper: mock the same-origin API used by the client.
import { vi } from 'vitest';
import { CONSENT_VERSION } from '../content/consent';

export interface MockApi {
  reviewer: string;
  submissions: { received_at: string; integrity_sha256: string; exported_at: string; authoritative: boolean }[];
  submitStatus: number[]; // queue of statuses for successive submits (default 201)
  lastSubmitBody: string | null;
  submitCalls: number;
  meStatus: number;
  deadline: string | null;
}

export function installMockApi(reviewer = 'RV-TEST-A'): MockApi {
  const state: MockApi = { reviewer, submissions: [], submitStatus: [], lastSubmitBody: null, submitCalls: 0, meStatus: 200, deadline: null };
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input.toString();
    if (url === '/api/me') {
      if (state.meStatus !== 200) return new Response('{}', { status: state.meStatus });
      return Response.json({
        reviewer: state.reviewer,
        session_expires_at: '2026-11-04T00:00:00.000Z',
        submissions_open: true,
        deadline: state.deadline,
        max_versions: 10,
        storage_ok: true,
        consent: { version: CONSENT_VERSION },
        submissions: state.submissions,
      });
    }
    if (url === '/api/submit') {
      state.submitCalls++;
      state.lastSubmitBody = String(init?.body ?? '');
      const status = state.submitStatus.shift() ?? 201;
      if (status === 201 || status === 200) {
        const env = JSON.parse(state.lastSubmitBody);
        const x = JSON.parse(env.export_json);
        const receipt = { reviewer: state.reviewer, integrity_sha256: x.integrity.sha256, received_at: '2026-10-21T12:00:01.000Z', exported_at: x.exported_at };
        state.submissions.push({ ...receipt, authoritative: true });
        return Response.json({ result: status === 201 ? 'received' : 'already-received', receipt, receipt_persisted: true }, { status });
      }
      if (status === 0) throw new TypeError('network down');
      return Response.json({ error: 'Storage is temporarily unavailable. Your answers are still saved in this browser.' }, { status });
    }
    if (url === '/api/session') return Response.json({ signed_out: true });
    return new Response('not found', { status: 404 });
  });
  vi.stubGlobal('fetch', fetchMock);
  return state;
}
