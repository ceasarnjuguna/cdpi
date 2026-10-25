// Server-side validation and append-only storage of final submissions.
//
// The request envelope is { export_json: string, consent: ConsentRecord }.
// export_json is the EXISTING final export (schema v2) as a string; it is
// stored byte-for-byte. Server metadata (receipt) is stored separately.

import rawDataset from '../src/data/cases.json' with { type: 'json' };
import manifest from './generated/manifest.json' with { type: 'json' };
import { APP_VERSION, RUBRIC_STATUS, RUBRIC_VERSION, SCHEMA_VERSION } from '../src/config.js';
import { CONSENT_VERSION, consentText, type ConsentRecord } from '../src/content/consent.js';
import { canonicalJson } from '../src/lib/canonical.js';
import type { CaseResponse, Dataset } from '../src/lib/types.js';
import { caseResponseErrors, missingItems } from '../src/lib/validation.js';
import { sha256HexBytes } from './crypto.js';
import type { ServerConfig } from './env.js';
import type { SubmissionStore } from './storage.js';

const DATASET = rawDataset as unknown as Dataset;
export const MAX_EXPORT_BYTES = 512 * 1024;
export const MAX_ENVELOPE_BYTES = 600 * 1024;
const EXPORT_FORMAT = 'cdpi-independent-labelling-export';
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

export interface Receipt {
  receipt_version: 1;
  reviewer: string;
  integrity_sha256: string;
  body_sha256: string;
  bytes: number;
  received_at: string;
  submission_path: string;
  exported_at: string;
  app_version_client: string;
  server_app_version: string;
  schema_version: number;
  dataset_version: string;
  dataset_sha256: string;
  rubric_version: string;
  rubric_sha256: string;
  consent: ConsentRecord;
  deadline: string | null;
  store: 'vercel-blob' | 'fs';
  repaired?: boolean;
}

export type SubmitResult =
  | { status: 201 | 200; body: { result: 'received' | 'already-received'; receipt: Receipt; receipt_persisted: boolean } }
  | { status: 400 | 403 | 409 | 413 | 503; body: { error: string; detail?: string[] } };

/** Public consent metadata the client needs (the hash is recomputed client-side from the same text). */
export const CONSENT_INFO = { version: CONSENT_VERSION } as const;

let consentHashCache: string | null = null;
export async function consentHash(): Promise<string> {
  return (consentHashCache ??= await sha256HexBytes(consentText()));
}

/** Validate a parsed final export for the authenticated reviewer. Returns problems (empty = valid). */
export async function validateExport(x: Record<string, unknown>, reviewer: string): Promise<string[]> {
  const p: string[] = [];
  if (x.format !== EXPORT_FORMAT) return ['not a labelling export'];
  if (x.schema_version !== SCHEMA_VERSION) p.push('unsupported schema version');
  if (x.export_type !== 'final') p.push('not a final export');
  if (x.reviewer_code !== reviewer) p.push('reviewer code does not match the signed-in reviewer');
  if (x.dataset_sha256 !== manifest.dataset_sha256 || x.dataset_version !== manifest.dataset_version)
    p.push('made for a different dataset');
  if (JSON.stringify(x.case_order) !== JSON.stringify(manifest.case_order)) p.push('case order differs from the frozen dataset');
  if (x.rubric_version !== RUBRIC_VERSION || x.rubric_sha256 !== manifest.rubric_sha256) p.push('rubric does not match the deployed rubric');
  // Report 009 (T5): status and app version were stamped but not checked.
  if (x.rubric_status !== RUBRIC_STATUS) p.push('rubric status does not match the deployed rubric');
  if (x.app_version !== APP_VERSION) p.push('made with a different version of the application');
  if (typeof x.exported_at !== 'string' || !ISO_RE.test(x.exported_at)) p.push('export time missing');

  const integrity = x.integrity as { algorithm?: string; sha256?: string } | undefined;
  const { integrity: _omit, ...body } = x;
  let actual = '';
  try {
    actual = await sha256HexBytes(canonicalJson(body));
  } catch {
    p.push('export contains unsupported values');
  }
  if (!integrity || integrity.algorithm !== 'sha256/canonical-json' || integrity.sha256 !== actual)
    p.push('integrity check failed');

  const att = x.attestation as Record<string, unknown> | undefined;
  if (!att || !['independent', 'no_tool_outputs', 'no_ai', 'local_only_understood'].every((k) => att[k] === true))
    p.push('declarations incomplete');

  const responses = x.responses;
  if (!Array.isArray(responses) || responses.length !== DATASET.cases.length) {
    p.push('responses missing or incomplete');
  } else {
    DATASET.cases.forEach((c, i) => {
      const r = responses[i] as CaseResponse;
      if (!r || r.case_id !== c.case_id) {
        p.push(`response ${i + 1} is not ${c.case_id}`);
        return;
      }
      const errs = caseResponseErrors(r, c);
      if (errs.length) p.push(...errs);
      else if (missingItems(c, r).length) p.push(`${c.case_id} is incomplete`);
    });
  }
  const comp = x.completeness as { complete?: number; total?: number } | undefined;
  if (!comp || comp.complete !== DATASET.cases.length || comp.total !== DATASET.cases.length) p.push('completeness record is not 20/20');
  return p;
}

export async function validateConsent(c: unknown): Promise<ConsentRecord | null> {
  if (!c || typeof c !== 'object') return null;
  const r = c as ConsentRecord;
  if (r.version !== CONSENT_VERSION || r.text_sha256 !== (await consentHash())) return null;
  if (typeof r.accepted_at !== 'string' || !ISO_RE.test(r.accepted_at)) return null;
  return { version: r.version, text_sha256: r.text_sha256, accepted_at: r.accepted_at };
}

/**
 * Authoritative version rule (unambiguous, documented in the protocol):
 * among a reviewer's receipts received at or before the deadline, the one
 * with the latest received_at wins; ties are broken by the larger
 * integrity_sha256. Duplicate uploads never create a new receipt.
 */
export function authoritative<T extends { received_at: string; integrity_sha256: string }>(
  receipts: T[],
  deadline: string | null,
): T | null {
  const eligible = receipts.filter((r) => !deadline || Date.parse(r.received_at) <= Date.parse(deadline));
  eligible.sort((a, b) =>
    a.received_at === b.received_at ? (a.integrity_sha256 < b.integrity_sha256 ? -1 : 1) : a.received_at < b.received_at ? -1 : 1,
  );
  return eligible.length ? eligible[eligible.length - 1] : null;
}

export async function listReceipts(store: SubmissionStore, reviewer: string): Promise<Receipt[]> {
  const objs = await store.list(`receipts/${reviewer}/`);
  const out: Receipt[] = [];
  for (const o of objs) {
    const got = await store.get(o.pathname);
    if (!got) continue;
    try {
      const r = JSON.parse(got.body) as Receipt;
      if (r.reviewer === reviewer) out.push(r);
    } catch {
      /* ignore unreadable receipt */
    }
  }
  return out;
}

export async function handleSubmission(
  cfg: ServerConfig,
  store: SubmissionStore,
  reviewer: string,
  rawEnvelope: string,
  now: () => Date = () => new Date(),
): Promise<SubmitResult> {
  if (!cfg.submissionsOpen) return { status: 403, body: { error: 'Submissions are closed.' } };
  if (cfg.deadline && now().getTime() > Date.parse(cfg.deadline))
    return { status: 403, body: { error: 'The submission deadline has passed. Please contact the researcher.' } };
  if (rawEnvelope.length > MAX_ENVELOPE_BYTES) return { status: 413, body: { error: 'Submission too large.' } };

  let env: { export_json?: unknown; consent?: unknown };
  try {
    env = JSON.parse(rawEnvelope);
  } catch {
    return { status: 400, body: { error: 'Malformed request.' } };
  }
  if (typeof env.export_json !== 'string') return { status: 400, body: { error: 'Malformed request.' } };
  const exportJson = env.export_json;
  if (exportJson.length > MAX_EXPORT_BYTES) return { status: 413, body: { error: 'Submission too large.' } };
  const consent = await validateConsent(env.consent);
  if (!consent) return { status: 400, body: { error: 'Consent to remote submission is missing or out of date.' } };

  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(exportJson);
  } catch {
    return { status: 400, body: { error: 'The submitted file is not valid JSON.' } };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return { status: 400, body: { error: 'Malformed export.' } };
  const problems = await validateExport(parsed, reviewer);
  if (problems.length) return { status: 400, body: { error: 'The submission did not pass validation.', detail: problems.slice(0, 20) } };

  const integritySha = (parsed.integrity as { sha256: string }).sha256;
  const subPath = `submissions/${reviewer}/${integritySha}.json`;

  // Version cap (count before writing a new version).
  let existing: Awaited<ReturnType<SubmissionStore['list']>>;
  try {
    existing = await store.list(`submissions/${reviewer}/`);
  } catch {
    return { status: 503, body: { error: 'Storage is temporarily unavailable. Your answers are still saved in this browser.' } };
  }
  const isDuplicate = existing.some((o) => o.pathname === subPath);
  if (!isDuplicate && existing.length >= cfg.maxVersions)
    return { status: 409, body: { error: 'The maximum number of submitted versions has been reached. Please contact the researcher.' } };

  let outcome: 'created' | 'exists';
  try {
    outcome = await store.putIfAbsent(subPath, exportJson);
  } catch {
    return { status: 503, body: { error: 'Storage is temporarily unavailable. Your answers are still saved in this browser.' } };
  }

  if (outcome === 'exists') {
    // Duplicate (retry, double click or concurrent identical upload): return the original receipt.
    const receipts = await listReceipts(store, reviewer).catch(() => [] as Receipt[]);
    const found = receipts.find((r) => r.integrity_sha256 === integritySha);
    if (found) return { status: 200, body: { result: 'already-received', receipt: found, receipt_persisted: true } };
    // Repair a receipt whose earlier write failed, using the submission's stored time.
    const stored = await store.get(subPath).catch(() => null);
    const receivedAt = stored?.uploadedAt ?? now().toISOString();
    const candidate = await makeReceipt(cfg, store, reviewer, parsed, exportJson, subPath, consent, receivedAt, true);
    const { receipt, persisted } = await writeReceipt(store, candidate);
    return { status: 200, body: { result: 'already-received', receipt, receipt_persisted: persisted } };
  }

  const candidate = await makeReceipt(cfg, store, reviewer, parsed, exportJson, subPath, consent, now().toISOString(), false);
  const { receipt, persisted } = await writeReceipt(store, candidate);
  return { status: 201, body: { result: 'received', receipt, receipt_persisted: persisted } };
}

async function makeReceipt(
  cfg: ServerConfig,
  store: SubmissionStore,
  reviewer: string,
  x: Record<string, unknown>,
  exportJson: string,
  subPath: string,
  consent: ConsentRecord,
  receivedAt: string,
  repaired: boolean,
): Promise<Receipt> {
  const r: Receipt = {
    receipt_version: 1,
    reviewer,
    integrity_sha256: (x.integrity as { sha256: string }).sha256,
    body_sha256: await sha256HexBytes(exportJson),
    bytes: new TextEncoder().encode(exportJson).length,
    received_at: receivedAt,
    submission_path: subPath,
    exported_at: String(x.exported_at),
    app_version_client: String(x.app_version),
    server_app_version: APP_VERSION,
    schema_version: Number(x.schema_version),
    dataset_version: String(x.dataset_version),
    dataset_sha256: String(x.dataset_sha256),
    rubric_version: String(x.rubric_version),
    rubric_sha256: String(x.rubric_sha256),
    consent,
    deadline: cfg.deadline,
    store: store.kind,
  };
  if (repaired) r.repaired = true;
  return r;
}

export function receiptPath(reviewer: string, integritySha: string): string {
  return `receipts/${reviewer}/${integritySha}.json`;
}

/**
 * Exactly one receipt per submitted file: the receipt path depends only on
 * the content hash and is written without overwrite. If another request
 * stored it first, the stored receipt is returned unchanged.
 */
async function writeReceipt(store: SubmissionStore, r: Receipt): Promise<{ receipt: Receipt; persisted: boolean }> {
  const path = receiptPath(r.reviewer, r.integrity_sha256);
  try {
    const outcome = await store.putIfAbsent(path, JSON.stringify(r, null, 2));
    if (outcome === 'exists') {
      // Another request stored it first: return that receipt unchanged.
      for (let attempt = 0; attempt < 5; attempt++) {
        const got = await store.get(path);
        if (got) {
          try {
            return { receipt: JSON.parse(got.body) as Receipt, persisted: true };
          } catch {
            /* not yet readable: retry */
          }
        }
        await new Promise((r) => setTimeout(r, 50 * (attempt + 1)));
      }
    }
    return { receipt: r, persisted: true };
  } catch {
    return { receipt: r, persisted: false }; // submission is authoritative; retrieval derives missing receipts
  }
}
