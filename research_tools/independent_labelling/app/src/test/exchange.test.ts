import { describe, expect, it } from 'vitest';
import { PRACTICE } from '../data/practice';
import { buildExport, CSV_COLUMNS, exportFilename, parseImport, toCsv } from '../lib/exchange';
import { DATASET } from '../lib/dataset';
import { newSession, reducer } from '../lib/session';
import type { Session } from '../lib/types';
import { completeResponse } from './fixtures';

const T0 = '2026-10-19T09:00:00.000Z';
const RUBRIC_SHA = 'f'.repeat(64);

function readySession(): Session {
  let s = newSession(DATASET, T0);
  s = reducer(s, { type: 'setReviewer', code: 'RV-07' });
  for (const k of ['independent', 'no_tool_outputs', 'no_ai', 'local_only_understood'] as const)
    s = reducer(s, { type: 'setAttestation', patch: { [k]: true }, now: T0 });
  for (const p of PRACTICE) {
    s = { ...s, practice: { ...s.practice, [p.case.case_id]: completeResponse(p.case.case_id) } };
    s = reducer(s, { type: 'submitPractice', caseId: p.case.case_id, now: T0 });
  }
  const responses: Session['responses'] = {};
  DATASET.cases.forEach((c, i) => {
    responses[c.case_id] = completeResponse(c.case_id, {
      explanation: i === 0 ? '  Leading spaces, "quotes", commas, newlines\nand ünïcødé — kept exactly.  ' : `Explanation for ${c.case_id}.`,
      ...(i === 1 ? { primary_category: 'CANNOT_DETERMINE', cannot_determine_reason: 'Unclear wildcard semantics here.' } : {}),
      ...(i === 2
        ? { primary_category: 'B', additional_categories: ['C', 'D'], acl_rules: ['R1', 'R-implicit'], opposing_shadow_present: 'yes', opposing_shadowed_rules: ['R2'], opposing_shadowing_rules: ['R1'] }
        : {}),
    });
  });
  return { ...s, responses };
}

describe('export', () => {
  it('records reviewer, rubric, dataset and timestamps', async () => {
    const e = await buildExport(readySession(), DATASET, 'final', RUBRIC_SHA, '2026-10-19T12:00:00.000Z');
    expect(e.reviewer_code).toBe('RV-07');
    expect(e.rubric_version).toBe('RUBRIC-v1.0');
    expect(e.rubric_status).toBe('approved');
    expect(e.rubric_sha256).toBe(RUBRIC_SHA);
    expect(e.dataset_sha256).toBe(DATASET.dataset_sha256);
    expect(e.dataset_version).toBe(DATASET.dataset_version);
    expect(e.exported_at).toBe('2026-10-19T12:00:00.000Z');
    expect(e.case_order).toEqual(DATASET.cases.map((c) => c.case_id));
    expect(e.responses).toHaveLength(20);
    expect(e.completeness).toEqual({ complete: 20, total: 20, incomplete_case_ids: [] });
    expect(e.integrity.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(e)).not.toMatch(/"[a-z_]*(score|correct|pair_id|stratum|expected|truth)[a-z_]*":/i);
  });

  it('refuses a final export with incomplete cases but allows a draft', async () => {
    const s = readySession();
    delete s.responses['CASE-005'];
    await expect(buildExport(s, DATASET, 'final', RUBRIC_SHA, T0)).rejects.toThrow();
    const d = await buildExport(s, DATASET, 'draft', RUBRIC_SHA, T0);
    expect(d.completeness.incomplete_case_ids).toEqual(['CASE-005']);
  });

  it('names files with code, type and timestamp', async () => {
    const e = await buildExport(readySession(), DATASET, 'final', RUBRIC_SHA, '2026-10-19T12:34:56.789Z');
    expect(exportFilename(e, 'json')).toBe('cdpi-review-RV-07-FINAL-20261019-123456Z.json');
    expect(exportFilename(e, 'csv')).toMatch(/\.csv$/);
  });
});

describe('import round trip', () => {
  it('restores every answer exactly as entered', async () => {
    const s = readySession();
    const e = await buildExport(s, DATASET, 'draft', RUBRIC_SHA, T0);
    const res = await parseImport(JSON.stringify(e, null, 2), DATASET);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.session.responses).toEqual(s.responses);
    expect(res.session.practice).toEqual(s.practice);
    expect(res.session.reviewer_code).toBe('RV-07');
    expect(res.session.attestation).toEqual(s.attestation);
    expect(res.session.responses['CASE-001'].explanation).toBe(s.responses['CASE-001'].explanation);
  });

  it('rejects a modified file', async () => {
    const e = await buildExport(readySession(), DATASET, 'draft', RUBRIC_SHA, T0);
    const tampered = JSON.parse(JSON.stringify(e));
    tampered.responses[0].primary_category = 'B';
    const res = await parseImport(JSON.stringify(tampered), DATASET);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.errors.join()).toMatch(/Integrity check failed/);
  });

  it('rejects a file for a different dataset', async () => {
    const e = await buildExport(readySession(), DATASET, 'draft', RUBRIC_SHA, T0);
    const other = { ...DATASET, dataset_sha256: '0'.repeat(64) };
    const res = await parseImport(JSON.stringify(e), other);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.errors.join()).toMatch(/different set of cases/);
  });

  it('rejects non-JSON and foreign JSON', async () => {
    expect((await parseImport('not json', DATASET)).ok).toBe(false);
    expect((await parseImport('{"hello":1}', DATASET)).ok).toBe(false);
  });

  it('rejects schema violations even with a valid integrity hash', async () => {
    const e = await buildExport(readySession(), DATASET, 'draft', RUBRIC_SHA, T0);
    const { integrity: _i, ...body } = JSON.parse(JSON.stringify(e));
    body.responses[0].acl_rules = ['R999'];
    const { canonicalJson, sha256Hex } = await import('../lib/canonical');
    const forged = { ...body, integrity: { algorithm: 'sha256/canonical-json', sha256: await sha256Hex(canonicalJson(body)) } };
    const res = await parseImport(JSON.stringify(forged), DATASET);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.errors.join()).toMatch(/unknown ACL rule/);
  });
});

describe('CSV', () => {
  it('has one row per case with escaped free text', async () => {
    const e = await buildExport(readySession(), DATASET, 'final', RUBRIC_SHA, T0);
    const csv = toCsv(e);
    expect(csv.startsWith('﻿' + CSV_COLUMNS.join(','))).toBe(true);
    // header + 20 rows (row 1 has an embedded newline inside quotes)
    const records = parseCsv(csv.slice(1));
    expect(records).toHaveLength(21);
    const header = records[0];
    const row = (i: number) => Object.fromEntries(header.map((h, j) => [h, records[i][j]]));
    expect(row(1).explanation).toBe(e.responses[0].explanation);
    expect(row(1).reviewer_code).toBe('RV-07');
    expect(row(1).case_id).toBe('CASE-001');
    expect(row(2).primary_category).toBe('CANNOT_DETERMINE');
    expect(row(3).additional_categories).toBe('C;D');
    expect(row(3).acl_rules).toBe('R1;R-implicit');
    expect(row(20).export_sha256).toBe(e.integrity.sha256);
    expect(row(20).dataset_sha256).toBe(DATASET.dataset_sha256);
  });
});

/** Minimal RFC 4180 parser for assertions. */
function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) {
      if (ch === '"' && text[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') q = false;
      else cell += ch;
    } else if (ch === '"') q = true;
    else if (ch === ',') {
      row.push(cell);
      cell = '';
    } else if (ch === '\r' && text[i + 1] === '\n') {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
      i++;
    } else cell += ch;
  }
  return rows;
}
