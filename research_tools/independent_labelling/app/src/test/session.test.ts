import { describe, expect, it } from 'vitest';
import { DATASET } from '../lib/dataset';
import { newSession, reducer } from '../lib/session';

const T0 = '2026-10-19T09:00:00.000Z';
const T1 = '2026-10-19T09:05:00.000Z';
const T2 = '2026-10-19T09:10:00.000Z';

describe('session reducer', () => {
  it('records first view once and modification times on every edit', () => {
    let s = newSession(DATASET, T0);
    s = reducer(s, { type: 'view', kind: 'research', caseId: 'CASE-001', now: T0 });
    s = reducer(s, { type: 'view', kind: 'research', caseId: 'CASE-001', now: T1 });
    expect(s.responses['CASE-001'].first_viewed_at).toBe(T0);
    s = reducer(s, { type: 'update', kind: 'research', caseId: 'CASE-001', patch: { primary_category: 'B' }, now: T1 });
    s = reducer(s, { type: 'update', kind: 'research', caseId: 'CASE-001', patch: { confidence: 3 }, now: T2 });
    const r = s.responses['CASE-001'];
    expect(r.first_viewed_at).toBe(T0);
    expect(r.last_modified_at).toBe(T2);
    expect(r.edit_count).toBe(2);
    expect(r.primary_category).toBe('B');
    expect(r.confidence).toBe(3);
  });

  it('stores answers verbatim and never alters other fields', () => {
    let s = newSession(DATASET, T0);
    s = reducer(s, {
      type: 'update',
      kind: 'research',
      caseId: 'CASE-002',
      patch: { primary_category: 'A', additional_categories: ['C'], explanation: '  as typed  ' },
      now: T1,
    });
    const r = s.responses['CASE-002'];
    expect(r.additional_categories).toEqual(['C']); // not auto-cleared despite primary A
    expect(r.explanation).toBe('  as typed  ');
  });

  it('keeps practice and research answers separate', () => {
    let s = newSession(DATASET, T0);
    s = reducer(s, { type: 'update', kind: 'practice', caseId: 'PRACTICE-1', patch: { primary_category: 'B' }, now: T1 });
    expect(s.responses['PRACTICE-1']).toBeUndefined();
    expect(s.practice['PRACTICE-1'].primary_category).toBe('B');
  });

  it('timestamps the declaration only when every item is ticked', () => {
    let s = newSession(DATASET, T0);
    s = reducer(s, { type: 'setAttestation', patch: { independent: true, no_ai: true }, now: T1 });
    expect(s.attestation.attested_at).toBeNull();
    s = reducer(s, { type: 'setAttestation', patch: { no_tool_outputs: true, local_only_understood: true }, now: T2 });
    expect(s.attestation.attested_at).toBe(T2);
    s = reducer(s, { type: 'setAttestation', patch: { no_ai: false }, now: T2 });
    expect(s.attestation.attested_at).toBeNull();
  });
});
