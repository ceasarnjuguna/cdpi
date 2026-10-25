// Reliability: synchronous persistence, multi-tab protection, final snapshots.
import { beforeEach, describe, expect, it } from 'vitest';
import { DATASET } from '../lib/dataset';
import { newSession } from '../lib/session';
import { baseKey, LOCK_TTL_MS, SessionStore, type FinalSnapshot } from '../lib/store';

const fresh = () => newSession(DATASET, '2026-10-21T09:00:00.000Z');
const KEY = baseKey(DATASET, 'RV-TEST-A');
const mk = (tabId: string, now?: () => number) => new SessionStore({ dataset: DATASET, reviewer: 'RV-TEST-A', fresh, tabId, now });

function storageEvent(key: string) {
  return new StorageEvent('storage', { key, newValue: localStorage.getItem(key) });
}

beforeEach(() => localStorage.clear());

describe('synchronous persistence', () => {
  it('writes every change to storage before dispatch returns (last keystroke is safe)', () => {
    const s = mk('tab1');
    s.dispatch({ type: 'update', kind: 'research', caseId: 'CASE-001', patch: { explanation: 'a' }, now: '2026-10-21T10:00:00.000Z' });
    s.dispatch({ type: 'update', kind: 'research', caseId: 'CASE-001', patch: { explanation: 'ab' }, now: '2026-10-21T10:00:00.100Z', countEdit: false });
    // No timers or effects have run: the saved copy already has the last keystroke.
    const saved = JSON.parse(localStorage.getItem(KEY)!);
    expect(saved.responses['CASE-001'].explanation).toBe('ab');
    expect(saved.responses['CASE-001'].edit_count).toBe(1); // a typing burst counts as one edit
    // A new store (browser reopened) restores it.
    expect(mk('tab2').getSession().responses['CASE-001'].explanation).toBe('ab');
  });

  it('keeps reviewers’ answers in separate storage keys', () => {
    const a = mk('tab1');
    a.dispatch({ type: 'update', kind: 'research', caseId: 'CASE-001', patch: { explanation: 'A answer' }, now: '2026-10-21T10:00:00.000Z' });
    const b = new SessionStore({ dataset: DATASET, reviewer: 'RV-TEST-B', fresh, tabId: 'tab9' });
    expect(b.getSession().responses['CASE-001']).toBeUndefined();
  });

  it('sets aside unreadable saved data instead of deleting it', () => {
    localStorage.setItem(KEY, '{broken');
    const s = mk('tab1');
    expect(s.getStatus().loadNotice).toMatch(/set aside/);
    expect(Object.keys(localStorage).some((k) => k.startsWith(`${KEY}:unreadable:`))).toBe(true);
  });
});

describe('multiple tabs', () => {
  it('opens a second tab read-only while the first holds the lock, and never lets it write', () => {
    const t1 = mk('tab1');
    const t2 = mk('tab2');
    expect(t1.getStatus().mode).toBe('ok');
    expect(t2.getStatus().mode).toBe('readonly');
    t2.dispatch({ type: 'update', kind: 'research', caseId: 'CASE-002', patch: { explanation: 'from tab 2' }, now: '2026-10-21T10:00:00.000Z' });
    expect(JSON.parse(localStorage.getItem(KEY)!)?.responses?.['CASE-002']).toBeUndefined();
  });

  it('read-only tab follows what the editing tab saves', () => {
    const t1 = mk('tab1');
    const t2 = mk('tab2');
    t1.dispatch({ type: 'update', kind: 'research', caseId: 'CASE-003', patch: { explanation: 'saved by tab 1' }, now: '2026-10-21T10:00:00.000Z' });
    t2.onStorage(storageEvent(KEY));
    expect(t2.getSession().responses['CASE-003'].explanation).toBe('saved by tab 1');
  });

  it('“Use this tab instead” transfers editing and makes the other tab read-only', () => {
    const t1 = mk('tab1');
    const t2 = mk('tab2');
    t2.takeOver();
    expect(t2.getStatus().mode).toBe('ok');
    t1.onStorage(storageEvent(`${KEY}:lock`));
    expect(t1.getStatus().mode).toBe('readonly');
    t2.dispatch({ type: 'update', kind: 'research', caseId: 'CASE-004', patch: { explanation: 'tab 2 now edits' }, now: '2026-10-21T10:00:00.000Z' });
    expect(JSON.parse(localStorage.getItem(KEY)!).responses['CASE-004'].explanation).toBe('tab 2 now edits');
  });

  it('detects a write from another tab that bypassed the lock and refuses to overwrite it', () => {
    const t1 = mk('tab1');
    t1.dispatch({ type: 'update', kind: 'research', caseId: 'CASE-005', patch: { explanation: 'v1' }, now: '2026-10-21T10:00:00.000Z' });
    // Simulate a racing tab writing directly (same instant, both thought they held the lock).
    const rogue = mk('tab2', () => Date.now() + LOCK_TTL_MS * 2);
    rogue.takeOver();
    rogue.dispatch({ type: 'update', kind: 'research', caseId: 'CASE-005', patch: { explanation: 'other tab' }, now: '2026-10-21T10:01:00.000Z' });
    t1.dispatch({ type: 'update', kind: 'research', caseId: 'CASE-005', patch: { explanation: 'stale tab' }, now: '2026-10-21T10:02:00.000Z' });
    expect(t1.getStatus().mode).toBe('conflict');
    expect(JSON.parse(localStorage.getItem(KEY)!).responses['CASE-005'].explanation).toBe('other tab');
    t1.loadLatest(); // recovery: load what is saved
    expect(t1.getSession().responses['CASE-005'].explanation).toBe('other tab');
    expect(t1.getStatus().mode).toBe('ok');
  });

  it('expired locks (crashed tab) do not block a new tab', () => {
    mk('tab1');
    const later = mk('tab2', () => Date.now() + LOCK_TTL_MS + 1000);
    expect(later.getStatus().mode).toBe('ok');
  });
});

describe('final snapshot', () => {
  const snap: FinalSnapshot = {
    created_at: '2026-10-21T12:00:00.000Z',
    sha256: 'a'.repeat(64),
    json: '{"exact":"bytes"}\n',
    csv: '﻿a,b\r\n',
    json_filename: 'x.json',
    csv_filename: 'x.csv',
    downloaded: {},
  };

  it('survives a reload byte-for-byte and records downloads', () => {
    const s = mk('tab1');
    s.setFinal(snap);
    s.markDownloaded('json');
    const after = mk('tab2', () => Date.now() + LOCK_TTL_MS + 1000).getFinal()!;
    expect(after.json).toBe(snap.json);
    expect(after.csv).toBe(snap.csv);
    expect(after.downloaded.json).toBeTruthy();
  });

  it('reopening editing invalidates the snapshot but keeps a superseded copy', () => {
    const s = mk('tab1');
    s.setFinal(snap);
    s.setFinal(null);
    expect(s.getFinal()).toBeNull();
    expect(localStorage.getItem(`${KEY}:final`)).toBeNull();
    expect(localStorage.getItem(`${KEY}:final-superseded:${snap.created_at}`)).toContain('exact');
  });

  it('an interrupted send is shown truthfully as not confirmed after reload', () => {
    const s = mk('tab1');
    s.setSubmission({ state: 'sending', at: '2026-10-21T12:00:00.000Z' });
    expect(mk('tab2', () => Date.now() + LOCK_TTL_MS + 1000).getSubmission().state).toBe('idle');
  });
});
