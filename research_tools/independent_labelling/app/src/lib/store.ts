// Session store with SYNCHRONOUS browser-local persistence, multi-tab
// protection and final-file snapshots.
//
// * Every state-changing action is written to localStorage before dispatch
//   returns, so the last keystroke is never waiting on a timer.
// * One tab holds a heartbeat lock. Other tabs open read-only and follow
//   the saved state; a tab may deliberately take over.
// * A revision counter detects a write by another tab that slipped past the
//   lock (e.g. two tabs opened at the same instant). The store then refuses
//   to overwrite and enters a "conflict" state with an explicit recovery.
// * Final JSON/CSV are stored as exact strings so re-downloads after a
//   reload are byte-identical.
//
// Nothing here leaves the browser. Browser storage can still be cleared by
// the user or expired by the browser; backups (draft export) mitigate that.

import { reducer, type Action } from './session';
import type { Dataset, Session } from './types';
import { sessionErrors } from './exchange';
import { STORAGE_PREFIX, SCHEMA_VERSION } from '../config';
import type { ConsentRecord } from '../content/consent';

export type SaveMode = 'ok' | 'unavailable' | 'readonly' | 'conflict';

export interface FinalSnapshot {
  created_at: string;
  sha256: string;
  json: string;
  csv: string;
  json_filename: string;
  csv_filename: string;
  downloaded: { json?: string; csv?: string };
}

export interface StoreStatus {
  mode: SaveMode;
  savedAt: string | null;
  /** Why the store is read-only or in conflict (for the banner). */
  reason: 'other-tab' | 'revision' | null;
  loadNotice: string | null;
}

interface Meta {
  rev: number;
  writer: string;
  at: string;
}
interface Lock {
  tab: string;
  ts: number;
}

export const LOCK_TTL_MS = 8000;
const HEARTBEAT_MS = 2500;

/** Per dataset AND per signed-in reviewer, so identities can never mix answers. */
export function baseKey(dataset: Dataset, reviewer: string): string {
  return `${STORAGE_PREFIX}:v${SCHEMA_VERSION}:${dataset.dataset_sha256.slice(0, 16)}:${reviewer}`;
}

export const LAST_REVIEWER_KEY = `${STORAGE_PREFIX}:last-reviewer`;

export type SubmissionState =
  | { state: 'idle' }
  | { state: 'sending'; at: string }
  | { state: 'received'; at: string; receipt: { integrity_sha256: string; received_at: string }; duplicate: boolean; persisted: boolean }
  | { state: 'failed'; at: string; message: string; detail: string[]; retryable: boolean };

function safeGet(k: string): string | null {
  try {
    return localStorage.getItem(k);
  } catch {
    return null;
  }
}
function safeSet(k: string, v: string): boolean {
  try {
    localStorage.setItem(k, v);
    return true;
  } catch {
    return false;
  }
}
function safeRemove(k: string) {
  try {
    localStorage.removeItem(k);
  } catch {
    /* ignore */
  }
}
function parse<T>(raw: string | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export function storageWorks(): boolean {
  const k = `${STORAGE_PREFIX}:probe`;
  if (!safeSet(k, '1')) return false;
  safeRemove(k);
  return true;
}

export interface StoreOptions {
  dataset: Dataset;
  reviewer: string;
  fresh: () => Session;
  tabId?: string;
  now?: () => number;
}

export class SessionStore {
  readonly key: string;
  readonly tabId: string;
  private state: Session;
  private status: StoreStatus;
  private rev = 0;
  private final: FinalSnapshot | null;
  private consent: ConsentRecord | null;
  private submission: SubmissionState;
  private listeners = new Set<() => void>();
  private timer: ReturnType<typeof setInterval> | undefined;
  private readonly now: () => number;
  private readonly dataset: Dataset;
  private readonly fresh: () => Session;
  private version = 0; // bumps on any change, for useSyncExternalStore

  constructor(opts: StoreOptions) {
    this.dataset = opts.dataset;
    this.fresh = opts.fresh;
    this.key = baseKey(opts.dataset, opts.reviewer);
    this.tabId = opts.tabId ?? Math.random().toString(36).slice(2) + Date.now().toString(36);
    this.now = opts.now ?? Date.now;

    const available = storageWorks();
    const { session, notice } = this.readSession();
    this.state = session;
    this.rev = this.readMeta()?.rev ?? 0;
    this.final = parse<FinalSnapshot>(safeGet(`${this.key}:final`));
    this.consent = parse<ConsentRecord>(safeGet(`${this.key}:consent`));
    this.submission = parse<SubmissionState>(safeGet(`${this.key}:submission`)) ?? { state: 'idle' };
    if (this.submission.state === 'sending') this.submission = { state: 'idle' }; // interrupted send: show truthfully as not confirmed
    safeSet(LAST_REVIEWER_KEY, opts.reviewer);

    let mode: SaveMode = available ? 'ok' : 'unavailable';
    let reason: StoreStatus['reason'] = null;
    if (available) {
      const lock = parse<Lock>(safeGet(`${this.key}:lock`));
      if (lock && lock.tab !== this.tabId && this.now() - lock.ts < LOCK_TTL_MS) {
        mode = 'readonly';
        reason = 'other-tab';
      } else {
        this.writeLock();
      }
    }
    this.status = { mode, savedAt: null, reason, loadNotice: notice };
  }

  // ---------------------------------------------------------------- reads
  private readSession(): { session: Session; notice: string | null } {
    const raw = safeGet(this.key);
    if (!raw) return { session: this.fresh(), notice: null };
    const parsed = parse<Session>(raw);
    const errors = parsed ? sessionErrors(parsed, this.dataset) : ['unreadable'];
    if (!parsed || errors.length) {
      safeSet(`${this.key}:unreadable:${this.now()}`, raw); // never discard silently
      return {
        session: this.fresh(),
        notice:
          'Previously saved answers in this browser could not be read and were set aside (not deleted). If you have a backup file, use “Resume from a backup file”. Otherwise contact the researcher.',
      };
    }
    return { session: parsed, notice: null };
  }
  private readMeta(): Meta | null {
    return parse<Meta>(safeGet(`${this.key}:meta`));
  }

  // ------------------------------------------------------- subscriptions
  subscribe = (fn: () => void) => {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  };
  getSession = () => this.state;
  getStatus = () => this.status;
  getFinal = () => this.final;
  getConsent = () => this.consent;
  getSubmission = () => this.submission;
  canWrite = () => this.status.mode === 'ok' || this.status.mode === 'unavailable';
  getVersion = () => this.version;
  private emit() {
    this.version++;
    this.listeners.forEach((l) => l());
  }

  // ------------------------------------------------------------- writing
  private writeLock() {
    safeSet(`${this.key}:lock`, JSON.stringify({ tab: this.tabId, ts: this.now() } satisfies Lock));
  }

  /** Persist synchronously. Returns false (and changes mode) if it must not write. */
  private persist(): boolean {
    if (this.status.mode === 'readonly' || this.status.mode === 'conflict') return false;
    if (this.status.mode === 'unavailable') return false;
    const meta = this.readMeta();
    if (meta && meta.rev !== this.rev && meta.writer !== this.tabId) {
      this.status = { ...this.status, mode: 'conflict', reason: 'revision' };
      return false;
    }
    const nextRev = (meta?.rev ?? this.rev) + 1;
    const at = new Date(this.now()).toISOString();
    const ok =
      safeSet(this.key, JSON.stringify(this.state)) &&
      safeSet(`${this.key}:meta`, JSON.stringify({ rev: nextRev, writer: this.tabId, at } satisfies Meta));
    if (!ok) {
      this.status = { ...this.status, mode: 'unavailable', savedAt: null };
      return false;
    }
    this.rev = nextRev;
    this.status = { ...this.status, savedAt: at };
    return true;
  }

  dispatch = (a: Action) => {
    const mode = this.status.mode;
    if ((mode === 'readonly' || mode === 'conflict') && a.type !== 'go') return; // never overwrite
    this.state = reducer(this.state, a);
    if (a.type !== 'go' || mode === 'ok') this.persist();
    this.emit();
  };

  // --------------------------------------------------------- final files
  setFinal(snap: FinalSnapshot | null) {
    if (this.status.mode !== 'ok' && this.status.mode !== 'unavailable') return;
    const prev = this.final;
    if (prev && !snap) safeSet(`${this.key}:final-superseded:${prev.created_at}`, JSON.stringify(prev));
    this.final = snap;
    if (snap) safeSet(`${this.key}:final`, JSON.stringify(snap));
    else safeRemove(`${this.key}:final`);
    this.emit();
  }
  markDownloaded(kind: 'json' | 'csv') {
    if (!this.final) return;
    this.final = { ...this.final, downloaded: { ...this.final.downloaded, [kind]: new Date(this.now()).toISOString() } };
    safeSet(`${this.key}:final`, JSON.stringify(this.final));
    this.emit();
  }

  // ------------------------------------------- consent and submission state
  /** Consent to remote submission, stored outside the response export. */
  setConsent(c: ConsentRecord | null) {
    if (!this.canWrite()) return;
    this.consent = c;
    if (c) safeSet(`${this.key}:consent`, JSON.stringify(c));
    else safeRemove(`${this.key}:consent`);
    this.emit();
  }
  setSubmission(s: SubmissionState) {
    if (!this.canWrite()) return;
    this.submission = s;
    safeSet(`${this.key}:submission`, JSON.stringify(s));
    this.emit();
  }

  // ---------------------------------------------------- multi-tab events
  /** Take over editing in this tab (the other tab becomes read-only). */
  takeOver() {
    this.reloadFromStorage();
    this.writeLock();
    this.status = { ...this.status, mode: storageWorks() ? 'ok' : 'unavailable', reason: null };
    this.emit();
  }
  /** Conflict recovery: discard this tab's unsaved view and load what is saved. */
  loadLatest() {
    this.takeOver();
  }
  /** Conflict recovery: deliberately keep this tab's answers, overwriting the saved copy. */
  keepThisTab() {
    this.rev = this.readMeta()?.rev ?? this.rev;
    this.writeLock();
    this.status = { ...this.status, mode: 'ok', reason: null };
    this.persist();
    this.emit();
  }
  private reloadFromStorage() {
    this.state = this.readSession().session;
    this.rev = this.readMeta()?.rev ?? 0;
    this.final = parse<FinalSnapshot>(safeGet(`${this.key}:final`));
    this.consent = parse<ConsentRecord>(safeGet(`${this.key}:consent`));
    this.submission = parse<SubmissionState>(safeGet(`${this.key}:submission`)) ?? { state: 'idle' };
  }

  /** Handle a `storage` event from another tab. */
  onStorage = (e: StorageEvent) => {
    if (!e.key || !e.key.startsWith(this.key)) return;
    if (e.key === `${this.key}:lock`) {
      const lock = parse<Lock>(e.newValue);
      if (lock && lock.tab !== this.tabId && this.status.mode === 'ok') {
        this.status = { ...this.status, mode: 'readonly', reason: 'other-tab' };
        this.emit();
      }
      return;
    }
    if (this.status.mode === 'readonly' && e.key !== `${this.key}:meta`) {
      this.reloadFromStorage(); // follow the editing tab
      this.emit();
    }
  };

  start() {
    window.addEventListener('storage', this.onStorage);
    this.timer = setInterval(() => {
      if (this.status.mode === 'ok') {
        const lock = parse<Lock>(safeGet(`${this.key}:lock`));
        if (lock && lock.tab !== this.tabId && this.now() - lock.ts < LOCK_TTL_MS) {
          this.status = { ...this.status, mode: 'readonly', reason: 'other-tab' };
          this.emit();
        } else this.writeLock();
      }
    }, HEARTBEAT_MS);
    const release = () => {
      const lock = parse<Lock>(safeGet(`${this.key}:lock`));
      if (lock?.tab === this.tabId) safeRemove(`${this.key}:lock`);
    };
    window.addEventListener('pagehide', release);
    return () => {
      clearInterval(this.timer);
      window.removeEventListener('storage', this.onStorage);
      window.removeEventListener('pagehide', release);
      release();
    };
  }

  // -------------------------------------------------------------- resets
  replace(session: Session) {
    if (this.status.mode !== 'ok' && this.status.mode !== 'unavailable') return;
    if (this.final) this.setFinal(null); // imported answers make old final files outdated
    this.state = session;
    this.persist();
    this.emit();
  }
  clearAll() {
    if (this.status.mode !== 'ok' && this.status.mode !== 'unavailable') return;
    if (this.final) this.setFinal(null);
    this.setConsent(null);
    this.setSubmission({ state: 'idle' });
    safeRemove(this.key);
    safeRemove(`${this.key}:meta`);
    this.rev = 0;
    this.state = this.fresh();
    this.persist();
    this.emit();
  }
  dismissLoadNotice() {
    this.status = { ...this.status, loadNotice: null };
    this.emit();
  }
}
