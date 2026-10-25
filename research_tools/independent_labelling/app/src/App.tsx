import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { DocDialog, RUBRIC } from './components/DocDialog';
import { Icon } from './components/Icon';
import {
  BACKUP_REMINDER_AFTER_CASES,
  BACKUP_REMINDER_AFTER_MINUTES,
  BACKUP_REMINDER_SNOOZE_MINUTES,
  RUBRIC_STATUS,
  RUBRIC_VERSION,
  STORAGE_PREFIX,
} from './config';
import { consentText, CONSENT_VERSION } from './content/consent';
import { fetchMe, signOut, submitFinal, type Me } from './lib/api';
import { sha256Hex } from './lib/canonical';
import { DATASET, verifyDataset } from './lib/dataset';
import { buildExport, downloadText, exportFilename, parseImport, toCsv } from './lib/exchange';
import { newSession, nowIso } from './lib/session';
import { LAST_REVIEWER_KEY, SessionStore } from './lib/store';
import type { Screen, Session } from './lib/types';
import { CaseScreen, Complete, Essentials, Identity, Locked, Practice, Review, Welcome } from './screens';
import { completeCount, identityDone, practiceDone, StudyApi, StudyContext, useStudy } from './study';

// ------------------------------------------------------------------ theme
type Theme = 'light' | 'dark' | 'system';
const THEME_KEY = `${STORAGE_PREFIX}:pref:theme`;
function readTheme(): Theme {
  try {
    const t = localStorage.getItem(THEME_KEY);
    return t === 'dark' || t === 'system' ? t : 'light';
  } catch {
    return 'light';
  }
}
export function applyTheme(t: Theme) {
  document.documentElement.dataset.theme = t;
  try {
    localStorage.setItem(THEME_KEY, t);
  } catch {
    /* per-viewer convenience */
  }
}

// ------------------------------------------------------------------ boot
type Boot =
  | { state: 'checking' }
  | { state: 'error'; title: string; errors: string[]; retry?: boolean }
  | { state: 'redirect' }
  | { state: 'ready'; reviewer: string; me: Me | null; online: boolean; rubricSha: string; consentSha: string };

export default function App() {
  const [boot, setBoot] = useState<Boot>({ state: 'checking' });
  const run = useCallback(async () => {
    setBoot({ state: 'checking' });
    try {
      if (!globalThis.crypto?.subtle) throw new Error('This browser cannot run the integrity check. Please use a current browser over https.');
      const errors = await verifyDataset();
      if (errors.length) return setBoot({ state: 'error', title: 'The case data failed its integrity check', errors });
      const [rubricSha, consentSha] = await Promise.all([sha256Hex(RUBRIC), sha256Hex(consentText())]);
      const res = await fetchMe();
      if (res.ok) return setBoot({ state: 'ready', reviewer: res.me.reviewer, me: res.me, online: true, rubricSha, consentSha });
      if (res.reason === 'unauthenticated') {
        setBoot({ state: 'redirect' });
        window.location.replace('/login/');
        return;
      }
      // Server unreachable: keep working offline with the last signed-in identity on this browser.
      let last: string | null = null;
      try {
        last = localStorage.getItem(LAST_REVIEWER_KEY);
      } catch {
        last = null;
      }
      if (last) return setBoot({ state: 'ready', reviewer: last, me: null, online: false, rubricSha, consentSha });
      setBoot({ state: 'error', title: 'Could not reach the server', errors: ['Check your connection and try again.'], retry: true });
    } catch (e) {
      setBoot({ state: 'error', title: 'The application cannot start', errors: [e instanceof Error ? e.message : String(e)] });
    }
  }, []);
  useEffect(() => {
    applyTheme(readTheme());
    void run();
  }, [run]);

  if (boot.state === 'checking' || boot.state === 'redirect')
    return (
      <main className="boot" aria-busy="true">
        <p>{boot.state === 'redirect' ? 'Opening the sign-in page…' : 'Loading your workspace…'}</p>
      </main>
    );
  if (boot.state === 'error')
    return (
      <main className="narrow boot">
        <h1>{boot.title}</h1>
        <ul>
          {boot.errors.map((e, i) => (
            <li key={i}>{e}</li>
          ))}
        </ul>
        {boot.retry && (
          <button type="button" className="primary" onClick={() => void run()}>
            Try again
          </button>
        )}
      </main>
    );
  return <Study {...boot} />;
}

// ------------------------------------------------------------------ study
function screenKey(s: Screen): string {
  return 'index' in s ? `${s.name}-${s.index}` : s.name;
}

function minutesSince(iso: string | null | undefined): number {
  return iso ? (Date.now() - Date.parse(iso)) / 60_000 : Infinity;
}

function Study(props: { reviewer: string; me: Me | null; online: boolean; rubricSha: string; consentSha: string }) {
  const { reviewer, rubricSha, consentSha } = props;
  const store = useMemo(() => new SessionStore({ dataset: DATASET, reviewer, fresh: () => newSession(DATASET, nowIso()) }), [reviewer]);
  useEffect(() => store.start(), [store]);
  useSyncExternalStore(store.subscribe, store.getVersion);
  const session = store.getSession();
  const status = store.getStatus();
  const final = store.getFinal();
  const consent = store.getConsent();
  const submission = store.getSubmission();
  const [me, setMe] = useState<Me | null>(props.me);
  const [online, setOnline] = useState(props.online);
  const [docsOpen, setDocsOpen] = useState(false);
  const [breakOpen, setBreakOpen] = useState(false);
  const [importErrors, setImportErrors] = useState<string[]>([]);
  const [pending, setPending] = useState<{ session: Session; type: 'draft' | 'final' } | null>(null);
  const [snoozeUntil, setSnoozeUntil] = useState(0);
  const fileInput = useRef<HTMLInputElement>(null);
  const menuRef = useRef<HTMLDetailsElement>(null);

  // The pseudonym is bound by the server session; never typed by the reviewer.
  useEffect(() => {
    if (session.reviewer_code !== reviewer && store.canWrite()) store.dispatch({ type: 'setReviewer', code: reviewer });
  }, [session.reviewer_code, reviewer, store]);

  useEffect(() => {
    const on = () => setOnline(true);
    const off = () => setOnline(false);
    window.addEventListener('online', on);
    window.addEventListener('offline', off);
    return () => {
      window.removeEventListener('online', on);
      window.removeEventListener('offline', off);
    };
  }, []);

  // Warn before closing only if answers could not be saved locally.
  useEffect(() => {
    if (status.mode !== 'unavailable') return;
    const h = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', h);
    return () => window.removeEventListener('beforeunload', h);
  }, [status.mode]);

  const key = screenKey(session.screen);
  useEffect(() => {
    window.scrollTo(0, 0);
    document.getElementById('main-heading')?.focus({ preventScroll: true });
  }, [key]);

  const go = useCallback((screen: Screen) => store.dispatch({ type: 'go', screen }), [store]);
  const refreshMe = useCallback(async () => {
    const r = await fetchMe();
    if (r.ok) {
      setMe(r.me);
      setOnline(true);
    } else if (r.reason === 'unauthenticated') window.location.replace('/login/');
  }, []);

  const exportDraft = async () => {
    const now = nowIso();
    const e = await buildExport(store.getSession(), DATASET, 'draft', rubricSha, now);
    downloadText(exportFilename(e, 'json'), JSON.stringify(e, null, 2) + '\n', 'application/json');
    store.dispatch({ type: 'draftExported', at: now });
  };

  const send = async () => {
    const snap = store.getFinal();
    const c = store.getConsent();
    if (!snap || !c) return;
    store.setSubmission({ state: 'sending', at: nowIso() });
    const res = await submitFinal(snap.json, c);
    if (res.ok) {
      store.setSubmission({
        state: 'received',
        at: nowIso(),
        receipt: { integrity_sha256: res.receipt.integrity_sha256, received_at: res.receipt.received_at },
        duplicate: res.duplicate,
        persisted: res.persisted,
      });
      void refreshMe();
      go({ name: 'complete' });
    } else {
      store.setSubmission({ state: 'failed', at: nowIso(), message: res.message, detail: res.detail, retryable: res.retryable });
    }
  };

  const submit = async () => {
    if (!consent || consent.version !== CONSENT_VERSION || consent.text_sha256 !== consentSha) return;
    const now = nowIso();
    const e = await buildExport(store.getSession(), DATASET, 'final', rubricSha, now);
    store.setFinal({
      created_at: now,
      sha256: e.integrity.sha256,
      json: JSON.stringify(e, null, 2) + '\n',
      csv: toCsv(e),
      json_filename: exportFilename(e, 'json'),
      csv_filename: exportFilename(e, 'csv'),
      downloaded: {},
    });
    store.dispatch({ type: 'finalExported', at: now });
    await send();
  };

  const downloadFinal = (kind: 'json' | 'csv') => {
    const f = store.getFinal();
    if (!f) return;
    if (kind === 'json') downloadText(f.json_filename, f.json, 'application/json');
    else downloadText(f.csv_filename, f.csv, 'text/csv;charset=utf-8');
    store.markDownloaded(kind);
  };

  const reopenEditing = () => {
    store.setFinal(null); // the outdated snapshot is kept locally as superseded, never silently reused
    store.setSubmission({ state: 'idle' });
  };

  const resetLocal = () => {
    store.clearAll();
    go({ name: 'intro' });
  };

  const onImportFile = async (file: File | undefined) => {
    setImportErrors([]);
    if (fileInput.current) fileInput.current.value = '';
    if (!file) return;
    if (file.size > 5_000_000) return setImportErrors(['The file is too large to be a backup from this application.']);
    const res = await parseImport(await file.text(), DATASET);
    if (!res.ok) return setImportErrors(res.errors);
    if (res.session.reviewer_code !== reviewer)
      return setImportErrors([`This backup belongs to reviewer ${res.session.reviewer_code}, not ${reviewer}.`]);
    setPending({ session: res.session, type: res.exportType });
  };

  const locked = !!final;
  const done = completeCount(session, DATASET);
  const total = DATASET.cases.length;

  // Unobtrusive backup reminder (never during setup, never after submission).
  const changedSinceBackup = Object.values(session.responses).filter(
    (r) => r.edit_count > 0 && r.last_modified_at && (!session.last_draft_export_at || r.last_modified_at > session.last_draft_export_at),
  ).length;
  const showReminder =
    !final &&
    Date.now() > snoozeUntil &&
    (status.mode === 'unavailable' ||
      changedSinceBackup >= BACKUP_REMINDER_AFTER_CASES ||
      (changedSinceBackup > 0 && minutesSince(session.last_draft_export_at ?? session.started_at) >= BACKUP_REMINDER_AFTER_MINUTES));

  const api: StudyApi = {
    dataset: DATASET,
    store,
    session,
    status,
    reviewer,
    me,
    online,
    final,
    consent,
    consentSha,
    submission,
    locked,
    dispatch: store.dispatch,
    go,
    exportDraft,
    submit,
    retrySubmit: send,
    reopenEditing,
    downloadFinal,
    resetLocal,
    openDocs: () => setDocsOpen(true),
    openBreak: () => setBreakOpen(true),
    refreshMe,
  };

  const s = session.screen;
  const researchOpen = identityDone(session) && practiceDone(session);
  let body: JSX.Element;
  switch (s.name) {
    case 'intro':
      body = <Welcome />;
      break;
    case 'identity':
      body = <Identity />;
      break;
    case 'guide':
      body = <Essentials />;
      break;
    case 'practice':
      body = <Practice index={Math.min(Math.max(s.index, 0), 1)} />;
      break;
    case 'case':
      body = researchOpen ? <CaseScreen index={Math.min(Math.max(s.index, 0), total - 1)} /> : <Locked />;
      break;
    case 'review':
      body = <Review />;
      break;
    case 'complete':
      body = <Complete />;
      break;
  }
  const wide = s.name === 'case' || s.name === 'practice' || s.name === 'review';
  const saveText =
    status.mode === 'ok'
      ? `Saved${status.savedAt ? ' ' + new Date(status.savedAt).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) : ''}`
      : status.mode === 'unavailable'
        ? 'Not saving: browser storage unavailable'
        : status.mode === 'readonly'
          ? 'Read-only (open in another tab)'
          : 'Not saving: changed in another tab';
  const theme = (typeof document !== 'undefined' ? document.documentElement.dataset.theme : 'light') as Theme;

  return (
    <StudyContext.Provider value={api}>
      <a className="skip" href="#main">
        Skip to main content
      </a>
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            <Icon name="shieldCheck" size={18} />
          </span>
          <span className="brand-text">
            <strong>Policy Review</strong>
            <span className="brand-sub">Reviewer {reviewer}</span>
          </span>
        </div>
        <div className="progress" aria-label={`${done} of ${total} cases complete`}>
          <span className="progress-text">
            {done}/{total}
            <span className="hide-narrow"> complete</span>
          </span>
          <span className="bar" aria-hidden="true">
            <span style={{ width: `${(done / total) * 100}%` }} />
          </span>
        </div>
        <div className="tools">
          <span className={`save-chip mode-${status.mode}`} role="status" aria-live="polite">
            <Icon name={status.mode === 'ok' ? 'check' : 'alert'} size={14} />
            <span className="hide-narrow">{saveText}</span>
            <span className="sr-only show-narrow">{saveText}</span>
          </span>
          {!online && (
            <span className="save-chip mode-unavailable" role="status">
              <Icon name="alert" size={14} /> Offline
            </span>
          )}
          <button type="button" onClick={() => void exportDraft()} title="Download a backup file of your answers">
            <Icon name="save" /> <span className="hide-narrow">Save a backup</span>
          </button>
          <button type="button" onClick={() => setDocsOpen(true)}>
            <Icon name="book" /> <span className="hide-narrow">Reference</span>
          </button>
          {s.name !== 'review' && s.name !== 'complete' && identityDone(session) && (
            <button type="button" className="hide-narrow" onClick={() => go({ name: 'review' })}>
              Review &amp; submit
            </button>
          )}
          <details className="menu" ref={menuRef}>
            <summary aria-label="More options">
              <Icon name="more" />
            </summary>
            <div className="menu-panel" role="group" aria-label="More options">
              <button type="button" onClick={() => fileInput.current?.click()}>
                <Icon name="upload" /> Resume from a backup file
              </button>
              <button
                type="button"
                onClick={() => {
                  menuRef.current?.removeAttribute('open');
                  go({ name: 'review' });
                }}
              >
                <Icon name="send" /> Review &amp; submit
              </button>
              <button
                type="button"
                onClick={() => {
                  menuRef.current?.removeAttribute('open');
                  setBreakOpen(true);
                }}
              >
                <Icon name="coffee" /> Take a break
              </button>
              <fieldset className="theme-pick">
                <legend>Appearance</legend>
                {(['light', 'dark', 'system'] as Theme[]).map((t) => (
                  <label key={t}>
                    <input type="radio" name="theme" checked={theme === t} onChange={() => applyTheme(t)} />{' '}
                    {t === 'system' ? 'Match my device' : t[0].toUpperCase() + t.slice(1)}
                  </label>
                ))}
              </fieldset>
              <button
                type="button"
                onClick={async () => {
                  await signOut();
                  window.location.replace('/login/');
                }}
              >
                <Icon name="logout" /> Sign out
              </button>
            </div>
          </details>
          <input
            ref={fileInput}
            type="file"
            accept="application/json,.json"
            className="sr-only"
            tabIndex={-1}
            aria-hidden="true"
            onChange={(e) => {
              menuRef.current?.removeAttribute('open');
              void onImportFile(e.target.files?.[0]);
            }}
          />
        </div>
      </header>

      <div className="banners" aria-live="polite">
        {status.loadNotice && (
          <div className="notice warn" role="alert">
            <Icon name="alert" />
            <p>{status.loadNotice}</p>
            <button type="button" onClick={() => store.dismissLoadNotice()}>
              Dismiss
            </button>
          </div>
        )}
        {status.mode === 'readonly' && (
          <div className="notice warn" role="alert">
            <Icon name="alert" />
            <p>
              <strong>This review is open in another tab or window.</strong> To keep your answers safe, this tab is read-only and shows
              what the other tab saves.
            </p>
            <button type="button" className="primary" onClick={() => store.takeOver()}>
              Use this tab instead
            </button>
          </div>
        )}
        {status.mode === 'conflict' && (
          <div className="notice warn" role="alert">
            <Icon name="alert" />
            <p>
              <strong>Your answers were changed in another tab,</strong> so this tab stopped saving to avoid overwriting them.
            </p>
            <div className="actions">
              <button type="button" className="primary" onClick={() => store.loadLatest()}>
                Load the latest saved answers
              </button>
              <button type="button" onClick={() => void exportDraft()}>
                Save this tab’s answers as a backup first
              </button>
            </div>
          </div>
        )}
        {status.mode === 'unavailable' && (
          <div className="notice warn" role="alert">
            <Icon name="alert" />
            <p>This browser is not allowing the app to save your answers (for example in a private window). Save a backup file regularly.</p>
          </div>
        )}
        {showReminder && status.mode !== 'unavailable' && (
          <div className="notice reminder">
            <Icon name="save" />
            <p>
              Your answers are saved in this browser. A backup file protects them if browser data is cleared
              {changedSinceBackup ? ` (${changedSinceBackup} case${changedSinceBackup === 1 ? '' : 's'} changed since your last backup)` : ''}.
            </p>
            <div className="actions">
              {/* Secondary on Review & submit, where "Submit responses" is the primary action. */}
              <button type="button" className={s.name === 'review' ? undefined : 'primary'} onClick={() => void exportDraft()}>
                Save a backup
              </button>
              <button type="button" onClick={() => setSnoozeUntil(Date.now() + BACKUP_REMINDER_SNOOZE_MINUTES * 60_000)}>
                Remind me later
              </button>
            </div>
          </div>
        )}
        {importErrors.length > 0 && (
          <div className="notice warn" role="alert">
            <Icon name="alert" />
            <div>
              <p>
                <strong>The backup file was not loaded.</strong>
              </p>
              <ul>
                {importErrors.slice(0, 8).map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ul>
            </div>
            <button type="button" onClick={() => setImportErrors([])}>
              Dismiss
            </button>
          </div>
        )}
        {pending && (
          <div className="notice" role="alertdialog" aria-labelledby="import-h">
            <Icon name="upload" />
            <div>
              <p id="import-h">
                <strong>Replace the answers in this browser with the backup file?</strong>
              </p>
              <p>
                The backup has {completeCount(pending.session, DATASET)} of {total} cases complete (saved{' '}
                {pending.session.last_draft_export_at ? new Date(pending.session.last_draft_export_at).toLocaleString() : 'earlier'}). This browser
                currently has {done} complete. Any prepared final files will be marked outdated.
              </p>
              <div className="actions">
                <button type="button" onClick={() => setPending(null)} autoFocus>
                  Cancel
                </button>
                <button
                  type="button"
                  className="primary"
                  onClick={() => {
                    store.replace(pending.session);
                    store.setSubmission({ state: 'idle' });
                    setPending(null);
                  }}
                >
                  Replace with the backup
                </button>
              </div>
            </div>
          </div>
        )}
      </div>

      <main id="main" className={wide ? 'wide' : undefined}>
        {body}
      </main>
      <footer className="foot">
        <p>
          <Icon name="lock" size={14} /> No tracking or analytics. Answers stay in this browser until you submit. Rubric {RUBRIC_VERSION}
          {RUBRIC_STATUS !== 'approved' ? ' (provisional)' : ''} · dataset {DATASET.dataset_version}
        </p>
      </footer>
      <DocDialog open={docsOpen} onClose={() => setDocsOpen(false)} />
      <BreakDialog open={breakOpen} onClose={() => setBreakOpen(false)} />
    </StudyContext.Provider>
  );
}

function BreakDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) {
      if (typeof d.showModal === 'function') d.showModal();
      else d.setAttribute('open', '');
    } else if (!open && d.open) {
      if (typeof d.close === 'function') d.close();
      else d.removeAttribute('open');
    }
  }, [open]);
  return (
    <dialog ref={ref} className="small-dialog" aria-labelledby="break-h" onClose={onClose} onCancel={onClose}>
      <BreakContent onClose={onClose} />
    </dialog>
  );
}

function BreakContent({ onClose }: { onClose: () => void }) {
  const { exportDraft, status, session } = useStudy();
  return (
    <div>
      <h2 id="break-h">
        <Icon name="coffee" /> Taking a break?
      </h2>
      <p>
        {status.mode === 'ok'
          ? 'Your answers are saved in this browser, so you can close this page and come back later on the same browser.'
          : 'This browser is not saving your answers right now. Please save a backup file before you go.'}
      </p>
      <p className="muted">
        For extra safety, save a backup file. {session.last_draft_export_at ? `Your last backup was ${new Date(session.last_draft_export_at).toLocaleString()}.` : 'You haven’t saved a backup yet.'}
      </p>
      <div className="actions">
        <button type="button" className="primary" onClick={() => void exportDraft()}>
          <Icon name="save" /> Save a backup
        </button>
        <button type="button" onClick={onClose}>
          Close
        </button>
      </div>
    </div>
  );
}
