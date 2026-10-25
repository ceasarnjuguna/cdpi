import { useEffect, useMemo, useRef, useState } from 'react';
import { DocTabs } from './components/DocDialog';
import { Icon, type IconName } from './components/Icon';
import { CATEGORY_INFO, ObservationForm, type Patch } from './components/ObservationForm';
import { Evidence } from './components/PolicyPanes';
import { DEADLINE_TIME_ZONE, DEADLINE_TIME_ZONE_LABEL, RUBRIC_STATUS, RUBRIC_VERSION, SESSION_DAYS } from './config';
import { CONSENT_POINTS, CONSENT_STATEMENT, CONSENT_TITLE, CONSENT_VERSION } from './content/consent';
import { DECLARATIONS, type DeclarationKey } from './content/declarations';
import { PRACTICE } from './data/practice';
import { emptyResponse, Kind, nowIso } from './lib/session';
import type { CaseResponse, PolicyCase } from './lib/types';
import { caseStatus, missingItems } from './lib/validation';
import { completeCount, hasResearchProgress, identityDone, practiceDone, useStudy } from './study';

function Heading({ children, kicker }: { children: React.ReactNode; kicker?: React.ReactNode }) {
  return (
    <header className="page-head">
      {kicker && <p className="kicker">{kicker}</p>}
      <h1 id="main-heading" tabIndex={-1}>
        {children}
      </h1>
    </header>
  );
}

const STATUS_LABEL = { not_started: 'Not started', in_progress: 'In progress', complete: 'Complete' } as const;
const STATUS_ICON: Record<keyof typeof STATUS_LABEL, IconName> = { not_started: 'circle', in_progress: 'halfCircle', complete: 'checkCircle' };

function StatusChip({ st }: { st: keyof typeof STATUS_LABEL }) {
  return (
    <span className={`chip-status st-${st}`}>
      <Icon name={STATUS_ICON[st]} size={14} /> {STATUS_LABEL[st]}
    </span>
  );
}

/**
 * The submission deadline configured on the server (SUBMISSION_DEADLINE), shown
 * in the study's time zone for every reviewer, e.g.
 * "Sunday, 25 October 2026, 11:59 p.m. East Africa Time (UTC+03:00)".
 */
export function fmtDeadline(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  const date = new Intl.DateTimeFormat('en-GB', { timeZone: DEADLINE_TIME_ZONE, weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })
    .format(d)
    .replace(/^(\w+) /, '$1, ');
  const time = new Intl.DateTimeFormat('en-GB', { timeZone: DEADLINE_TIME_ZONE, hour: 'numeric', minute: '2-digit', hour12: true })
    .format(d)
    .replace(/\s?([ap])m$/i, ' $1.m.');
  return `${date}, ${time} ${DEADLINE_TIME_ZONE_LABEL}`;
}

function fmtTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return `${d.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })} at ${d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}`;
}

// ============================================================== Welcome
export function Welcome() {
  const { go, session, me } = useStudy();
  const deadline = fmtDeadline(me?.deadline);
  const resumed = hasResearchProgress(session) || identityDone(session);
  const rows: [IconName, string, React.ReactNode][] = [
    ['list', 'What you’ll do', 'Compare 20 pairs of policies: a Cisco router access list and an AWS Security Group. For each pair, note what traffic each one allows or blocks, and where they differ.'],
    ['clock', 'Time', 'About 2–3 hours in total, including about 20 minutes of introduction and practice. You don’t have to do it in one go: you can complete it across several sittings, and your place is kept between them.'],
    ['coffee', 'Take breaks', 'Your work saves automatically in this browser as you go. Before a long break, use “Save a backup” so nothing can be lost.'],
    [
      'send',
      'Submitting',
      `Nothing is sent until you press Submit at the end. Your answers then go securely to the researcher, and you get a receipt.${deadline ? ` Please submit by ${deadline}.` : ''}`,
    ],
  ];
  return (
    <section className="narrow welcome">
      <div className="hero">
        <span className="hero-mark" aria-hidden="true">
          <Icon name="heart" size={26} />
        </span>
        <Heading kicker="MSc research study · Independent review">Thank you for helping with this research</Heading>
        <p className="lead">
          This study asks whether automated tools judge network policies the way experienced people do. Your independent judgement is
          the reference point. This is not a scored test: careful reasoning matters more than speed, and saying when you are unsure
          is valued.
        </p>
      </div>
      <ul className="info-rows">
        {rows.map(([icon, title, text]) => (
          <li key={title}>
            <span className="info-icon" aria-hidden="true">
              <Icon name={icon} size={20} />
            </span>
            <div>
              <h2>{title}</h2>
              <p>{text}</p>
            </div>
          </li>
        ))}
      </ul>
      <div className="actions">
        <button type="button" className="primary large" onClick={() => go({ name: 'identity' })}>
          {resumed ? 'Continue where I left off' : 'Start'} <Icon name="right" />
        </button>
      </div>
    </section>
  );
}

// ============================================================== About you
export function Identity() {
  const { session, dispatch, go, reviewer, consent, consentSha, store, status } = useStudy();
  const [touched, setTouched] = useState(false);
  const att = session.attestation;
  const set = (k: DeclarationKey) => (e: React.ChangeEvent<HTMLInputElement>) =>
    dispatch({ type: 'setAttestation', patch: { [k]: e.target.checked }, now: nowIso() });
  const consentOk = !!consent && consent.version === CONSENT_VERSION && consent.text_sha256 === consentSha;
  const ready = identityDone(session) && consentOk;
  const readOnly = status.mode === 'readonly' || status.mode === 'conflict';
  return (
    <section className="narrow">
      <Heading kicker="Step 1 of 4 · Getting started">About you and how your answers are handled</Heading>
      <div className="card identity-card">
        <span className="info-icon" aria-hidden="true">
          <Icon name="shieldCheck" size={22} />
        </span>
        <div>
          <p className="muted small">You are taking part as</p>
          <p className="reviewer-code">{reviewer}</p>
          <p className="muted small">
            This pseudonymous code is linked to your access code. Your name is never recorded by this application. You stay signed in on
            this browser for up to {SESSION_DAYS} days.
          </p>
        </div>
      </div>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setTouched(true);
          if (ready) go({ name: 'guide' });
        }}
        noValidate
      >
        <fieldset className="q card" disabled={readOnly}>
          <legend>Declarations (all required)</legend>
          <div className="tiles stack">
            {(Object.keys(DECLARATIONS) as DeclarationKey[]).map((k) => (
              <label key={k} className="tile">
                <input type="checkbox" checked={att[k]} onChange={set(k)} />
                <span>{DECLARATIONS[k]}</span>
              </label>
            ))}
          </div>
        </fieldset>
        <fieldset className="q card consent" disabled={readOnly}>
          <legend>{CONSENT_TITLE}</legend>
          <ul>
            {CONSENT_POINTS.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
          <label className="tile">
            <input
              type="checkbox"
              checked={consentOk}
              onChange={(e) =>
                store.setConsent(e.target.checked ? { version: CONSENT_VERSION, text_sha256: consentSha, accepted_at: nowIso() } : null)
              }
            />
            <span>{CONSENT_STATEMENT}</span>
          </label>
        </fieldset>
        {touched && !ready && (
          <p className="field-error" role="alert">
            <Icon name="alert" size={14} /> Please tick every declaration and the consent statement to continue.
          </p>
        )}
        <div className="actions">
          <button type="button" onClick={() => go({ name: 'intro' })}>
            <Icon name="left" /> Back
          </button>
          <button type="submit" className="primary">
            Continue to the essentials <Icon name="right" />
          </button>
        </div>
      </form>
    </section>
  );
}

// ============================================================== Essentials
export function Essentials() {
  const { go } = useStudy();
  return (
    <section className="narrow">
      <Heading kicker="Step 2 of 4 · Essentials">The essentials, in five minutes</Heading>
      <DocTabs initial="essentials" />
      <div className="actions">
        <button type="button" onClick={() => go({ name: 'identity' })}>
          <Icon name="left" /> Back
        </button>
        <button type="button" className="primary" onClick={() => go({ name: 'practice', index: 0 })}>
          Try the practice examples <Icon name="right" />
        </button>
      </div>
    </section>
  );
}

// ============================================================== Workbench (shared by practice and cases)
function useCaseResponse(kind: Kind, c: PolicyCase) {
  const { session, dispatch } = useStudy();
  const store = kind === 'practice' ? session.practice : session.responses;
  const r: CaseResponse = store[c.case_id] ?? emptyResponse(c.case_id);
  useEffect(() => {
    dispatch({ type: 'view', kind, caseId: c.case_id, now: nowIso() });
  }, [kind, c.case_id, dispatch]);
  const patch: Patch = (p, countEdit = true) => dispatch({ type: 'update', kind, caseId: c.case_id, patch: p, now: nowIso(), countEdit });
  const selected = useMemo(() => new Set([...r.acl_rules, ...r.sg_rules]), [r.acl_rules, r.sg_rules]);
  const onToggle = (ref: string) => {
    const isAcl = ref.startsWith('R');
    const list = isAcl ? r.acl_rules : r.sg_rules;
    const next = list.includes(ref) ? list.filter((x) => x !== ref) : [...list, ref];
    patch(isAcl ? { acl_rules: next } : { sg_rules: next });
  };
  return { r, patch, selected, onToggle };
}

function Workbench(props: {
  c: PolicyCase;
  kind: Kind;
  readOnly: boolean;
  showMissing: boolean;
  head: React.ReactNode;
  below?: React.ReactNode;
  bar: React.ReactNode;
}) {
  const { r, patch, selected, onToggle } = useCaseResponse(props.kind, props.c);
  const [view, setView] = useState<'policies' | 'questions'>('policies');
  const missing = missingItems(props.c, r);
  return (
    <div className="workbench">
      {props.head}
      <p className="narrow-tip">
        <Icon name="eye" size={15} /> Tip: this works best on a laptop or larger screen. On small screens, policy panels scroll sideways.
      </p>
      <div className="wb-switch" role="group" aria-label="Show">
        <button type="button" aria-pressed={view === 'policies'} onClick={() => setView('policies')}>
          <Icon name="server" size={16} /> Policies
        </button>
        <button type="button" aria-pressed={view === 'questions'} onClick={() => setView('questions')}>
          <Icon name="list" size={16} /> Questions
        </button>
      </div>
      <div className="wb-grid">
        <section className="wb-evidence" data-active={view === 'policies'} aria-label="Policies for this case">
          <Evidence c={props.c} selected={selected} onToggle={onToggle} readOnly={props.readOnly} />
        </section>
        <section className="wb-answers" data-active={view === 'questions'} aria-label="Your answers">
          <ObservationForm
            key={props.c.case_id}
            c={props.c}
            r={r}
            missing={missing}
            showMissing={props.showMissing}
            readOnly={props.readOnly}
            onPatch={patch}
          />
          {props.below}
        </section>
      </div>
      <nav className="wb-bar" aria-label="Case navigation">
        {props.bar}
      </nav>
    </div>
  );
}

// ============================================================== Practice
const fmtAnswer = (a: Partial<CaseResponse>) =>
  [
    a.primary_category ? CATEGORY_INFO[a.primary_category].name : '—',
    a.additional_categories?.length ? `additional: ${a.additional_categories.join(', ')}` : 'no additional',
  ].join('; ');
const obsLine = (a: Partial<CaseResponse>) =>
  `O1 ${a.cloud_permits_onprem_denies ?? '—'}${a.onprem_denial_mechanism?.length ? ` (${a.onprem_denial_mechanism.join(', ').replace(/_/g, ' ')})` : ''} · O2 ${a.onprem_permits_cloud_denies ?? '—'} · O3 ${a.opposing_shadow_present ?? '—'} · O4 ${a.redundancy_present ?? '—'}`;

export function Practice({ index }: { index: number }) {
  const { session, dispatch, go, status } = useStudy();
  const p = PRACTICE[index];
  const r = session.practice[p.case.case_id] ?? emptyResponse(p.case.case_id);
  const [showMissing, setShowMissing] = useState(false);
  const missing = missingItems(p.case, r);
  const submitted = !!session.practice_submitted[p.case.case_id];
  const readOnly = status.mode === 'readonly' || status.mode === 'conflict';

  const head = (
    <div className="case-head">
      <Heading kicker={<span className="training-pill">Training · not part of the study</span>}>
        {p.title} of {PRACTICE.length}
      </Heading>
      <p className="muted">Work through it as you would a real case. After you submit it, you’ll see a worked explanation.</p>
    </div>
  );
  const below = submitted ? (
    <section className="worked card" aria-labelledby="worked-h">
      <h2 id="worked-h">
        <Icon name="book" /> Worked explanation (practice only)
      </h2>
      <p>{p.worked.summary}</p>
      <ul>
        {p.worked.observations.map((o, i) => (
          <li key={i}>{o}</li>
        ))}
      </ul>
      <div className="table-wrap" tabIndex={0}>
        <table className="compare">
          <thead>
            <tr>
              <th scope="col">
                <span className="sr-only">Answer</span>
              </th>
              <th scope="col">Observations</th>
              <th scope="col">Categories</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">Your answer</th>
              <td>{obsLine(r)}</td>
              <td>{fmtAnswer(r)}</td>
            </tr>
            <tr>
              <th scope="row">Worked answer</th>
              <td>{obsLine(p.worked.answer)}</td>
              <td>{fmtAnswer(p.worked.answer)}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p className="hint">If your reasoning differed, take a moment with the Essentials or the rubric before continuing.</p>
    </section>
  ) : (
    showMissing &&
    missing.length > 0 && (
      <div className="notice" role="alert">
        <p>Complete the items marked above to see the worked explanation.</p>
      </div>
    )
  );
  const bar = (
    <>
      <button type="button" onClick={() => go(index === 0 ? { name: 'guide' } : { name: 'practice', index: index - 1 })}>
        <Icon name="left" /> Back
      </button>
      <span className="spacer" />
      {!submitted ? (
        <button
          type="button"
          className="primary"
          onClick={() => {
            setShowMissing(true);
            if (!missing.length) dispatch({ type: 'submitPractice', caseId: p.case.case_id, now: nowIso() });
          }}
        >
          Check my practice answer <Icon name="right" />
        </button>
      ) : index < PRACTICE.length - 1 ? (
        <button type="button" className="primary" onClick={() => go({ name: 'practice', index: index + 1 })}>
          Next practice example <Icon name="right" />
        </button>
      ) : (
        <button
          type="button"
          className="primary"
          disabled={!practiceDone(session)}
          onClick={() => go(identityDone(session) ? { name: 'case', index: 0 } : { name: 'identity' })}
        >
          Begin the research cases <Icon name="right" />
        </button>
      )}
    </>
  );
  return <Workbench c={p.case} kind="practice" readOnly={readOnly} showMissing={showMissing} head={head} below={below} bar={bar} />;
}

// ============================================================== Cases
function CasePicker({ current }: { current: number }) {
  const { dataset, session, go } = useStudy();
  const ref = useRef<HTMLDetailsElement>(null);
  const done = completeCount(session, dataset);
  return (
    <details className="case-picker" ref={ref}>
      <summary>
        <Icon name="list" size={16} /> All cases · {done}/{dataset.cases.length} complete
      </summary>
      <ol>
        {dataset.cases.map((c, i) => {
          const st = caseStatus(c, session.responses[c.case_id]);
          return (
            <li key={c.case_id}>
              <button
                type="button"
                className={`st-${st}`}
                aria-current={i === current ? 'step' : undefined}
                aria-label={`${c.case_id}, ${STATUS_LABEL[st]}`}
                onClick={() => {
                  ref.current?.removeAttribute('open');
                  go({ name: 'case', index: i });
                }}
              >
                <Icon name={STATUS_ICON[st]} size={14} />
                {c.case_id.replace('CASE-', '')}
              </button>
            </li>
          );
        })}
      </ol>
    </details>
  );
}

export function Locked() {
  const { session, go } = useStudy();
  const needIdentity = !identityDone(session);
  return (
    <section className="narrow">
      <Heading>Finish getting started first</Heading>
      <p>
        {needIdentity
          ? 'Please complete the declarations and consent before opening the research cases.'
          : 'Please complete both practice examples before opening the research cases.'}
      </p>
      <div className="actions">
        <button type="button" className="primary" onClick={() => go(needIdentity ? { name: 'identity' } : { name: 'practice', index: 0 })}>
          {needIdentity ? 'Go to declarations' : 'Go to practice'} <Icon name="right" />
        </button>
      </div>
    </section>
  );
}

function LockedBanner() {
  const { go, submission } = useStudy();
  return (
    <div className="notice info" role="status">
      <Icon name="lock" />
      <p>
        {submission.state === 'received'
          ? 'Your responses have been submitted, so answers are locked.'
          : 'Your final files have been created, so answers are locked.'}{' '}
        To change something, choose <strong>Reopen editing</strong> on the Review &amp; submit page.
      </p>
      <button type="button" onClick={() => go({ name: 'review' })}>
        Review &amp; submit
      </button>
    </div>
  );
}

export function CaseScreen({ index }: { index: number }) {
  const { dataset, session, go, locked, status, openBreak } = useStudy();
  const c = dataset.cases[index];
  const r = session.responses[c.case_id];
  const [warned, setWarned] = useState<string | null>(null);
  const missing = missingItems(c, r ?? emptyResponse(c.case_id));
  const st = caseStatus(c, r);
  const showMissing = warned === c.case_id;
  const last = index === dataset.cases.length - 1;
  const readOnly = locked || status.mode === 'readonly' || status.mode === 'conflict';

  useEffect(() => setWarned(null), [c.case_id]);
  useEffect(() => {
    if (showMissing) document.getElementById('incomplete-warning')?.focus();
  }, [showMissing]);

  const leave = (target: () => void) => {
    if (!readOnly && missing.length && st !== 'not_started' && warned !== c.case_id) {
      setWarned(c.case_id);
      return;
    }
    target();
  };

  const head = (
    <div className="case-head">
      <div className="case-head-row">
        <Heading kicker={<>Step 4 of 4 · Case {index + 1} of {dataset.cases.length}</>}>{c.case_id}</Heading>
        <StatusChip st={st} />
        <span className="spacer" />
        <CasePicker current={index} />
      </div>
      {locked && <LockedBanner />}
    </div>
  );
  const below =
    showMissing && missing.length > 0 ? (
      <div className="notice warn" role="alert" id="incomplete-warning" tabIndex={-1}>
        <p>
          <strong>This case isn’t complete yet.</strong> Your answers so far are saved. You can continue and come back later. Submitting
          needs every case complete.
        </p>
        <ul>
          {missing.map((m, i) => (
            <li key={i}>{m.message}</li>
          ))}
        </ul>
      </div>
    ) : null;
  const bar = (
    <>
      <button type="button" disabled={index === 0} onClick={() => leave(() => go({ name: 'case', index: index - 1 }))}>
        <Icon name="left" /> Previous
      </button>
      <span className="spacer" />
      <button type="button" className="ghost hide-narrow" onClick={openBreak}>
        <Icon name="coffee" /> Take a break
      </button>
      <span className="spacer" />
      <button type="button" className="primary" onClick={() => leave(() => go(last ? { name: 'review' } : { name: 'case', index: index + 1 }))}>
        {showMissing && missing.length ? 'Continue anyway' : last ? 'Review & submit' : 'Next case'} <Icon name="right" />
      </button>
    </>
  );
  return <Workbench c={c} kind="research" readOnly={readOnly} showMissing={showMissing} head={head} below={below} bar={bar} />;
}

// ============================================================== Review & submit
export function Review() {
  const { dataset, session, go, submit, retrySubmit, reopenEditing, exportDraft, resetLocal, final, submission, me, consent, consentSha, online, locked, downloadFinal, status } =
    useStudy();
  const [confirmReset, setConfirmReset] = useState(false);
  const [confirmReopen, setConfirmReopen] = useState(false);
  const done = completeCount(session, dataset);
  const total = dataset.cases.length;
  const idOk = identityDone(session);
  const prOk = practiceDone(session);
  const consentOk = !!consent && consent.version === CONSENT_VERSION && consent.text_sha256 === consentSha;
  const writable = status.mode === 'ok' || status.mode === 'unavailable';
  const ready = done === total && idOk && prOk && consentOk && writable;
  const sending = submission.state === 'sending';
  const prior = me?.submissions ?? [];
  const open = me ? me.submissions_open : true;
  const deadline = fmtDeadline(me?.deadline);

  // Once every case is complete, the submit section moves above the case table so it is
  // the first action on the page; the table stays below for checking and revising.
  const submitFirst = done === total || !!final;
  const submitCard = (
    <section className={`card submit-card${submitFirst && !final ? ' ready' : ''}`} aria-labelledby="submit-h">
      <h2 id="submit-h">
        <Icon name="send" /> {submitFirst && !final ? 'Ready to submit' : 'Submit your responses'}
      </h2>
      {submitFirst && !final && (
        <p className="muted">
          All {total} cases are complete. You can still open any case in the table below to check or change it before you submit.
        </p>
      )}
      {RUBRIC_STATUS !== 'approved' && (
        <p className="notice warn small">
          Rubric {RUBRIC_VERSION} is provisional. Submissions made now are recorded as pilot data.
        </p>
      )}
      {deadline && (
        <p className="muted">
          <strong>Deadline:</strong> {deadline}.
        </p>
      )}
      {prior.length > 0 && (
        <p className="muted">
          Previously submitted: {prior.map((s) => fmtTime(s.received_at)).join(', ')}. The latest version received before the deadline
          is the one used.
        </p>
      )}
      {!ready && !locked && (
        <div className="notice">
          <p>Before you can submit:</p>
          <ul>
            {!idOk && <li>Complete the declarations.</li>}
            {!consentOk && <li>Agree to how your answers are handled (on the “About you” page).</li>}
            {!prOk && <li>Complete both practice examples.</li>}
            {done < total && <li>Complete the remaining {total - done} case(s) above (Cannot determine is a valid answer).</li>}
            {!writable && <li>Use the tab that holds your answers (this tab is read-only).</li>}
          </ul>
        </div>
      )}
      {!open && <p className="field-error">Submissions are closed. Please contact the researcher.</p>}
      {!online && <p className="field-error">You appear to be offline. Your answers are saved here; submit when you’re back online.</p>}

      {submission.state === 'failed' && (
        <div className="notice warn" role="alert">
          <p>
            <strong>Not submitted.</strong> {submission.message}
          </p>
          {submission.detail.length > 0 && (
            <ul>
              {submission.detail.slice(0, 6).map((d, i) => (
                <li key={i}>{d}</li>
              ))}
            </ul>
          )}
          <p>Your answers are still saved in this browser. You can try again, or download your files as a backup.</p>
        </div>
      )}

      <div className="actions">
        {!final ? (
          <button type="button" className="primary large" disabled={!ready || sending || !open || !online} onClick={() => void submit()}>
            <Icon name="send" /> Submit responses
          </button>
        ) : submission.state !== 'received' ? (
          <button type="button" className="primary large" disabled={sending || !open || !online || !writable} onClick={() => void retrySubmit()}>
            <Icon name="send" /> {sending ? 'Submitting…' : 'Try submitting again'}
          </button>
        ) : (
          <button type="button" className="primary" onClick={() => go({ name: 'complete' })}>
            View your receipt <Icon name="right" />
          </button>
        )}
        {sending && (
          <span className="muted" role="status">
            Sending…
          </span>
        )}
      </div>

      {final && (
        <div className="downloads">
          <p className="muted small">Optional personal copies of exactly what {submission.state === 'received' ? 'was' : 'will be'} submitted:</p>
          <div className="actions">
            <button type="button" onClick={() => downloadFinal('json')}>
              <Icon name="download" /> JSON {final.downloaded.json && <Icon name="check" size={14} label="downloaded" />}
            </button>
            <button type="button" onClick={() => downloadFinal('csv')}>
              <Icon name="download" /> CSV {final.downloaded.csv && <Icon name="check" size={14} label="downloaded" />}
            </button>
          </div>
          {!confirmReopen ? (
            <button type="button" className="link" disabled={!writable} onClick={() => setConfirmReopen(true)}>
              Reopen editing to change an answer
            </button>
          ) : (
            <div className="confirm" role="alertdialog" aria-labelledby="reopen-h">
              <p id="reopen-h">
                <strong>Reopen editing?</strong>{' '}
                {submission.state === 'received'
                  ? 'Your submitted version stays with the researcher. If you submit again, the new version will be the one used.'
                  : 'The prepared final files will be marked as outdated, and new ones will be created when you submit.'}
              </p>
              <div className="actions">
                <button type="button" onClick={() => setConfirmReopen(false)} autoFocus>
                  Cancel
                </button>
                <button
                  type="button"
                  className="primary"
                  onClick={() => {
                    reopenEditing();
                    setConfirmReopen(false);
                  }}
                >
                  Reopen editing
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );

  return (
    <section className="review">
      <Heading kicker="Review & submit">Review your answers</Heading>
      <div className="stat-row">
        <div className="stat">
          <span className="stat-num">
            {done}/{total}
          </span>
          <span className="stat-label">cases complete</span>
        </div>
        <div className="stat">
          <span className="stat-num">{prior.length}</span>
          <span className="stat-label">version{prior.length === 1 ? '' : 's'} submitted</span>
        </div>
        <div className="stat">
          <span className="stat-num">{session.last_draft_export_at ? fmtTime(session.last_draft_export_at) : 'Never'}</span>
          <span className="stat-label">last backup file</span>
        </div>
      </div>
      <p className="muted">This page shows only your own answers. Nothing is scored or checked for correctness.</p>

      {submitFirst && submitCard}

      <div className="table-wrap" tabIndex={0} role="region" aria-label="Your answers by case">
        <table className="review-table">
          <thead>
            <tr>
              <th scope="col">Case</th>
              <th scope="col">Status</th>
              <th scope="col">Primary</th>
              <th scope="col">Additional</th>
              <th scope="col">Confidence</th>
              <th scope="col">
                <span className="sr-only">Open</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {dataset.cases.map((c, i) => {
              const r = session.responses[c.case_id];
              const st = caseStatus(c, r);
              return (
                <tr key={c.case_id} className={st !== 'complete' ? 'attention' : undefined}>
                  <th scope="row">{c.case_id}</th>
                  <td>
                    <StatusChip st={st} />
                  </td>
                  <td>{r?.primary_category ? (r.primary_category === 'CANNOT_DETERMINE' ? 'Cannot determine' : r.primary_category) : '—'}</td>
                  <td>{r?.additional_categories.length ? r.additional_categories.join(', ') : '—'}</td>
                  <td>{r?.confidence ?? '—'}</td>
                  <td>
                    <button type="button" className="link" onClick={() => go({ name: 'case', index: i })}>
                      {st === 'complete' ? 'Open' : 'Finish'}
                      <span className="sr-only"> {c.case_id}</span>
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {!submitFirst && submitCard}

      <section className="card" aria-labelledby="backup-h">
        <h2 id="backup-h">
          <Icon name="save" /> Backup file
        </h2>
        <p className="muted">A backup file lets you restore your work if this browser’s data is cleared, or continue on another device.</p>
        <button type="button" onClick={() => void exportDraft()}>
          <Icon name="download" /> Save a backup
        </button>
      </section>

      <section className="card danger" aria-labelledby="danger-h">
        <h2 id="danger-h">Delete the answers stored in this browser</h2>
        <p className="muted">
          This removes your locally saved answers on this device. It does not affect anything you have already submitted. Save a backup
          first if you may need it.
        </p>
        {!confirmReset ? (
          <button type="button" disabled={!writable} onClick={() => setConfirmReset(true)}>
            Delete local answers…
          </button>
        ) : (
          <div className="confirm" role="alertdialog" aria-labelledby="confirm-reset-h">
            <p id="confirm-reset-h">
              <strong>Permanently delete the answers stored in this browser?</strong> This cannot be undone.
            </p>
            <div className="actions">
              <button type="button" onClick={() => setConfirmReset(false)} autoFocus>
                Cancel
              </button>
              <button
                type="button"
                className="danger-btn"
                onClick={() => {
                  resetLocal();
                  setConfirmReset(false);
                }}
              >
                Delete local answers
              </button>
            </div>
          </div>
        )}
      </section>
    </section>
  );
}

// ============================================================== Submitted / thank you
export function Complete() {
  const { go, final, submission, downloadFinal, me } = useStudy();
  const deadline = fmtDeadline(me?.deadline);
  if (submission.state !== 'received' || !final) {
    return (
      <section className="narrow">
        <Heading>Not submitted yet</Heading>
        <p>Your responses haven’t been submitted from this browser. Go to Review &amp; submit when every case is complete.</p>
        <div className="actions">
          <button type="button" className="primary" onClick={() => go({ name: 'review' })}>
            Review &amp; submit <Icon name="right" />
          </button>
        </div>
      </section>
    );
  }
  const rid = submission.receipt.integrity_sha256.slice(0, 12).toUpperCase();
  return (
    <section className="narrow thanks">
      <div className="thanks-card card">
        <span className="thanks-mark" aria-hidden="true">
          <Icon name="checkCircle" size={36} />
        </span>
        <Heading kicker="Submitted">Thank you. Your review has been received.</Heading>
        <p className="lead">
          Your responses are stored securely and only the researcher can retrieve them. There is nothing else you need to do. You can
          close this page.
        </p>
        <dl className="receipt">
          <div>
            <dt>Receipt</dt>
            <dd>
              <code>{rid}</code>
            </dd>
          </div>
          <div>
            <dt>Received</dt>
            <dd>{fmtTime(submission.receipt.received_at)}</dd>
          </div>
          <div>
            <dt>Status</dt>
            <dd>{submission.duplicate ? 'Already received earlier (same file)' : 'Received'}</dd>
          </div>
        </dl>
      </div>
      <section className="card" aria-labelledby="copies-h">
        <h2 id="copies-h">
          <Icon name="download" /> Optional: keep a personal copy
        </h2>
        <p className="muted">These are exactly the files that were submitted. You don’t need to send them anywhere.</p>
        <div className="actions">
          <button type="button" onClick={() => downloadFinal('json')}>
            <Icon name="download" /> Download JSON {final.downloaded.json && <Icon name="check" size={14} label="downloaded" />}
          </button>
          <button type="button" onClick={() => downloadFinal('csv')}>
            <Icon name="download" /> Download CSV {final.downloaded.csv && <Icon name="check" size={14} label="downloaded" />}
          </button>
        </div>
      </section>
      <p className="muted small">
        Need to change an answer? Go to <button type="button" className="link" onClick={() => go({ name: 'review' })}>Review &amp; submit</button>{' '}
        and reopen editing. The latest version received before the deadline{deadline ? ` (${deadline})` : ''} is the one used.
      </p>
    </section>
  );
}
