import { useId } from 'react';
import { MAX_SHORT_TEXT_CHARS, MAX_TEXT_CHARS, MIN_EXPLANATION_CHARS } from '../config';
import { CATEGORY_TEXT, CLASSIFY_TEXT, MECHANISM_TEXT, Q, STEPS, SUB_PICKERS, TRI_TEXT, type QuestionText } from '../content/wording';
import type { AdditionalCategory, CaseResponse, DenialMechanism, PolicyCase, PrimaryCategory, Tri } from '../lib/types';
import { ACL_IMPLICIT, ADDITIONAL_CATEGORIES, PRIMARY_CATEGORIES, SG_IMPLICIT } from '../lib/types';
import { aclRefs, Missing, observationsComplete, precedenceMessage, sgRefs } from '../lib/validation';
import { Icon } from './Icon';
import { TextField } from './TextField';

/** Re-exported for screens that summarise answers. */
export const CATEGORY_INFO = CATEGORY_TEXT;

export type Patch = (p: Partial<CaseResponse>, countEdit?: boolean) => void;

function toggle<T>(list: T[], v: T): T[] {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
}

function Help({ q }: { q: QuestionText }) {
  if (!q.help.length) return null;
  return (
    <details className="help">
      <summary>
        <Icon name="help" size={15} /> More about this
      </summary>
      {q.help.map((h, i) => (
        <p key={i}>{h}</p>
      ))}
    </details>
  );
}

function FieldError({ show, missing, fields }: { show: boolean; missing: Missing[]; fields: string[] }) {
  const m = show ? missing.filter((x) => fields.includes(x.field)) : [];
  if (!m.length) return null;
  return (
    <p className="field-error">
      <Icon name="alert" size={14} /> {m.map((x) => x.message).join(' ')}
    </p>
  );
}

function TriQuestion(props: { name: string; q: QuestionText; value: Tri | null; invalid: boolean; onChange: (v: Tri) => void }) {
  return (
    <fieldset className="q" aria-invalid={props.invalid || undefined}>
      <legend>{props.q.label}</legend>
      <div className="tiles tri">
        {(['yes', 'no', 'unsure'] as Tri[]).map((v) => (
          <label key={v} className="tile">
            <input type="radio" name={props.name} value={v} checked={props.value === v} onChange={() => props.onChange(v)} />
            <span>{TRI_TEXT[v]}</span>
          </label>
        ))}
      </div>
      <Help q={props.q} />
    </fieldset>
  );
}

function RulePicker(props: {
  legend: string;
  hint?: string;
  refs: string[];
  selected: string[];
  titles: Record<string, string>;
  invalid?: boolean;
  onChange: (v: string[]) => void;
}) {
  const hintId = useId();
  return (
    <fieldset className="q rules-q" aria-describedby={props.hint ? hintId : undefined} aria-invalid={props.invalid || undefined}>
      <legend>{props.legend}</legend>
      {props.hint && (
        <p className="hint" id={hintId}>
          {props.hint}
        </p>
      )}
      <div className="chips">
        {props.refs.map((r) => (
          <label key={r} className="chip" title={props.titles[r]}>
            <input
              type="checkbox"
              checked={props.selected.includes(r)}
              onChange={() => props.onChange(toggle(props.selected, r))}
              aria-label={`${r}${props.titles[r] ? ': ' + props.titles[r] : ''}`}
            />
            <span>{r}</span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function StepCard(props: { n: number; title: string; intro: string; done: boolean; optional?: boolean; children: React.ReactNode }) {
  const id = useId();
  return (
    <section className={`step${props.done ? ' done' : ''}`} aria-labelledby={id}>
      <header className="step-head">
        <span className="step-num" aria-hidden="true">
          {props.done ? <Icon name="check" size={14} /> : props.n}
        </span>
        <h2 id={id}>{props.title}</h2>
        <span className={`step-status${props.done ? ' ok' : ''}`}>{props.done ? 'Done' : props.optional ? 'Optional' : 'To do'}</span>
      </header>
      <p className="step-intro">{props.intro}</p>
      {props.children}
    </section>
  );
}

export function ObservationForm({
  c,
  r,
  missing,
  showMissing,
  readOnly,
  onPatch,
}: {
  c: PolicyCase;
  r: CaseResponse;
  missing: Missing[];
  showMissing: boolean;
  readOnly: boolean;
  onPatch: Patch;
}) {
  const base = `f-${c.case_id}`;
  const bad = (f: string) => showMissing && missing.some((m) => m.field === f);
  const aclTitles: Record<string, string> = { [ACL_IMPLICIT]: 'implicit deny at the end of the ACL (not written)' };
  for (const l of c.cisco.lines) if (l.rule) aclTitles[l.rule] = l.text.trim();
  const sgTitles: Record<string, string> = { [SG_IMPLICIT]: 'implicit deny (no SG rule allows it; not written)' };
  for (const s of c.aws.ingress_rules) sgTitles[s.ref] = `${s.protocol} ${s.from_port ?? ''}-${s.to_port ?? ''} from ${s.source}`;
  const acl = aclRefs(c);
  const sg = sgRefs(c);
  const obsDone = observationsComplete(r);
  const has = (fields: string[]) => missing.some((m) => fields.includes(m.field));
  const rulesDone = r.acl_rules.length + r.sg_rules.length > 0;
  const classifyDone = !!r.primary_category && !has(['primary_category', 'additional_categories', 'cannot_determine_reason', 'acl_rules']);
  const reasoningDone = !has(['confidence', 'explanation']);

  return (
    <form className="obs" onSubmit={(e) => e.preventDefault()} aria-label={`Your answers for ${c.case_id}`} noValidate>
      <fieldset className="form-lock" disabled={readOnly}>
        <legend className="sr-only">Answers</legend>

        <StepCard n={1} title={STEPS.observe.title} intro={STEPS.observe.intro} done={obsDone}>
          <TriQuestion
            name={`${base}-o1`}
            q={Q.O1}
            value={r.cloud_permits_onprem_denies}
            invalid={bad('cloud_permits_onprem_denies')}
            onChange={(v) => onPatch({ cloud_permits_onprem_denies: v })}
          />
          <FieldError show={showMissing} missing={missing} fields={['cloud_permits_onprem_denies']} />
          {(r.cloud_permits_onprem_denies === 'yes' || r.onprem_denial_mechanism.length > 0) && (
            <fieldset className="q sub" aria-invalid={bad('onprem_denial_mechanism') || undefined}>
              <legend>{Q.O1a.label}</legend>
              <div className="tiles stack">
                {(Object.keys(MECHANISM_TEXT) as DenialMechanism[]).map((v) => (
                  <label key={v} className="tile">
                    <input
                      type="checkbox"
                      checked={r.onprem_denial_mechanism.includes(v)}
                      onChange={() => onPatch({ onprem_denial_mechanism: toggle(r.onprem_denial_mechanism, v) })}
                    />
                    <span>{MECHANISM_TEXT[v]}</span>
                  </label>
                ))}
              </div>
              <FieldError show={showMissing} missing={missing} fields={['onprem_denial_mechanism']} />
            </fieldset>
          )}

          <TriQuestion
            name={`${base}-o2`}
            q={Q.O2}
            value={r.onprem_permits_cloud_denies}
            invalid={bad('onprem_permits_cloud_denies')}
            onChange={(v) => onPatch({ onprem_permits_cloud_denies: v })}
          />
          <FieldError show={showMissing} missing={missing} fields={['onprem_permits_cloud_denies']} />

          <TriQuestion
            name={`${base}-o3`}
            q={Q.O3}
            value={r.opposing_shadow_present}
            invalid={bad('opposing_shadow_present')}
            onChange={(v) => onPatch({ opposing_shadow_present: v })}
          />
          <FieldError show={showMissing} missing={missing} fields={['opposing_shadow_present']} />
          {(r.opposing_shadow_present === 'yes' || r.opposing_shadowed_rules.length > 0 || r.opposing_shadowing_rules.length > 0) && (
            <div className="sub">
              <RulePicker
                legend={`O3a. ${SUB_PICKERS.O3a}`}
                refs={acl}
                selected={r.opposing_shadowed_rules}
                titles={aclTitles}
                invalid={bad('opposing_shadowed_rules')}
                onChange={(v) => onPatch({ opposing_shadowed_rules: v })}
              />
              <RulePicker
                legend={`O3b. ${SUB_PICKERS.O3b}`}
                refs={acl}
                selected={r.opposing_shadowing_rules}
                titles={aclTitles}
                invalid={bad('opposing_shadowing_rules')}
                onChange={(v) => onPatch({ opposing_shadowing_rules: v })}
              />
              <FieldError show={showMissing} missing={missing} fields={['opposing_shadowed_rules', 'opposing_shadowing_rules']} />
            </div>
          )}

          <TriQuestion
            name={`${base}-o4`}
            q={Q.O4}
            value={r.redundancy_present}
            invalid={bad('redundancy_present')}
            onChange={(v) => onPatch({ redundancy_present: v })}
          />
          <FieldError show={showMissing} missing={missing} fields={['redundancy_present']} />
          {(r.redundancy_present === 'yes' || r.redundant_rules.length > 0 || r.redundancy_covering_rules.length > 0) && (
            <div className="sub">
              <RulePicker
                legend={`O4a. ${SUB_PICKERS.O4a}`}
                refs={acl}
                selected={r.redundant_rules}
                titles={aclTitles}
                invalid={bad('redundant_rules')}
                onChange={(v) => onPatch({ redundant_rules: v })}
              />
              <RulePicker
                legend={`O4b. ${SUB_PICKERS.O4b}`}
                refs={acl}
                selected={r.redundancy_covering_rules}
                titles={aclTitles}
                invalid={bad('redundancy_covering_rules')}
                onChange={(v) => onPatch({ redundancy_covering_rules: v })}
              />
              <FieldError
                show={showMissing || r.opposing_shadowed_rules.some((x) => r.redundant_rules.includes(x))}
                missing={missing}
                fields={['redundant_rules', 'redundancy_covering_rules']}
              />
            </div>
          )}
        </StepCard>

        <StepCard n={2} title={STEPS.rules.title} intro={STEPS.rules.intro} done={rulesDone} optional={!rulesDone}>
          <RulePicker
            legend={Q.O5acl.label}
            hint={Q.O5acl.help[0]}
            refs={[...acl, ACL_IMPLICIT]}
            selected={r.acl_rules}
            titles={aclTitles}
            invalid={bad('acl_rules')}
            onChange={(v) => onPatch({ acl_rules: v })}
          />
          <RulePicker
            legend={Q.O5sg.label}
            hint={Q.O5sg.help[0]}
            refs={[...sg, SG_IMPLICIT]}
            selected={r.sg_rules}
            titles={sgTitles}
            invalid={bad('acl_rules')}
            onChange={(v) => onPatch({ sg_rules: v })}
          />
          <FieldError show={showMissing} missing={missing} fields={['acl_rules']} />
          <TextField
            id={`${base}-traffic`}
            label={Q.O6.label}
            hint={Q.O6.help[0]}
            value={r.affected_traffic}
            maxLength={MAX_SHORT_TEXT_CHARS}
            onChange={(v, countEdit) => onPatch({ affected_traffic: v }, countEdit)}
          />
        </StepCard>

        <StepCard n={3} title={STEPS.classify.title} intro={STEPS.classify.intro} done={classifyDone}>
          {!obsDone && (
            <p className="locked-note" id={`${base}-locked`}>
              <Icon name="lock" size={16} /> {CLASSIFY_TEXT.lockedNotice}
            </p>
          )}
          <fieldset
            className="q"
            disabled={!obsDone}
            aria-describedby={!obsDone ? `${base}-locked` : undefined}
            aria-invalid={bad('primary_category') || undefined}
          >
            <legend>{CLASSIFY_TEXT.primaryLabel}</legend>
            <p className="hint">{CLASSIFY_TEXT.primaryHelp}</p>
            <div className="tiles stack">
              {PRIMARY_CATEGORIES.map((k: PrimaryCategory) => (
                <label key={k} className="tile cat">
                  <input
                    type="radio"
                    name={`${base}-primary`}
                    value={k}
                    checked={r.primary_category === k}
                    onChange={() => onPatch({ primary_category: k })}
                  />
                  <span>
                    <strong>{CATEGORY_TEXT[k].name}</strong>
                    <span className="desc">{CATEGORY_TEXT[k].desc}</span>
                  </span>
                </label>
              ))}
            </div>
            <FieldError show={showMissing} missing={missing} fields={['primary_category']} />
          </fieldset>

          <fieldset className="q" disabled={!obsDone} aria-invalid={bad('additional_categories') || undefined}>
            <legend>{CLASSIFY_TEXT.additionalLabel}</legend>
            <p className="hint">{CLASSIFY_TEXT.additionalHelp}</p>
            <div className="tiles tri">
              {ADDITIONAL_CATEGORIES.map((k: AdditionalCategory) => {
                const checked = r.additional_categories.includes(k);
                const blocked = (r.primary_category === k || r.primary_category === 'A') && !checked;
                return (
                  <label key={k} className={`tile${blocked ? ' blocked' : ''}`}>
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={blocked}
                      onChange={() => onPatch({ additional_categories: toggle(r.additional_categories, k) })}
                    />
                    <span>{k}</span>
                  </label>
                );
              })}
            </div>
            {/* Precedence (RUBRIC-v1.0 §5) is a procedural rule about the reviewer's own selections, shown as soon as it applies. */}
            <FieldError show={showMissing || !!precedenceMessage(r)} missing={missing} fields={['additional_categories']} />
          </fieldset>

          {(r.primary_category === 'CANNOT_DETERMINE' || r.cannot_determine_reason) && (
            <>
              <TextField
                id={`${base}-cd`}
                label={CLASSIFY_TEXT.cdReasonLabel}
                hint={CLASSIFY_TEXT.cdReasonHelp}
                value={r.cannot_determine_reason}
                maxLength={MAX_TEXT_CHARS}
                minLength={MIN_EXPLANATION_CHARS}
                multiline
                invalid={bad('cannot_determine_reason')}
                onChange={(v, countEdit) => onPatch({ cannot_determine_reason: v }, countEdit)}
              />
              <FieldError show={showMissing} missing={missing} fields={['cannot_determine_reason']} />
            </>
          )}
        </StepCard>

        <StepCard n={4} title={STEPS.reasoning.title} intro={STEPS.reasoning.intro} done={reasoningDone}>
          <fieldset className="q" aria-invalid={bad('confidence') || undefined}>
            <legend>{CLASSIFY_TEXT.confidenceLabel}</legend>
            <div className="tiles conf">
              {([1, 2, 3, 4, 5] as const).map((v) => (
                <label key={v} className="tile">
                  <input type="radio" name={`${base}-conf`} value={v} checked={r.confidence === v} onChange={() => onPatch({ confidence: v })} />
                  <span>
                    <strong>{v}</strong> {CLASSIFY_TEXT.confidence[v - 1]}
                  </span>
                </label>
              ))}
            </div>
            <FieldError show={showMissing} missing={missing} fields={['confidence']} />
          </fieldset>
          <TextField
            id={`${base}-expl`}
            label={CLASSIFY_TEXT.explanationLabel}
            hint={CLASSIFY_TEXT.explanationHelp}
            value={r.explanation}
            maxLength={MAX_TEXT_CHARS}
            minLength={MIN_EXPLANATION_CHARS}
            multiline
            invalid={bad('explanation')}
            onChange={(v, countEdit) => onPatch({ explanation: v }, countEdit)}
          />
          <FieldError show={showMissing} missing={missing} fields={['explanation']} />
        </StepCard>
      </fieldset>
    </form>
  );
}
