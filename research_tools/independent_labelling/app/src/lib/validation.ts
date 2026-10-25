import { MAX_SHORT_TEXT_CHARS, MAX_TEXT_CHARS, MIN_EXPLANATION_CHARS } from '../config.js';
import {
  ACL_IMPLICIT,
  ADDITIONAL_CATEGORIES,
  CaseResponse,
  Dataset,
  PolicyCase,
  PRIMARY_CATEGORIES,
  SG_IMPLICIT,
} from './types.js';

// ---------------------------------------------------------------------------
// Reviewer code
// ---------------------------------------------------------------------------
const REVIEWER_CODE_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{1,23}$/;

export function reviewerCodeError(code: string): string | null {
  const c = code.trim();
  if (!c) return 'Enter the reviewer code you were given.';
  if (!REVIEWER_CODE_RE.test(c)) {
    return 'Use 2–24 characters: letters, digits, hyphen or underscore (no spaces). Do not use your real name.';
  }
  return null;
}

// ---------------------------------------------------------------------------
// Rule references
// ---------------------------------------------------------------------------
export function aclRefs(c: PolicyCase): string[] {
  return c.cisco.lines.filter((l) => l.rule).map((l) => l.rule as string);
}

export function sgRefs(c: PolicyCase): string[] {
  return c.aws.ingress_rules.map((r) => r.ref);
}

// ---------------------------------------------------------------------------
// Completeness (what is still required before a case counts as complete)
// ---------------------------------------------------------------------------
export interface Missing {
  field: string;
  message: string;
}

/** Factual observations (O1–O4) that must be recorded before any category. */
export function observationMissing(r: CaseResponse): Missing[] {
  const out: Missing[] = [];
  if (!r.cloud_permits_onprem_denies)
    out.push({ field: 'cloud_permits_onprem_denies', message: 'Answer observation O1 (cloud permits, on-prem denies).' });
  if (r.cloud_permits_onprem_denies === 'yes' && r.onprem_denial_mechanism.length === 0)
    out.push({ field: 'onprem_denial_mechanism', message: 'O1: say whether the ACL denial is explicit, implicit, or both.' });
  if (!r.onprem_permits_cloud_denies)
    out.push({ field: 'onprem_permits_cloud_denies', message: 'Answer observation O2 (on-prem permits, cloud denies).' });
  if (!r.opposing_shadow_present)
    out.push({ field: 'opposing_shadow_present', message: 'Answer observation O3 (unreachable entry, opposite action).' });
  if (r.opposing_shadow_present === 'yes') {
    if (r.opposing_shadowed_rules.length === 0)
      out.push({ field: 'opposing_shadowed_rules', message: 'O3: select the unreachable entry or entries.' });
    if (r.opposing_shadowing_rules.length === 0)
      out.push({ field: 'opposing_shadowing_rules', message: 'O3: select the earlier entry or entries that cover them.' });
  }
  if (!r.redundancy_present)
    out.push({ field: 'redundancy_present', message: 'Answer observation O4 (unreachable entry, same action).' });
  if (r.redundancy_present === 'yes') {
    if (r.redundant_rules.length === 0)
      out.push({ field: 'redundant_rules', message: 'O4: select the redundant entry or entries.' });
    if (r.redundancy_covering_rules.length === 0)
      out.push({ field: 'redundancy_covering_rules', message: 'O4: select the earlier entry or entries that cover them.' });
  }
  // RUBRIC-v1.0 §3: each unreachable entry is O3 (opposite-action entries decide
  // some of its packets) OR O4 (same-action entries decide all of them), never
  // both. Distinct entries may support both observations. Neutral reminder only:
  // nothing is changed automatically and no category is suggested.
  const both = r.opposing_shadowed_rules.filter((x) => r.redundant_rules.includes(x));
  if (both.length)
    out.push({
      field: 'redundant_rules',
      message: `${both.join(', ')} ${both.length === 1 ? 'is' : 'are'} listed as unreachable under both O3 and O4. Each unreachable line belongs to only one of them; keep ${both.length === 1 ? 'it' : 'each'} under one.`,
    });
  return out;
}

export function observationsComplete(r: CaseResponse): boolean {
  return observationMissing(r).length === 0;
}

export function missingItems(_c: PolicyCase, r: CaseResponse | undefined): Missing[] {
  if (!r) return [{ field: 'all', message: 'Case not started.' }];
  const out: Missing[] = observationMissing(r);

  if (!r.primary_category) {
    out.push({ field: 'primary_category', message: 'Select a primary category (or Cannot determine).' });
  } else {
    if (r.primary_category === 'A' && r.additional_categories.length > 0)
      out.push({
        field: 'additional_categories',
        message: 'A (no B, C or D finding) cannot be combined with additional categories. Clear them or change the primary category.',
      });
    if ((r.additional_categories as string[]).includes(r.primary_category))
      out.push({ field: 'additional_categories', message: 'An additional category repeats the primary category.' });
    const prec = precedenceMessage(r);
    if (prec) out.push({ field: 'additional_categories', message: prec });
    if (['B', 'C', 'D'].includes(r.primary_category) && r.acl_rules.length + r.sg_rules.length === 0)
      out.push({ field: 'acl_rules', message: 'O5: select at least one relevant ACL or SG rule for this category.' });
    if (r.primary_category === 'CANNOT_DETERMINE' && r.cannot_determine_reason.trim().length < MIN_EXPLANATION_CHARS)
      out.push({
        field: 'cannot_determine_reason',
        message: `Explain why the case cannot be determined (at least ${MIN_EXPLANATION_CHARS} characters).`,
      });
  }

  if (r.confidence === null) out.push({ field: 'confidence', message: 'Select a confidence level.' });
  if (r.explanation.trim().length < MIN_EXPLANATION_CHARS)
    out.push({ field: 'explanation', message: `Write a brief explanation (at least ${MIN_EXPLANATION_CHARS} characters).` });
  return out;
}

/** RUBRIC-v1.0 §5 precedence among B, C and D. */
export const CATEGORY_PRECEDENCE = ['B', 'D', 'C'] as const;

/**
 * Decision M4 (Report 009): when the primary category is B, C or D, it must come
 * first in the rubric's order among the categories the reviewer selected. Uses
 * only the reviewer's own selections: nothing is inferred from the policies and
 * no category is suggested. Not applied to Cannot determine, whose additional
 * categories are suspected findings (§6).
 */
export function precedenceMessage(r: Pick<CaseResponse, 'primary_category' | 'additional_categories'>): string | null {
  const p = r.primary_category;
  if (p !== 'B' && p !== 'C' && p !== 'D') return null;
  const chosen = new Set<string>([p, ...r.additional_categories]);
  const first = CATEGORY_PRECEDENCE.find((c) => chosen.has(c))!;
  if (first === p) return null;
  return `The rubric’s order is B, then D, then C. Among the categories you selected, ${first} comes first, so record ${first} as the primary category and ${p} as an additional category.`;
}

export function isComplete(c: PolicyCase, r: CaseResponse | undefined): boolean {
  return missingItems(c, r).length === 0;
}

export type CaseStatus = 'not_started' | 'in_progress' | 'complete';

export function caseStatus(c: PolicyCase, r: CaseResponse | undefined): CaseStatus {
  if (!r || r.edit_count === 0) return 'not_started';
  return isComplete(c, r) ? 'complete' : 'in_progress';
}

// ---------------------------------------------------------------------------
// Strict shape validation (used for imported drafts)
// ---------------------------------------------------------------------------
const RESPONSE_KEYS: (keyof CaseResponse)[] = [
  'case_id',
  'cloud_permits_onprem_denies',
  'onprem_denial_mechanism',
  'onprem_permits_cloud_denies',
  'opposing_shadow_present',
  'opposing_shadowed_rules',
  'opposing_shadowing_rules',
  'redundancy_present',
  'redundant_rules',
  'redundancy_covering_rules',
  'acl_rules',
  'sg_rules',
  'affected_traffic',
  'primary_category',
  'additional_categories',
  'confidence',
  'explanation',
  'cannot_determine_reason',
  'first_viewed_at',
  'last_modified_at',
  'edit_count',
];

const TRI = ['yes', 'no', 'unsure'];
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

function isStrArray(v: unknown, allowed?: string[]): v is string[] {
  return (
    Array.isArray(v) &&
    v.every((x) => typeof x === 'string' && (!allowed || allowed.includes(x))) &&
    new Set(v).size === v.length
  );
}

export function caseResponseErrors(raw: unknown, c: PolicyCase): string[] {
  const e: string[] = [];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return ['response is not an object'];
  const r = raw as Record<string, unknown>;
  const where = `response ${String(r.case_id)}`;
  for (const k of Object.keys(r)) if (!RESPONSE_KEYS.includes(k as keyof CaseResponse)) e.push(`${where}: unknown field ${k}`);
  for (const k of RESPONSE_KEYS) if (!(k in r)) e.push(`${where}: missing field ${k}`);
  if (e.length) return e;

  if (r.case_id !== c.case_id) e.push(`${where}: case_id does not match ${c.case_id}`);
  for (const k of ['cloud_permits_onprem_denies', 'onprem_permits_cloud_denies', 'opposing_shadow_present', 'redundancy_present'])
    if (r[k] !== null && !TRI.includes(r[k] as string)) e.push(`${where}: ${k} invalid`);
  if (!isStrArray(r.onprem_denial_mechanism, ['explicit_deny', 'implicit_deny']))
    e.push(`${where}: onprem_denial_mechanism invalid`);
  const acl = [...aclRefs(c), ACL_IMPLICIT];
  const sg = [...sgRefs(c), SG_IMPLICIT];
  for (const k of ['opposing_shadowed_rules', 'opposing_shadowing_rules', 'redundant_rules', 'redundancy_covering_rules', 'acl_rules'])
    if (!isStrArray(r[k], acl)) e.push(`${where}: ${k} contains unknown ACL rule references`);
  if (!isStrArray(r.sg_rules, sg)) e.push(`${where}: sg_rules contains unknown SG rule references`);
  if (r.primary_category !== null && !PRIMARY_CATEGORIES.includes(r.primary_category as never))
    e.push(`${where}: primary_category invalid`);
  if (!isStrArray(r.additional_categories, ADDITIONAL_CATEGORIES)) e.push(`${where}: additional_categories invalid`);
  if (r.confidence !== null && ![1, 2, 3, 4, 5].includes(r.confidence as number)) e.push(`${where}: confidence invalid`);
  for (const [k, max] of [
    ['explanation', MAX_TEXT_CHARS],
    ['cannot_determine_reason', MAX_TEXT_CHARS],
    ['affected_traffic', MAX_SHORT_TEXT_CHARS],
  ] as const)
    if (typeof r[k] !== 'string' || (r[k] as string).length > max) e.push(`${where}: ${k} invalid or too long`);
  for (const k of ['first_viewed_at', 'last_modified_at'])
    if (r[k] !== null && !(typeof r[k] === 'string' && ISO_RE.test(r[k] as string))) e.push(`${where}: ${k} invalid timestamp`);
  if (!Number.isInteger(r.edit_count) || (r.edit_count as number) < 0) e.push(`${where}: edit_count invalid`);
  return e;
}

// ---------------------------------------------------------------------------
// Dataset shape validation (defends against a malformed generated file)
// ---------------------------------------------------------------------------
export function datasetErrors(raw: unknown): string[] {
  const e: string[] = [];
  if (typeof raw !== 'object' || raw === null) return ['dataset is not an object'];
  const d = raw as Partial<Dataset>;
  if (typeof d.dataset_version !== 'string') e.push('dataset_version missing');
  if (typeof d.dataset_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(d.dataset_sha256)) e.push('dataset_sha256 invalid');
  if (!Array.isArray(d.cases)) return [...e, 'cases missing'];
  if (d.case_count !== d.cases.length) e.push('case_count mismatch');
  const ids = new Set<string>();
  d.cases.forEach((c, i) => {
    if (!/^CASE-\d{3}$/.test(c?.case_id ?? '')) e.push(`case ${i}: bad case_id`);
    if (ids.has(c.case_id)) e.push(`case ${i}: duplicate case_id`);
    ids.add(c.case_id);
    if (!Array.isArray(c.cisco?.lines) || !c.cisco.lines.length) e.push(`${c.case_id}: no cisco lines`);
    if (!Array.isArray(c.aws?.ingress_rules)) e.push(`${c.case_id}: no SG rules`);
    if (typeof c.context?.protected_cidr !== 'string') e.push(`${c.case_id}: no protected subnet`);
    const allowedKeys = ['case_id', 'context', 'cisco', 'aws'];
    for (const k of Object.keys(c)) if (!allowedKeys.includes(k)) e.push(`${c.case_id}: unexpected field ${k}`);
  });
  return e;
}
