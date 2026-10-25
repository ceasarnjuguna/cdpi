import { describe, expect, it } from 'vitest';
import { DATASET } from '../lib/dataset';
import { emptyResponse } from '../lib/session';
import { completeResponse } from './fixtures';
import { caseResponseErrors, caseStatus, isComplete, missingItems, observationsComplete, precedenceMessage, reviewerCodeError } from '../lib/validation';

const c = DATASET.cases[0];

describe('reviewer code', () => {
  it('accepts pseudonymous codes and rejects others', () => {
    expect(reviewerCodeError('RV-07')).toBeNull();
    expect(reviewerCodeError('rev_b2')).toBeNull();
    expect(reviewerCodeError('')).not.toBeNull();
    expect(reviewerCodeError('Jane Smith')).not.toBeNull();
    expect(reviewerCodeError('a')).not.toBeNull();
    expect(reviewerCodeError('x'.repeat(25))).not.toBeNull();
    expect(reviewerCodeError('-lead')).not.toBeNull();
  });
});

describe('completeness rules', () => {
  it('treats an untouched case as not started', () => {
    expect(caseStatus(c, undefined)).toBe('not_started');
    expect(caseStatus(c, emptyResponse(c.case_id))).toBe('not_started');
  });

  it('accepts a complete A response', () => {
    const r = completeResponse(c.case_id);
    expect(missingItems(c, r)).toEqual([]);
    expect(caseStatus(c, r)).toBe('complete');
  });

  it('requires the denial mechanism when O1 is yes', () => {
    const r = completeResponse(c.case_id, { cloud_permits_onprem_denies: 'yes', primary_category: 'B', acl_rules: ['R1'] });
    expect(missingItems(c, r).map((m) => m.field)).toContain('onprem_denial_mechanism');
  });

  it('requires unreachable and covering rules when O3 or O4 is yes', () => {
    const r = completeResponse(c.case_id, { opposing_shadow_present: 'yes', redundancy_present: 'yes', primary_category: 'C', acl_rules: ['R2'] });
    const f = missingItems(c, r).map((m) => m.field);
    for (const k of ['opposing_shadowed_rules', 'opposing_shadowing_rules', 'redundant_rules', 'redundancy_covering_rules']) expect(f).toContain(k);
  });

  it('requires every observation before categories count', () => {
    const r = { ...completeResponse(c.case_id), redundancy_present: null };
    expect(observationsComplete(r)).toBe(false);
    expect(observationsComplete(completeResponse(c.case_id))).toBe(true);
  });

  it('allows A alongside reverse-direction and redundancy observations', () => {
    const r = completeResponse(c.case_id, {
      onprem_permits_cloud_denies: 'yes',
      redundancy_present: 'yes',
      redundant_rules: ['R3'],
      redundancy_covering_rules: ['R1'],
    });
    expect(isComplete(c, r)).toBe(true);
  });

  it('requires rule references for B, C and D', () => {
    const r = completeResponse(c.case_id, { primary_category: 'D' });
    expect(missingItems(c, r).map((m) => m.field)).toContain('acl_rules');
    expect(isComplete(c, { ...r, sg_rules: ['S1'] })).toBe(true);
  });

  it('requires a reason for Cannot determine but allows suspected additional categories', () => {
    const r = completeResponse(c.case_id, { primary_category: 'CANNOT_DETERMINE', additional_categories: ['C'] });
    expect(missingItems(c, r).map((m) => m.field)).toEqual(['cannot_determine_reason']);
    expect(isComplete(c, { ...r, cannot_determine_reason: 'The wildcard mask on R3 is non-contiguous.' })).toBe(true);
  });

  it('flags (but never changes) contradictory category combinations', () => {
    const withA = completeResponse(c.case_id, { additional_categories: ['C'] });
    expect(missingItems(c, withA).map((m) => m.field)).toContain('additional_categories');
    expect(withA.additional_categories).toEqual(['C']);
    const dup = completeResponse(c.case_id, { primary_category: 'C', additional_categories: ['C'], acl_rules: ['R1'] });
    expect(missingItems(c, dup).map((m) => m.field)).toContain('additional_categories');
  });

  it('allows Unsure answers to observations', () => {
    const r = completeResponse(c.case_id, { onprem_permits_cloud_denies: 'unsure', opposing_shadow_present: 'unsure', redundancy_present: 'unsure' });
    expect(isComplete(c, r)).toBe(true);
  });

  it('requires a meaningful explanation', () => {
    expect(isComplete(c, completeResponse(c.case_id, { explanation: '   short   ' }))).toBe(false);
  });
});

describe('strict response schema', () => {
  it('accepts a well-formed response', () => {
    expect(caseResponseErrors(completeResponse(c.case_id, { acl_rules: ['R1', 'R-implicit'], sg_rules: ['S-implicit'] }), c)).toEqual([]);
  });

  it('rejects unknown fields, bad enums and unknown rule references', () => {
    const bad = { ...completeResponse(c.case_id), injected: 'x' };
    expect(caseResponseErrors(bad, c).join()).toMatch(/unknown field injected/);
    expect(caseResponseErrors(completeResponse(c.case_id, { primary_category: 'E' as never }), c).join()).toMatch(/primary_category/);
    expect(caseResponseErrors(completeResponse(c.case_id, { acl_rules: ['R99'] }), c).join()).toMatch(/unknown ACL/);
    expect(caseResponseErrors(completeResponse(c.case_id, { sg_rules: ['R1'] }), c).join()).toMatch(/unknown SG/);
    expect(caseResponseErrors(completeResponse(c.case_id, { confidence: 9 as never }), c).join()).toMatch(/confidence/);
    expect(caseResponseErrors(completeResponse(c.case_id, { acl_rules: ['R1', 'R1'] }), c).join()).toMatch(/acl_rules/);
    expect(caseResponseErrors(completeResponse(c.case_id, { first_viewed_at: 'yesterday' }), c).join()).toMatch(/timestamp/);
    expect(caseResponseErrors(completeResponse(c.case_id, { explanation: 'x'.repeat(5000) }), c).join()).toMatch(/too long/);
  });

  it('rejects a response filed under the wrong case', () => {
    expect(caseResponseErrors(completeResponse('CASE-002'), c).join()).toMatch(/does not match/);
  });

  it('rejects missing fields', () => {
    const { explanation: _omit, ...partial } = completeResponse(c.case_id);
    expect(caseResponseErrors(partial, c).join()).toMatch(/missing field explanation/);
  });
});

describe('O3/O4 exclusivity per unreachable entry (RUBRIC-v1.0 §3)', () => {
  const base = {
    opposing_shadow_present: 'yes' as const,
    redundancy_present: 'yes' as const,
    opposing_shadowing_rules: ['R1'],
    redundancy_covering_rules: ['R1'],
    primary_category: 'C' as const,
    acl_rules: ['R1'],
  };
  it('rejects the same entry under both O3a and O4a, neutrally and without changing answers', () => {
    const r = completeResponse(c.case_id, { ...base, opposing_shadowed_rules: ['R3'], redundant_rules: ['R3', 'R4'] });
    const m = missingItems(c, r).find((x) => x.field === 'redundant_rules');
    expect(m?.message).toMatch(/R3 is listed as unreachable under both O3 and O4/);
    expect(m?.message).not.toMatch(/\b(category|B|C|D)\b/); // no category suggestion
    expect(observationsComplete(r)).toBe(false);
    expect(r.redundant_rules).toEqual(['R3', 'R4']); // nothing altered
  });
  it('allows distinct entries to support both observations, and a shared covering entry', () => {
    const r = completeResponse(c.case_id, { ...base, opposing_shadowed_rules: ['R3'], redundant_rules: ['R4'] });
    expect(missingItems(c, r)).toEqual([]);
  });
});

describe('category precedence B > D > C (RUBRIC-v1.0 §5, decision M4)', () => {
  const withRules = { acl_rules: ['R1'] };
  it('accepts the rubric order: B primary with C and D additional; D primary with C additional', () => {
    expect(isComplete(c, completeResponse(c.case_id, { ...withRules, primary_category: 'B', additional_categories: ['C', 'D'] }))).toBe(true);
    expect(isComplete(c, completeResponse(c.case_id, { ...withRules, primary_category: 'D', additional_categories: ['C'] }))).toBe(true);
    expect(isComplete(c, completeResponse(c.case_id, { ...withRules, primary_category: 'C' }))).toBe(true);
  });
  it('flags a primary category that is not first in the order, using only the selected categories', () => {
    const r = completeResponse(c.case_id, { ...withRules, primary_category: 'C', additional_categories: ['B'] });
    const m = missingItems(c, r).find((x) => x.field === 'additional_categories');
    expect(m?.message).toBe(
      'The rubric’s order is B, then D, then C. Among the categories you selected, B comes first, so record B as the primary category and C as an additional category.',
    );
    expect(precedenceMessage(r)).toBe(m?.message);
    expect(r.primary_category).toBe('C'); // nothing altered
    expect(r.additional_categories).toEqual(['B']);
    // D primary with B additional: B must be primary.
    expect(precedenceMessage({ primary_category: 'D', additional_categories: ['C', 'B'] })).toMatch(/B comes first, so record B as the primary category and D/);
    // C primary with D additional: D must be primary.
    expect(precedenceMessage({ primary_category: 'C', additional_categories: ['D'] })).toMatch(/D comes first/);
  });
  it('mixed B and C findings: B primary, C additional (the written-deny / unreachable-permit clarification)', () => {
    const r = completeResponse(c.case_id, {
      cloud_permits_onprem_denies: 'yes',
      onprem_denial_mechanism: ['explicit_deny'],
      opposing_shadow_present: 'yes',
      opposing_shadowed_rules: ['R3'],
      opposing_shadowing_rules: ['R1'],
      primary_category: 'B',
      additional_categories: ['C'],
      acl_rules: ['R1', 'R3'],
    });
    expect(missingItems(c, r)).toEqual([]);
  });
  it('does not apply to Cannot determine (suspected categories, any order)', () => {
    const r = completeResponse(c.case_id, {
      primary_category: 'CANNOT_DETERMINE',
      additional_categories: ['C', 'B'],
      cannot_determine_reason: 'Two readings of R3 remain plausible.',
    });
    expect(precedenceMessage(r)).toBeNull();
    expect(isComplete(c, r)).toBe(true);
  });
  it('A with O2 = Yes stays a complete A answer; the A message uses the rubric wording', () => {
    expect(isComplete(c, completeResponse(c.case_id, { onprem_permits_cloud_denies: 'yes' }))).toBe(true);
    const m = missingItems(c, completeResponse(c.case_id, { additional_categories: ['B'] })).find((x) => x.field === 'additional_categories');
    expect(m?.message).toMatch(/^A \(no B, C or D finding\) cannot be combined/);
    expect(m?.message).not.toMatch(/anomaly/);
  });
  it('never suggests a category from the policies: the message only names categories the reviewer selected', () => {
    for (const [p, add] of [['C', ['D']], ['D', ['B']], ['C', ['B', 'D']]] as const) {
      const msg = precedenceMessage({ primary_category: p, additional_categories: [...add] })!;
      const named = new Set(msg.replace('The rubric’s order is B, then D, then C.', '').match(/\b[BCD]\b/g));
      for (const n of named) expect([p, ...add]).toContain(n);
    }
  });
});
