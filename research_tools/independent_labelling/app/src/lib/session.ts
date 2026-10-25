import { SCHEMA_VERSION } from '../config';
import type { CaseResponse, Dataset, Screen, Session } from './types';

export function emptyResponse(caseId: string): CaseResponse {
  return {
    case_id: caseId,
    cloud_permits_onprem_denies: null,
    onprem_denial_mechanism: [],
    onprem_permits_cloud_denies: null,
    opposing_shadow_present: null,
    opposing_shadowed_rules: [],
    opposing_shadowing_rules: [],
    redundancy_present: null,
    redundant_rules: [],
    redundancy_covering_rules: [],
    acl_rules: [],
    sg_rules: [],
    affected_traffic: '',
    primary_category: null,
    additional_categories: [],
    confidence: null,
    explanation: '',
    cannot_determine_reason: '',
    first_viewed_at: null,
    last_modified_at: null,
    edit_count: 0,
  };
}

export function newSession(dataset: Dataset, now: string): Session {
  return {
    schema_version: SCHEMA_VERSION,
    dataset_version: dataset.dataset_version,
    dataset_sha256: dataset.dataset_sha256,
    reviewer_code: '',
    attestation: {
      independent: false,
      no_tool_outputs: false,
      no_ai: false,
      local_only_understood: false,
      attested_at: null,
    },
    started_at: now,
    practice: {},
    practice_submitted: {},
    responses: {},
    screen: { name: 'intro' },
    last_draft_export_at: null,
    final_exports: [],
  };
}

export type Kind = 'practice' | 'research';

export type Action =
  | { type: 'setReviewer'; code: string }
  | { type: 'setAttestation'; patch: Partial<Session['attestation']>; now: string }
  | { type: 'go'; screen: Screen }
  | { type: 'view'; kind: Kind; caseId: string; now: string }
  /**
   * countEdit=false continues an edit already counted (e.g. further keystrokes
   * in the same text field while it keeps focus), so edit_count records
   * distinct edits rather than individual keystrokes.
   */
  | { type: 'update'; kind: Kind; caseId: string; patch: Partial<CaseResponse>; now: string; countEdit?: boolean }
  | { type: 'submitPractice'; caseId: string; now: string }
  | { type: 'draftExported'; at: string }
  | { type: 'finalExported'; at: string }
  | { type: 'replace'; session: Session };

function bucket(kind: Kind): 'practice' | 'responses' {
  return kind === 'practice' ? 'practice' : 'responses';
}

/**
 * Pure state transitions. Responses are only ever changed by an explicit
 * 'update' from the reviewer; nothing here infers, corrects or resolves an
 * answer.
 */
export function reducer(s: Session, a: Action): Session {
  switch (a.type) {
    case 'setReviewer':
      return { ...s, reviewer_code: a.code };
    case 'setAttestation': {
      const att = { ...s.attestation, ...a.patch };
      const all = att.independent && att.no_tool_outputs && att.no_ai && att.local_only_understood;
      att.attested_at = all ? (s.attestation.attested_at ?? a.now) : null;
      return { ...s, attestation: att };
    }
    case 'go':
      return { ...s, screen: a.screen };
    case 'view': {
      const b = bucket(a.kind);
      const cur = s[b][a.caseId] ?? emptyResponse(a.caseId);
      if (cur.first_viewed_at) return s;
      return { ...s, [b]: { ...s[b], [a.caseId]: { ...cur, first_viewed_at: a.now } } };
    }
    case 'update': {
      const b = bucket(a.kind);
      const cur = s[b][a.caseId] ?? { ...emptyResponse(a.caseId), first_viewed_at: a.now };
      const next: CaseResponse = {
        ...cur,
        ...a.patch,
        case_id: a.caseId,
        last_modified_at: a.now,
        edit_count: cur.edit_count + (a.countEdit === false && cur.edit_count > 0 ? 0 : 1),
      };
      return { ...s, [b]: { ...s[b], [a.caseId]: next } };
    }
    case 'submitPractice':
      return {
        ...s,
        practice_submitted: { ...s.practice_submitted, [a.caseId]: s.practice_submitted[a.caseId] ?? a.now },
      };
    case 'draftExported':
      return { ...s, last_draft_export_at: a.at };
    case 'finalExported':
      return { ...s, final_exports: [...s.final_exports, a.at] };
    case 'replace':
      return a.session;
  }
}

export function nowIso(): string {
  return new Date().toISOString();
}
