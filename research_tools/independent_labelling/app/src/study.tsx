import { createContext, useContext } from 'react';
import { PRACTICE } from './data/practice';
import type { Me } from './lib/api';
import type { Action } from './lib/session';
import type { FinalSnapshot, SessionStore, StoreStatus, SubmissionState } from './lib/store';
import type { ConsentRecord } from './content/consent';
import type { Dataset, Screen, Session } from './lib/types';
import { isComplete, reviewerCodeError } from './lib/validation';

export interface StudyApi {
  dataset: Dataset;
  store: SessionStore;
  session: Session;
  status: StoreStatus;
  reviewer: string;
  me: Me | null;
  online: boolean;
  final: FinalSnapshot | null;
  consent: ConsentRecord | null;
  consentSha: string;
  submission: SubmissionState;
  /** True once final files exist: answers are locked until editing is reopened. */
  locked: boolean;
  dispatch: (a: Action) => void;
  go: (s: Screen) => void;
  exportDraft: () => Promise<void>;
  submit: () => Promise<void>;
  retrySubmit: () => Promise<void>;
  reopenEditing: () => void;
  downloadFinal: (kind: 'json' | 'csv') => void;
  resetLocal: () => void;
  openDocs: () => void;
  openBreak: () => void;
  refreshMe: () => Promise<void>;
}

export const StudyContext = createContext<StudyApi | null>(null);

export function useStudy(): StudyApi {
  const s = useContext(StudyContext);
  if (!s) throw new Error('StudyContext missing');
  return s;
}

export function identityDone(s: Session): boolean {
  return !reviewerCodeError(s.reviewer_code) && !!s.attestation.attested_at;
}

export function practiceDone(s: Session): boolean {
  return PRACTICE.every((p) => !!s.practice_submitted[p.case.case_id]);
}

export function completeCount(s: Session, d: Dataset): number {
  return d.cases.filter((c) => isComplete(c, s.responses[c.case_id])).length;
}

export function hasResearchProgress(s: Session): boolean {
  return Object.values(s.responses).some((r) => r.edit_count > 0);
}
