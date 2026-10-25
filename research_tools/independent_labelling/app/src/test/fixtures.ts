import { emptyResponse } from '../lib/session';
import type { CaseResponse } from '../lib/types';

export function completeResponse(caseId: string, over: Partial<CaseResponse> = {}): CaseResponse {
  return {
    ...emptyResponse(caseId),
    cloud_permits_onprem_denies: 'no',
    onprem_permits_cloud_denies: 'no',
    opposing_shadow_present: 'no',
    redundancy_present: 'no',
    primary_category: 'A',
    confidence: 4,
    explanation: 'Every SG permit is mirrored by an ACL permit.',
    first_viewed_at: '2026-10-19T10:00:00.000Z',
    last_modified_at: '2026-10-19T10:05:00.000Z',
    edit_count: 7,
    ...over,
  };
}
