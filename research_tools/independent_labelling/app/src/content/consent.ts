// Consent to taking part and to remote submission. Shared by the client
// (display, acceptance record) and the server (verification and receipt
// metadata). The exact text is hashed; any wording or value change must use a
// new CONSENT_VERSION and be archived under researcher/docs/instrument/.
//
// Consent is recorded OUTSIDE the response export (in local state and in
// the server receipt), so the existing export schema is unchanged.
//
// consent-v1 (Report 010): a brief notice for voluntary expert annotation of
// technical policy configurations. Values come from config.ts.

import {
  DATA_HANDLING_STATEMENT,
  DATA_REGION_LABEL,
  PENDING,
  RETENTION_STATEMENT,
  RUBRIC_STATUS,
  WITHDRAWAL_CONTACT,
  WITHDRAWAL_CUTOFF,
} from '../config.js';

export const CONSENT_VERSION = 'consent-v1';

export const CONSENT_TITLE = 'Taking part and how your annotations are handled';

export const CONSENT_POINTS: string[] = [
  'This is voluntary, independent technical labelling of 20 anonymised network-policy pairs. It is not an assessment of you or of your professional competence. You can stop at any time before you press Submit, without giving a reason.',
  'You are identified only by the pseudonymous reviewer code shown above. The application does not ask for your name or employer. The researcher knows which code was sent to you.',
  [
    'Your annotations stay in this browser until you press Submit. Your completed annotations and explanations are then sent over an encrypted connection, together with your declarations, timestamps, edit counts and version and integrity information,',
    `to private storage operated for the researcher by Vercel Inc. (a United States company) in ${DATA_REGION_LABEL}.`,
    DATA_HANDLING_STATEMENT,
  ]
    .filter(Boolean)
    .join(' '),
  'Vercel may process normal technical request logs, such as IP addresses and request times, to operate the service. These logs are not research data.',
  `Only the researcher retrieves the original submissions. Remote copies are deleted within 14 days of verified retrieval. The verified annotations are kept securely ${RETENTION_STATEMENT}.`,
  'The technical annotations may be analysed and reported in aggregate, without naming reviewers. Your explanations will not be quoted word for word unless you separately agree.',
  `You can ask for your annotations to be withdrawn until ${WITHDRAWAL_CUTOFF} by contacting ${WITHDRAWAL_CONTACT}.`,
];

export const CONSENT_STATEMENT =
  'I have read this information. I take part voluntarily, and I agree that my completed annotations will be submitted and handled as described.';

/** Exact text that is hashed (title, points and statement, newline-joined). */
export function consentText(): string {
  return [CONSENT_TITLE, ...CONSENT_POINTS, CONSENT_STATEMENT].join('\n');
}

/** True only when no researcher-supplied value is missing and the version is final (not -rc/-draft). */
export function consentFinal(): boolean {
  return /^consent-v\d+$/.test(CONSENT_VERSION) && !consentText().includes(PENDING);
}

/** The instrument may collect real responses only when consent is final and the rubric approved. */
export function instrumentFinal(): boolean {
  return consentFinal() && RUBRIC_STATUS === 'approved';
}

export interface ConsentRecord {
  version: string;
  text_sha256: string;
  accepted_at: string;
}
