export const APP_VERSION = '0.4.0';
export const SCHEMA_VERSION = 2;

export const RUBRIC_VERSION = 'RUBRIC-v1.0';
/**
 * 'approved' means the researcher has formally frozen this rubric for the
 * study (Report 009, 2026-10-22). It does not by itself record supervisor or
 * institutional approval (see researcher/docs/RUBRIC-METHODOLOGY.md).
 * While 'provisional' the app shows a notice and every export is stamped so
 * pilot data cannot be mistaken for study data.
 */
export const RUBRIC_STATUS: 'provisional' | 'approved' = 'approved';

export const STORAGE_PREFIX = 'cdpi-labelling';

export const MIN_EXPLANATION_CHARS = 20;
export const MAX_TEXT_CHARS = 4000;
export const MAX_SHORT_TEXT_CHARS = 500;

/**
 * Consent values supplied by the researcher (Report 010, 2026-10-23). Each
 * value is part of the hashed consent text: any change needs a new
 * CONSENT_VERSION. While any value is pending(), the instrument is not final
 * and the server refuses to run as a Vercel production deployment.
 */
/** Marker for a value not yet supplied, e.g. `[${PENDING}: researcher contact]`; never present in a final build. */
export const PENDING = 'TO BE SUPPLIED';
/** How reviewers reach the researcher (no e-mail address is published in the app). */
export const WITHDRAWAL_CONTACT: string = 'the researcher privately through the same communication channel used to invite you';
/** Private Blob store region cpt1. */
export const DATA_REGION_LABEL: string = 'Cape Town, South Africa';
/** Additional data-handling sentence; '' when the region statement suffices. */
export const DATA_HANDLING_STATEMENT: string = '';
export const RETENTION_STATEMENT: string =
  'for the dissertation examination and for any period required by applicable university research-record obligations';
/** After the submission deadline (2026-10-25 23:59 EAT). */
export const WITHDRAWAL_CUTOFF: string = 'Wednesday, 28 October 2026, 11:59 p.m. East Africa Time (UTC+03:00)';

/** Time zone in which the deadline is shown to every reviewer, whatever their device setting. */
export const DEADLINE_TIME_ZONE = 'Africa/Nairobi';
export const DEADLINE_TIME_ZONE_LABEL = 'East Africa Time (UTC+03:00)';

/** Session validity shown to reviewers (enforced server-side). */
export const SESSION_DAYS = 14;

/** Unobtrusive backup reminders. */
export const BACKUP_REMINDER_AFTER_CASES = 5;
export const BACKUP_REMINDER_AFTER_MINUTES = 30;
export const BACKUP_REMINDER_SNOOZE_MINUTES = 20;
