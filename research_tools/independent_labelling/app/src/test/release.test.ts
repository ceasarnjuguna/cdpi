// @vitest-environment node
// Release 0.4.0 (Report 010): the versions the client, server, consent and
// exports carry must agree, the instrument must be final, and the deadline
// must be shown identically to every reviewer in the study's time zone.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { APP_VERSION, PENDING, RUBRIC_STATUS, RUBRIC_VERSION, SCHEMA_VERSION } from '../config';
import { CONSENT_VERSION, consentFinal, consentText, instrumentFinal } from '../content/consent';
import { WORDING_VERSION } from '../content/wording';
import { fmtDeadline } from '../screens';

const APP = join(__dirname, '..', '..');

describe('release 0.4.0', () => {
  it('is a final instrument with agreeing versions', () => {
    expect(APP_VERSION).toBe('0.4.0');
    expect(WORDING_VERSION).toBe(`app-${APP_VERSION}`);
    expect(CONSENT_VERSION).toBe('consent-v1');
    expect(RUBRIC_VERSION).toBe('RUBRIC-v1.0');
    expect(RUBRIC_STATUS).toBe('approved');
    expect(SCHEMA_VERSION).toBe(2);
    expect(consentText()).not.toContain(PENDING);
    expect(consentFinal()).toBe(true);
    expect(instrumentFinal()).toBe(true);
    const manifest = JSON.parse(readFileSync(join(APP, 'server', 'generated', 'manifest.json'), 'utf8'));
    expect(manifest.rubric_file).toBe(`${RUBRIC_VERSION}.md`);
  });

  it('states the confirmed consent values', () => {
    const t = consentText();
    expect(t).toContain('Cape Town, South Africa');
    expect(t).toContain('within 14 days of verified retrieval');
    expect(t).toContain('the researcher privately through the same communication channel used to invite you');
    expect(t).toContain('Wednesday, 28 October 2026, 11:59 p.m. East Africa Time (UTC+03:00)');
    expect(t).not.toMatch(/@|ethics approv|exempt/i);
  });

  it('shows the deadline in East Africa Time whatever the device time zone', () => {
    expect(fmtDeadline('2026-10-25T20:59:00Z')).toBe('Sunday, 25 October 2026, 11:59 p.m. East Africa Time (UTC+03:00)');
    expect(fmtDeadline('2026-10-25T23:59:00+03:00')).toBe(fmtDeadline('2026-10-25T20:59:00Z'));
    expect(fmtDeadline(null)).toBeNull();
    expect(fmtDeadline('not a date')).toBeNull();
  });
});
