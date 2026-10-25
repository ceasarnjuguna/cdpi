// @vitest-environment node
// The exact reviewer-facing instrument wording is archived (researcher-only)
// and must stay in sync with what the app shows. Regenerate deliberately with:
//   ARCHIVE_WORDING=1 npx vitest run src/test/wording.test.ts
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { APP_VERSION, RUBRIC_VERSION } from '../config';
import { CONSENT_VERSION, consentText } from '../content/consent';
import { DECLARATIONS } from '../content/declarations';
import { CATEGORY_TEXT, CLASSIFY_TEXT, MECHANISM_TEXT, Q, STEPS, SUB_PICKERS, TRI_TEXT, WORDING_VERSION } from '../content/wording';

const APP = join(__dirname, '..', '..');
const ARCHIVE = join(APP, '..', 'researcher', 'docs', 'instrument', `REVIEWER-WORDING-${WORDING_VERSION}.md`);
const sha = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');

function render(): string {
  const doc = (f: string) => readFileSync(join(APP, f), 'utf8');
  const L: string[] = [
    `# Reviewer-facing instrument wording: ${WORDING_VERSION} (app ${APP_VERSION})`,
    '',
    'Researcher-only archive, generated from the live source modules by app/src/test/wording.test.ts. Do not edit by hand.',
    '',
    '## Document hashes (SHA-256 of the bundled text)',
    '',
    `- RUBRIC-v1.0.md (${RUBRIC_VERSION}): \`${sha(doc('RUBRIC-v1.0.md'))}\``,
    `- REVIEWER_GUIDE.md: \`${sha(doc('REVIEWER_GUIDE.md'))}\``,
    `- ESSENTIALS.md: \`${sha(doc('ESSENTIALS.md'))}\``,
    `- Consent text ${CONSENT_VERSION}: \`${sha(consentText())}\``,
    '',
    '## Declarations (exported in `attestation`, schema unchanged)',
    '',
    ...Object.entries(DECLARATIONS).map(([k, v]) => `- \`${k}\`: ${v}`),
    '',
    `## Consent (${CONSENT_VERSION}; recorded in the server receipt, not in the export)`,
    '',
    '```',
    consentText(),
    '```',
    '',
    '## Steps',
    '',
    ...Object.entries(STEPS).map(([k, v]) => `- ${k}: **${v.title}**: ${v.intro}`),
    '',
    '## Questions',
    '',
  ];
  for (const [k, q] of Object.entries(Q)) {
    L.push(`### ${k}`, '', `**${q.label}**`, '');
    for (const h of q.help) L.push(`- ${h}`);
    L.push('');
  }
  L.push('## Answer options', '', ...Object.entries(TRI_TEXT).map(([k, v]) => `- ${k}: ${v}`), ...Object.entries(MECHANISM_TEXT).map(([k, v]) => `- ${k}: ${v}`), ...Object.entries(SUB_PICKERS).map(([k, v]) => `- ${k}: ${v}`), '');
  L.push('## Categories', '', ...Object.entries(CATEGORY_TEXT).map(([k, v]) => `- ${k}: **${v.name}**: ${v.desc}`), '');
  L.push('## Classification and reasoning text', '', ...Object.entries(CLASSIFY_TEXT).map(([k, v]) => `- ${k}: ${Array.isArray(v) ? v.join(' / ') : v}`), '');
  return L.join('\n');
}

describe.skipIf(!existsSync(join(APP, '..', 'researcher')))('instrument wording archive', () => {
  it('matches the archived wording for this version', () => {
    const text = render();
    if (process.env.ARCHIVE_WORDING === '1') {
      mkdirSync(dirname(ARCHIVE), { recursive: true });
      writeFileSync(ARCHIVE, text);
    }
    expect(existsSync(ARCHIVE), 'archive missing: run with ARCHIVE_WORDING=1').toBe(true);
    expect(readFileSync(ARCHIVE, 'utf8')).toBe(text);
  });
});
