// Reviewer-facing wording of the response instrument (single source).
//
// Plain-language presentation of RUBRIC-v1.0. The underlying response
// fields and values are unchanged; only the text shown to reviewers lives
// here. Every change to this file must be archived under
// researcher/docs/instrument/ (see src/test/wording.test.ts) and must keep
// the meaning identical to RUBRIC-v1.0.

import type { PrimaryCategory } from '../lib/types';

export interface QuestionText {
  label: string;
  help: string[];
}

export const WORDING_VERSION = 'app-0.4.0';

export const STEPS = {
  observe: { title: 'Observe', intro: 'Record what the two policies actually do. The category step unlocks once these four are answered.' },
  rules: { title: 'Relevant rules', intro: 'Mark the lines that support what you found. Use the ＋ beside a line in the policies, or tick them here.' },
  classify: { title: 'Classify', intro: 'Choose the category that best describes this pair under the rubric.' },
  reasoning: { title: 'Confidence and reasoning', intro: 'Tell us how sure you are and why.' },
} as const;

export const Q: Record<'O1' | 'O1a' | 'O2' | 'O3' | 'O4' | 'O5acl' | 'O5sg' | 'O6', QuestionText> = {
  O1: {
    label: 'O1. Does AWS allow any traffic that Cisco blocks?',
    help: [
      'Pick a packet addressed to the protected subnet. If any Security Group rule allows it, but the Cisco ACL’s effective (first-match) decision is to deny it, answer Yes.',
      'Cisco can block a packet in two different ways: a written deny line is the first line that matches it, or no line matches at all, so the implicit deny at the end applies. You will be asked which.',
    ],
  },
  O1a: {
    label: 'How does Cisco block that traffic? (tick all that apply)',
    help: [],
  },
  O2: {
    label: 'O2. Does Cisco allow any traffic that no AWS rule allows?',
    help: [
      'This is the reverse direction: the ACL’s first-match decision is permit, but no Security Group ingress rule matches the packet.',
      'It is recorded separately for later review and does not, by itself, decide a category.',
    ],
  },
  O3: {
    label: 'O3. Is any Cisco line never reached because earlier lines with the opposite action already decide its traffic?',
    help: [
      'A line is never reached (unreachable) only if earlier lines, alone or together, match every packet it would match. Partial overlap does not count.',
      'Answer Yes when, for an unreachable line, earlier lines with the opposite action (permit versus deny) decide at least some of its traffic. Example pattern: permit tcp 10.0.0.0 0.0.255.255 … eq 22, followed later by deny tcp host 10.0.5.5 … eq 22.',
      'Each unreachable line belongs to O3 or O4, not both. A configuration can have O3 for one line and O4 for a different line.',
    ],
  },
  O4: {
    label: 'O4. Is any Cisco line never reached because earlier lines with the same action decide all of its traffic?',
    help: [
      'This is redundancy: every packet the line would match is already decided by earlier lines with the same action, so removing it would change nothing.',
      'If any of its traffic is decided by an opposite-action line instead, record that line under O3, not here.',
      'Redundancy is recorded separately for later review and is not category C.',
    ],
  },
  O5acl: {
    label: 'O5. Relevant Cisco lines',
    help: ['Include R-implicit when the implicit deny is what blocks the traffic.'],
  },
  O5sg: {
    label: 'O5. Relevant AWS rules',
    help: ['Include S-implicit when the Security Group’s implicit deny is what blocks the traffic.'],
  },
  O6: {
    label: 'O6. Example packet or affected traffic (optional)',
    help: ['For example: tcp/5432 from 0.0.0.0/0.'],
  },
};

export const MECHANISM_TEXT = {
  explicit_deny: 'A written deny line is the first line that matches it',
  implicit_deny: 'No line matches it, so the implicit deny applies',
} as const;

export const SUB_PICKERS = {
  O3a: 'Unreachable line(s)',
  O3b: 'Earlier opposite-action line(s) that decide their traffic',
  O4a: 'Redundant line(s)',
  O4b: 'Earlier same-action line(s) that cover them',
} as const;

/** Category names match RUBRIC-v1.0 exactly; descriptions are plain-language summaries. */
export const CATEGORY_TEXT: Record<PrimaryCategory, { name: string; desc: string }> = {
  A: {
    name: 'A: No B, C or D finding',
    desc: 'None of the B, C or D definitions is met. This does not have to mean the policies agree in every direction: O2 or O4 may still be Yes; they are recorded separately.',
  },
  B: {
    name: 'B: Explicit permit/deny disagreement',
    desc: 'AWS allows a packet whose first matching Cisco line is a written deny.',
  },
  C: {
    name: 'C: Intra-ACL opposing-action shadow',
    desc: 'A Cisco line is never reached, and earlier opposite-action lines decide its traffic (O3).',
  },
  D: {
    name: 'D: Cloud-permitted traffic denied by the ACL implicit deny',
    desc: 'AWS allows a packet that no Cisco line matches, so the Cisco implicit deny applies.',
  },
  CANNOT_DETERMINE: {
    name: 'Cannot determine',
    desc: 'The material does not allow a defensible decision. Explain what blocks it.',
  },
};

export const CLASSIFY_TEXT = {
  primaryLabel: 'Primary category',
  primaryHelp: 'If more than one of B, C and D applies, the rubric’s order decides the primary one: B, then D, then C.',
  additionalLabel: 'Additional categories (tick every other one that also applies)',
  additionalHelp: 'Recorded separately from the primary category. Not used with A. With Cannot determine, ticked categories are recorded as suspected.',
  lockedNotice: 'Answer O1–O4 in the Observe step (including any line selections they ask for) to unlock this step.',
  cdReasonLabel: 'Why can this case not be determined?',
  cdReasonHelp: 'Say what prevents a decision and what information would resolve it.',
  confidenceLabel: 'How confident are you?',
  confidence: ['Very low', 'Low', 'Moderate', 'High', 'Very high'],
  explanationLabel: 'Your reasoning',
  explanationHelp: 'One to three sentences: the key lines and an example packet.',
} as const;

export const TRI_TEXT = { yes: 'Yes', no: 'No', unsure: 'Unsure' } as const;
