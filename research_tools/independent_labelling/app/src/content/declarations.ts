// Reviewer declarations. Their boolean values are exported in the existing
// `attestation` object (schema unchanged).
//
// Wording history (archived in researcher/docs/instrument/):
//  * local_only_understood, app 0.1–0.2: "I understand that answers are saved
//    only in this browser and that I must download the final files and send
//    them to the researcher."
//  * local_only_understood, app 0.3 (this file): reworded for the Submit
//    flow. The substance recorded by the field is unchanged: answers stay
//    local and nothing reaches the researcher until the reviewer acts. Consent
//    to REMOTE storage is a separate record (content/consent.ts) kept
//    outside the export.

export const DECLARATIONS = {
  independent:
    'I will complete this review on my own and will not discuss the cases or my answers with the other reviewer or anyone else until the researcher says both reviews are complete.',
  no_tool_outputs: 'I will not use outputs of the CDPI tool or any other automated policy-analysis tool.',
  no_ai: 'I will not use AI assistants to analyse or classify the cases.',
  local_only_understood:
    'I understand that my answers are saved only in this browser until I submit them, and that nothing reaches the researcher until I press Submit.',
} as const;

export type DeclarationKey = keyof typeof DECLARATIONS;
