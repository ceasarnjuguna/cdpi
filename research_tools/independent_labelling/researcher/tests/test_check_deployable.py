"""The pre-deployment scanner must flag the leaks it is meant to catch."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import check_deployable as cd  # noqa: E402

ORIGINALS = {"sg-0e1b5435a84c35160", "CONFLICT allow ssh (tcp/22)", "hostname edge-b07"}


class TestScanner(unittest.TestCase):
    def flags(self, text, intent=True):
        return cd.scan_text(text, ["B07"], ORIGINALS, intent)

    def test_clean_text_passes(self):
        self.assertEqual(self.flags(
            'permit tcp 10.1.2.0 0.0.0.255 172.16.9.0 0.0.0.255 eq 443 "sg-REDACTED" '
            "Intra-ACL shadow; temporal policy drift (methodological note)"), [])

    def test_flags_redacted_originals(self):
        self.assertTrue(self.flags("x sg-0e1b5435a84c35160 y"))
        self.assertTrue(self.flags("CONFLICT allow ssh (tcp/22)", intent=False))

    def test_flags_pair_ids_in_context(self):
        for t in ("hostname edge-b07", "HYBRID-B07", "cdpi-C11", "pair_D12"):
            self.assertTrue(self.flags(t, intent=False), t)

    def test_flags_intent_and_answer_strings(self):
        for t in ('"pair_id":"A01"', "label_final.json", "DRIFT allow http",
                  "CDPI corpus pair", "(shadow rule)"):
            self.assertTrue(self.flags(t), t)

    def test_flags_secrets(self):
        for t in ("AKIAABCDEFGHIJKLMNOP", "owner 123456789012", "vpc-051130dc17354436c"):
            self.assertTrue(self.flags(t, intent=False), t)



class TestSubmissionArchitectureRules(unittest.TestCase):
    def test_login_bundle_must_not_contain_research_content(self):
        for t in ("CASE-007", "permit tcp 10.2.51.0", "172.16.131.0", "HYBRID-BOUNDARY", "RUBRIC-v0.2"):
            self.assertTrue(cd.LOGIN_FORBIDDEN.search(t), t)
        self.assertIsNone(cd.LOGIN_FORBIDDEN.search("Enter the access code the researcher sent you."))

    def test_secret_and_test_identity_markers_listed(self):
        for marker in ("SESSION_SECRET", "ACCESS_PEPPER", "BLOB_READ_WRITE_TOKEN", "TEST-ONLY-", "@vercel/blob"):
            self.assertIn(marker, cd.NEVER_IN_DIST)

    def test_account_id_pattern_ignores_hashes_but_catches_bare_numbers(self):
        pat = cd.SENSITIVE["account_id"]
        self.assertIsNone(pat.search("a354089334122f0c"))
        self.assertTrue(pat.search("owner 123456789012 here"))


if __name__ == "__main__":
    unittest.main()


class TestInstrumentStatus(unittest.TestCase):
    FINAL_CONSENT = "export const CONSENT_VERSION = 'consent-v1';"
    FINAL_CONFIG = "export const RUBRIC_STATUS: 'provisional' | 'approved' = 'approved';"

    def test_final_instrument_passes(self):
        self.assertEqual(cd.instrument_problems("bundle", self.FINAL_CONSENT, self.FINAL_CONFIG), [])

    def test_unfinished_instrument_is_reported(self):
        p = cd.instrument_problems("[TO BE SUPPLIED: researcher contact]",
                                   "export const CONSENT_VERSION = 'consent-v1-rc1';",
                                   "export const RUBRIC_STATUS: 'provisional' | 'approved' = 'provisional';")
        self.assertEqual(len(p), 3)
        self.assertTrue(any("TO BE SUPPLIED" in x for x in p))
        self.assertTrue(any("consent-v1-rc1" in x for x in p))
        self.assertTrue(any("provisional" in x for x in p))

    def test_draft_consent_version_is_not_final(self):
        p = cd.instrument_problems("bundle", "export const CONSENT_VERSION = 'consent-v1-draft';", self.FINAL_CONFIG)
        self.assertEqual(p, ["consent version is not final (consent-v1-draft)"])
