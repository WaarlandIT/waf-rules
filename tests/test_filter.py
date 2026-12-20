import unittest

from agent.filter import assess_web_exploitable
from tests.support import load_json


class TestFilter(unittest.TestCase):
    def setUp(self):
        self.page = load_json("tests/fixtures/nvd/page1.json")

    def cve(self, cve_id: str) -> dict:
        for v in self.page["vulnerabilities"]:
            if v["cve"]["id"] == cve_id:
                return v["cve"]
        raise KeyError(cve_id)

    def test_web_cwe_with_workaround_is_eligible(self):
        d = assess_web_exploitable(self.cve("CVE-2026-10001"))
        self.assertTrue(d.eligible, d.reason)
        self.assertEqual(d.reason, "web-cwe")

    def test_non_web_cwe_is_skipped(self):
        d = assess_web_exploitable(self.cve("CVE-2026-10002"))
        self.assertFalse(d.eligible)
        self.assertEqual(d.reason, "no-web-cwe")

    def test_web_cwe_without_workaround_is_skipped(self):
        raw = self.cve("CVE-2026-10003")
        raw = dict(raw)
        raw["references"] = []
        d = assess_web_exploitable(raw)
        self.assertFalse(d.eligible)
        self.assertEqual(d.reason, "no-known-workaround")

    def test_workaround_needs_advisory_or_poc_reference(self):
        raw = dict(self.cve("CVE-2026-10001"))
        raw["references"] = [{"url": "https://example.com/misc", "tags": []}]
        d = assess_web_exploitable(raw)
        self.assertFalse(d.eligible)
        self.assertEqual(d.reason, "no-known-workaround")

    def test_poc_tag_counts_as_workaround(self):
        raw = dict(self.cve("CVE-2026-10001"))
        raw["references"] = [{"url": "https://example.com/poc", "tags": ["Exploit"]}]
        d = assess_web_exploitable(raw)
        self.assertTrue(d.eligible)

    def test_missing_fields_do_not_raise(self):
        d = assess_web_exploitable({"id": "CVE-2026-99999"})
        self.assertFalse(d.eligible)
        self.assertEqual(d.reason, "missing-field")


if __name__ == "__main__":
    unittest.main()
