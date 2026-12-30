import json
import shutil
import tempfile
import unittest
from pathlib import Path

from agent.contract import (
    already_assessed,
    cve_paths,
    read_skipped,
    write_rule,
    write_skipped,
)
from tests.support import load_json


class TestContract(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="contract-"))
        self.addCleanup(lambda: shutil.rmtree(self.root, ignore_errors=True))
        self.valid = load_json("tests/fixtures/llm/valid.json")

    def test_cve_paths_follow_the_contract(self):
        paths = cve_paths("CVE-2026-10001")
        self.assertEqual(paths.rule, "rules/CVE-2026-10001.conf")
        self.assertEqual(paths.test, "tests/CVE-2026-10001.json")
        self.assertEqual(paths.skipped, "skipped/CVE-2026-10001.json")

    def test_write_rule_creates_conf_and_testcase(self):
        write_rule(self.root, "CVE-2026-10001", self.valid["rule"], self.valid["test"])
        conf = (self.root / "rules/CVE-2026-10001.conf").read_text()
        self.assertTrue(conf.startswith("SecRule "))
        self.assertIn("CVE-2026-10001", conf)
        t = json.loads((self.root / "tests/CVE-2026-10001.json").read_text())
        self.assertEqual(t["payload"], "q=1' OR '1'='1")
        self.assertEqual(t["expected_status"], 403)

    def test_write_rule_is_idempotent(self):
        write_rule(self.root, "CVE-2026-10001", self.valid["rule"], self.valid["test"])
        before = (self.root / "rules/CVE-2026-10001.conf").read_text()
        write_rule(self.root, "CVE-2026-10001", self.valid["rule"], self.valid["test"])
        self.assertEqual(before, (self.root / "rules/CVE-2026-10001.conf").read_text())

    def test_rule_id_is_replaced_when_it_is_the_first_action(self):
        # A quote directly before id: is not a word boundary; the replacement
        # must still happen or the model's shared id survives and ModSecurity
        # refuses the whole ruleset.
        rule = ('SecRule ARGS "@rx x" '
                '"id:9001801,phase:2,deny,status:403,log,'
                'msg:\'CVE-2026-10001 x\',severity:CRITICAL"')
        write_rule(self.root, "CVE-2026-10001", rule, self.valid["test"])
        conf = (self.root / "rules/CVE-2026-10001.conf").read_text()
        self.assertIn("id:91610001", conf)
        self.assertNotIn("9001801", conf)

    def test_rule_without_id_action_is_rejected(self):
        rule = 'SecRule ARGS "@rx x" "phase:2,msg:\'CVE-2026-10001 x\'"'
        with self.assertRaises(ValueError):
            write_rule(self.root, "CVE-2026-10001", rule, self.valid["test"])

    def test_write_skipped_and_read_back(self):
        write_skipped(self.root, "CVE-2026-10002", "no-web-cwe", "CVE-2026-10002")
        s = read_skipped(self.root, "CVE-2026-10002")
        self.assertEqual(s["reason"], "no-web-cwe")
        self.assertEqual(s["cve"], "CVE-2026-10002")
        self.assertIn("assessed_at", s)

    def test_already_assessed_sees_rules_and_skipped(self):
        self.assertFalse(already_assessed(self.root, "CVE-2026-10001"))
        write_rule(self.root, "CVE-2026-10001", self.valid["rule"], self.valid["test"])
        self.assertTrue(already_assessed(self.root, "CVE-2026-10001"))
        write_skipped(self.root, "CVE-2026-10002", "no-web-cwe", "")
        self.assertTrue(already_assessed(self.root, "CVE-2026-10002"))
        self.assertFalse(already_assessed(self.root, "CVE-2026-10003"))


if __name__ == "__main__":
    unittest.main()
