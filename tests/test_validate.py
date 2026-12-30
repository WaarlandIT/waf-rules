import json
import shutil
import tempfile
import unittest
from pathlib import Path

from agent.validate import validate_tree
from tests.support import load_json

VALID_RULE = (
    "SecRule ARGS_NAMES|ARGS \"(?i)union\\b.*\\bselect\" "
    "\"id:1001001,phase:2,deny,status:403,log,msg:'CVE-2026-10001 SQL injection'\""
)


def make_tree(testcase=None, rule=VALID_RULE) -> Path:
    root = Path(tempfile.mkdtemp(prefix="validate-"))
    (root / "rules").mkdir()
    (root / "tests").mkdir()
    (root / "rules" / "CVE-2026-10001.conf").write_text(rule + "\n")
    tc = testcase if testcase is not None else {
        "cve": "CVE-2026-10001", "payload": "q=1' OR '1'='1", "expected_status": 403,
        "benign_request": "q=hello", "rationale": "sqli",
    }
    (root / "tests" / "CVE-2026-10001.json").write_text(json.dumps(tc))
    return root


class TestValidate(unittest.TestCase):
    def setUp(self):
        self.roots = []

    def tearDown(self):
        for r in self.roots:
            shutil.rmtree(r, ignore_errors=True)

    def tree(self, **kw):
        r = make_tree(**kw)
        self.roots.append(r)
        return r

    def test_clean_tree_has_no_errors(self):
        self.assertEqual(validate_tree(self.tree()), [])

    def test_empty_tree_is_valid(self):
        root = Path(tempfile.mkdtemp(prefix="validate-empty-"))
        self.roots.append(root)
        self.assertEqual(validate_tree(root), [])

    def test_missing_testcase_is_an_error(self):
        root = self.tree()
        (root / "tests" / "CVE-2026-10001.json").unlink()
        errors = validate_tree(root)
        self.assertEqual(len(errors), 1)
        self.assertIn("CVE-2026-10001", errors[0])
        self.assertIn("testcase", errors[0].lower())

    def test_rule_must_start_with_secrule(self):
        errors = validate_tree(self.tree(rule="# just a comment"))
        self.assertTrue(any("SecRule" in e for e in errors), errors)

    def test_unbalanced_quotes_are_an_error(self):
        errors = validate_tree(self.tree(rule='SecRule ARGS "(?i)foo "id:1,deny"'))
        self.assertTrue(errors)

    def test_unbalanced_operator_quote_is_an_error(self):
        rule = 'SecRule ARGS "(?i" "id:1001001,deny,status:403,msg:\'x\'"'
        errors = validate_tree(self.tree(rule=rule))
        self.assertTrue(errors)

    def test_missing_action_id_is_an_error(self):
        rule = 'SecRule ARGS "foo" "phase:2,deny,status:403,msg:\'x\'"'
        errors = validate_tree(self.tree(rule=rule))
        self.assertTrue(any("id:" in e for e in errors), errors)

    def test_testcase_needs_payload_and_status(self):
        tc = {"cve": "CVE-2026-10001", "expected_status": 403}
        errors = validate_tree(self.tree(testcase=tc))
        self.assertTrue(any("payload" in e for e in errors), errors)

    def test_testcase_status_must_be_403_or_200(self):
        tc = {"cve": "CVE-2026-10001", "payload": "x", "expected_status": 500}
        errors = validate_tree(self.tree(testcase=tc))
        self.assertTrue(any("expected_status" in e for e in errors), errors)

    def test_testcase_must_parse_as_json(self):
        root = self.tree()
        (root / "tests" / "CVE-2026-10001.json").write_text("{not json")
        self.assertTrue(validate_tree(root))

    def test_validate_is_deterministic(self):
        root = self.tree(rule="garbage")
        first = validate_tree(root)
        second = validate_tree(root)
        self.assertEqual(first, second)

    def test_injected_modsec_check_is_called_and_its_error_reported(self):
        calls = []

        def modsec_check(path):
            calls.append(str(path))
            return ["nginx: syntax error in " + Path(path).name]

        root = self.tree()
        errors = validate_tree(root, modsec_check=modsec_check)
        self.assertEqual(len(calls), 1)
        self.assertTrue(any("syntax error" in e for e in errors))

    def test_duplicate_rule_id_across_files_is_an_error(self):
        root = self.tree()
        second = (
            "SecRule ARGS \"(?i)xss\" "
            "\"id:1001001,phase:2,deny,status:403,log,msg:'CVE-2026-10002 XSS'\""
        )
        (root / "rules" / "CVE-2026-10002.conf").write_text(second + "\n")
        (root / "tests" / "CVE-2026-10002.json").write_text(json.dumps({
            "cve": "CVE-2026-10002", "payload": "q=<script>", "expected_status": 403,
            "benign_request": "q=hello", "rationale": "xss",
        }))
        errors = validate_tree(root)
        self.assertTrue(any("1001001" in e and "unique" in e for e in errors), errors)

    def test_percent_in_operator_is_an_error(self):
        root = self.tree()
        (root / "rules" / "CVE-2026-10002.conf").write_text(
            'SecRule ARGS "@rx %OS:[^%]*=%" '
            '"id:1001002,phase:2,deny,status:403,log,msg:\'CVE-2026-10002 x\',severity:CRITICAL"\n')
        (root / "tests" / "CVE-2026-10002.json").write_text(json.dumps({
            "cve": "CVE-2026-10002", "payload": "q=%OS:x=1", "expected_status": 403,
            "benign_request": "q=hello", "rationale": "x",
        }))
        errors = validate_tree(root)
        self.assertTrue(any("macro prefix" in e for e in errors), errors)

    def test_glued_selector_and_empty_selector_are_errors(self):
        root = self.tree()
        (root / "rules" / "CVE-2026-10002.conf").write_text(
            'SecRule ARGS@api_page "@rx evil" '
            '"id:1001002,phase:2,deny,status:403,log,msg:\'CVE-2026-10002 x\'"\n')
        (root / "tests" / "CVE-2026-10002.json").write_text(json.dumps({
            "cve": "CVE-2026-10002", "payload": "q=evil", "expected_status": 403,
            "benign_request": "q=hello", "rationale": "x",
        }))
        errors = validate_tree(root)
        self.assertTrue(any("glued" in e for e in errors), errors)

    def test_raw_request_headers_target_with_quote_ladder_is_an_error(self):
        # FR-12: the 2025-13793 rule scanned raw REQUEST_HEADERS with \x22.*\x22.*\x22,
        # which matches every browser's sec-ch-ua header -> 403 for all visitors.
        root = self.tree()
        (root / "rules" / "CVE-2026-10002.conf").write_text(
            'SecRule ARGS|REQUEST_HEADERS "@rx (?:\\x22.*\\x22.*\\x22)" '
            '"id:1001002,phase:2,deny,status:403,log,msg:\'CVE-2026-10002 x\',severity:CRITICAL"\n')
        (root / "tests" / "CVE-2026-10002.json").write_text(json.dumps({
            "cve": "CVE-2026-10002", "payload": "q=a\"b\"c\"d", "expected_status": 403,
            "benign_request": "q=hello", "rationale": "x",
        }))
        errors = validate_tree(root)
        self.assertTrue(any("REQUEST_HEADERS" in e and "browser" in e for e in errors), errors)

    def test_named_request_header_target_is_allowed(self):
        # Scanning a specific header (REQUEST_HEADERS:X-... ) stays allowed.
        root = self.tree()
        (root / "rules" / "CVE-2026-10002.conf").write_text(
            'SecRule REQUEST_HEADERS:X-NH-SIGNATURE "@rx (?:\\x22.*<.*>.*\\x22)" '
            '"id:1001002,phase:2,deny,status:403,log,msg:\'CVE-2026-10002 x\',severity:CRITICAL"\n')
        (root / "tests" / "CVE-2026-10002.json").write_text(json.dumps({
            "cve": "CVE-2026-10002", "payload": "sig=\"<x>\"", "expected_status": 403,
            "benign_request": "sig=abc", "rationale": "x",
        }))
        self.assertEqual(validate_tree(root), [])

    def test_bare_quote_class_on_raw_uri_is_an_error(self):
        # FR-13: this shape (CVE-2018-8415) blocks any quoted query value.
        root = self.tree()
        (root / "rules" / "CVE-2026-10003.conf").write_text(
            'SecRule REQUEST_URI "@rx (?:\\x22|\\x27|\\x5c|\\x60|\\x00|\\x1a)" '
            '"id:1001003,phase:2,deny,status:403,log,msg:\'CVE-2026-10003 x\',severity:CRITICAL"\n')
        (root / "tests" / "CVE-2026-10003.json").write_text(json.dumps({
            "cve": "CVE-2026-10003", "payload": "/p?cmd=1'OR'1='1", "expected_status": 403,
            "benign_request": "/p?cmd=normal", "rationale": "x",
        }))
        errors = validate_tree(root)
        self.assertTrue(any("quote/backtick" in e for e in errors), errors)

    def test_content_extension_deny_list_on_uri_is_an_error(self):
        # FR-13: \\.(xml|json)$ rejects sitemaps, feeds and API docs.
        # Also the non-capturing \\.(?:svg|xml)$ form must be caught.
        root = self.tree()
        (root / "rules" / "CVE-2026-10004.conf").write_text(
            'SecRule REQUEST_URI "@rx \\\\.(xml|json)$" '
            '"id:1001004,phase:2,deny,status:403,log,msg:\'CVE-2026-10004 x\',severity:CRITICAL"\n')
        (root / "tests" / "CVE-2026-10004.json").write_text(json.dumps({
            "cve": "CVE-2026-10004", "payload": "/a.xml", "expected_status": 403,
            "benign_request": "/index.php", "rationale": "x",
        }))
        errors = validate_tree(root)
        self.assertTrue(any("extension deny-list" in e for e in errors), errors)

    def test_non_capturing_extension_deny_list_on_uri_is_an_error(self):
        # FR-13: the (?:...) form slipped past the guard before (CVE-2018-25157).
        root = self.tree()
        (root / "rules" / "CVE-2026-10007.conf").write_text(
            'SecRule REQUEST_FILENAME "@rx \\\\.(?:svg|xml)$" '
            '"id:1001007,phase:2,deny,status:403,log,msg:\'CVE-2026-10007 x\',severity:CRITICAL"\n')
        (root / "tests" / "CVE-2026-10007.json").write_text(json.dumps({
            "cve": "CVE-2026-10007", "payload": "/sitemap.xml", "expected_status": 403,
            "benign_request": "/index.php", "rationale": "x",
        }))
        errors = validate_tree(root)
        self.assertTrue(any("extension deny-list" in e for e in errors), errors)

    def test_dangerous_extension_deny_list_is_allowed(self):
        # Blocking .exe/.sh/.bak is normal hardening and stays allowed.
        root = self.tree()
        (root / "rules" / "CVE-2026-10005.conf").write_text(
            'SecRule REQUEST_URI "@rx \\.(exe|dll|sh|cmd|bak)$" '
            '"id:1001005,phase:2,deny,status:403,log,msg:\'CVE-2026-10005 x\',severity:CRITICAL"\n')
        (root / "tests" / "CVE-2026-10005.json").write_text(json.dumps({
            "cve": "CVE-2026-10005", "payload": "/evil.exe", "expected_status": 403,
            "benign_request": "/index.php", "rationale": "x",
        }))
        self.assertEqual(validate_tree(root), [])

    def test_rule_matching_ordinary_traffic_is_an_error(self):
        # FR-14: CVE-2018-8415 style rule blocked every quoted query value.
        root = self.tree()
        (root / "rules" / "CVE-2026-10006.conf").write_text(
            'SecRule REQUEST_URI "@rx (?:\\x22|\\x27|\\x60)" '
            '"id:1001006,phase:2,deny,status:403,log,msg:\'CVE-2026-10006 x\',severity:CRITICAL"\n')
        (root / "tests" / "CVE-2026-10006.json").write_text(json.dumps({
            "cve": "CVE-2026-10006", "payload": "/p?cmd=1'OR'1='1", "expected_status": 403,
            "benign_request": "/p?cmd=normal", "rationale": "x",
        }))
        errors = validate_tree(root)
        self.assertTrue(any("ordinary traffic" in e for e in errors), errors)

    def test_rule_matching_browser_ua_is_an_error(self):
        root = self.tree()
        (root / "rules" / "CVE-2026-10007.conf").write_text(
            'SecRule REQUEST_HEADERS "@rx KHTML" '
            '"id:1001007,phase:2,deny,status:403,log,msg:\'CVE-2026-10007 x\',severity:CRITICAL"\n')
        (root / "tests" / "CVE-2026-10007.json").write_text(json.dumps({
            "cve": "CVE-2026-10007", "payload": "x", "expected_status": 403,
            "benign_request": "y", "rationale": "x",
        }))
        errors = validate_tree(root)
        self.assertTrue(any("ordinary traffic" in e for e in errors), errors)

    def test_fixture_rule_json_is_valid_when_written(self):
        from agent.contract import write_rule

        root = self.tree()
        valid = load_json("tests/fixtures/llm/valid.json")
        write_rule(root, "CVE-2026-10002", valid["rule"].replace("CVE-2026-10001", "CVE-2026-10002").replace("id:1001001", "id:1001002"), valid["test"])
        self.assertEqual(validate_tree(root), [])


if __name__ == "__main__":
    unittest.main()
