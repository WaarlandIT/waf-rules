import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VALID_RULE = 'SecRule ARGS "union" "id:1001001,phase:2,deny,status:403,log,msg:\'CVE-2026-10001\'"'
VALID_TEST = {"cve": "CVE-2026-10001", "payload": "q=1 union select", "expected_status": 403}


def run_validate(path: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "agent", "validate", "--path", path],
        cwd=str(REPO_ROOT), capture_output=True, text=True,
    )


class TestValidateCli(unittest.TestCase):
    def make(self, rule=VALID_RULE, test=VALID_TEST) -> str:
        root = Path(tempfile.mkdtemp(prefix="validate-cli-"))
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        (root / "rules").mkdir()
        (root / "tests").mkdir()
        (root / "rules" / "CVE-2026-10001.conf").write_text(rule + "\n")
        (root / "tests" / "CVE-2026-10001.json").write_text(json.dumps(test))
        return str(root)

    def test_clean_tree_exits_0(self):
        r = run_validate(self.make())
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_empty_tree_exits_0(self):
        root = Path(tempfile.mkdtemp(prefix="validate-cli-empty-"))
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        r = run_validate(str(root))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_broken_rule_exits_1_and_names_file(self):
        r = run_validate(self.make(rule="not a rule"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("CVE-2026-10001", r.stderr)

    def test_missing_testcase_exits_1(self):
        root = self.make()
        (Path(root) / "tests" / "CVE-2026-10001.json").unlink()
        r = run_validate(root)
        self.assertEqual(r.returncode, 1)
        self.assertIn("CVE-2026-10001", r.stderr)

    def test_missing_path_exits_1_with_message(self):
        r = run_validate("/nonexistent/does/not/exist")
        self.assertEqual(r.returncode, 1)
        self.assertIn("validate", r.stderr.lower())


if __name__ == "__main__":
    unittest.main()
