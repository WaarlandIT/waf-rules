import shutil
import tempfile
import unittest
from pathlib import Path

from agent.publish import PublishError, commit_and_push
from agent.contract import write_rule, write_skipped
from tests.support import git, load_json, temp_repo

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestPublish(unittest.TestCase):
    def test_no_changes_no_commit(self):
        work = temp_repo()
        self.addCleanup(lambda: shutil.rmtree(Path(work).parent, ignore_errors=True))
        before = git(work, "rev-parse", "HEAD").strip()
        result = commit_and_push(work, "nothing to do")
        self.assertFalse(result.committed)
        self.assertEqual(before, git(work, "rev-parse", "HEAD").strip())

    def test_one_commit_for_several_rules(self):
        work = temp_repo()
        self.addCleanup(lambda: shutil.rmtree(Path(work).parent, ignore_errors=True))
        valid = load_json("tests/fixtures/llm/valid.json")
        write_rule(work, "CVE-2026-10001", valid["rule"], valid["test"])
        write_rule(work, "CVE-2026-10002", valid["rule"].replace("1001001", "1001002").replace("CVE-2026-10001", "CVE-2026-10002"), valid["test"])
        write_skipped(work, "CVE-2026-10003", "no-web-cwe", "")
        before = git(work, "rev-parse", "HEAD").strip()
        result = commit_and_push(work, "feat(001-rule-agent): rules CVE-2026-10001, CVE-2026-10002")
        self.assertTrue(result.committed)
        log = git(work, "log", "--oneline", f"{before}..HEAD").strip().splitlines()
        self.assertEqual(len(log), 1, log)
        self.assertIn("001-rule-agent", log[0])
        origin = git(work, "rev-parse", "origin/main").strip()
        self.assertEqual(origin, git(work, "rev-parse", "HEAD").strip())

    def test_failed_push_raises_and_reports(self):
        work = temp_repo()
        self.addCleanup(lambda: shutil.rmtree(Path(work).parent, ignore_errors=True))
        # break the remote
        git(work, "remote", "set-url", "origin", "/nonexistent/remote.git")
        (Path(work) / "rules").mkdir(exist_ok=True)
        (Path(work) / "rules" / "x.conf").write_text("SecRule ARGS \"x\" \"id:1,deny,msg:'x'\"\n")
        with self.assertRaises(PublishError) as cm:
            commit_and_push(work, "feat(001-rule-agent): x")
        self.assertIn("push", str(cm.exception).lower())

    def test_code_never_pushes_to_github(self):
        for path in (REPO_ROOT / "agent").glob("*.py"):
            text = path.read_text()
            self.assertNotIn("github.com/WaarlandIT", text, path.name)
            self.assertNotIn("push.github", text.lower(), path.name)


if __name__ == "__main__":
    unittest.main()
