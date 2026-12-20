import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestSecrets(unittest.TestCase):
    def test_env_is_git_ignored(self):
        r = subprocess.run(["git", "check-ignore", ".env"], cwd=str(REPO_ROOT))
        self.assertEqual(r.returncode, 0, ".env must be git-ignored (P17)")

    def test_no_credentials_in_tracked_files(self):
        pattern = re.compile(r"(api[_-]?key|token|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]", re.I)
        out = subprocess.run(
            ["git", "ls-files"], cwd=str(REPO_ROOT), capture_output=True, text=True, check=True
        ).stdout.splitlines()
        for rel in out:
            p = REPO_ROOT / rel
            if not p.is_file() or p.suffix in (".md", ".json"):
                continue
            text = p.read_text(errors="replace")
            for m in pattern.finditer(text):
                self.fail(f"possible credential in tracked file {rel}: {m.group(0)!r}")

    def test_env_example_lists_the_variables(self):
        example = (REPO_ROOT / ".env.example").read_text()
        for key in ("NVD_API_KEY", "LLM_URL", "LLM_MODEL", "REPO_PATH", "REPO_TOKEN", "WINDOW_HOURS", "MAX_RULES"):
            self.assertIn(key, example)


if __name__ == "__main__":
    unittest.main()
