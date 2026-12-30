import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.support import git, temp_repo

REPO_ROOT = Path(__file__).resolve().parent.parent
NVD_PAGE = json.loads((REPO_ROOT / "tests/fixtures/nvd/page1.json").read_text())
LLM_VALID = json.loads((REPO_ROOT / "tests/fixtures/llm/valid.json").read_text())


class FakeServer:
    """Scriptable stand-in for NVD and the LLM endpoint (P7: no network)."""

    def __init__(self, nvd_status=200, nvd_body=None, nvd_error=None,
                 llm_content=None, llm_status=200, llm_error=None):
        self.nvd_status = nvd_status
        self.nvd_body = nvd_body if nvd_body is not None else json.dumps(NVD_PAGE).encode()
        self.nvd_error = nvd_error
        self.llm_content = llm_content if llm_content is not None else json.dumps(LLM_VALID)
        self.llm_template = json.dumps(LLM_VALID)
        self.llm_status = llm_status
        self.llm_error = llm_error
        self.url = ""
        self.serve()

    def serve(self):
        import http.server
        import threading

        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if outer.nvd_error:
                    raise ConnectionError(outer.nvd_error)
                body = outer.nvd_body
                self.send_response(outer.nvd_status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                request = json.loads(self.rfile.read(length) or b"{}")
                if outer.llm_error:
                    raise ConnectionError(outer.llm_error)
                content = outer.llm_content
                if content == outer.llm_template:
                    user = json.dumps(request.get("messages", [{}])[-1].get("content", ""))
                    cve_id = (request["messages"][-1]["content"] or "").split("\n\n")[0]
                    try:
                        cve_id = json.loads(cve_id).get("id", "")
                    except ValueError:
                        cve_id = ""
                    if cve_id:
                        content = content.replace("CVE-2026-10001", cve_id)
                body = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
                self.send_response(outer.llm_status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class TestCli(unittest.TestCase):
    def setUp(self):
        self.work = temp_repo()
        self.addCleanup(lambda: shutil.rmtree(Path(self.work).parent, ignore_errors=True))

    def run_cli(self, server: FakeServer, extra: list[str] | None = None) -> subprocess.CompletedProcess:
        self.addCleanup(server.stop)
        env = {
            "PATH": "/usr/bin:/bin",
            "NVD_BASE_URL": server.url,
            "LLM_URL": server.url + "/v1",
            "LLM_MODEL": "hermes",
            "REPO_PATH": self.work,
            "WINDOW_HOURS": "6",
            "MAX_RULES": "25",
        }
        args = [sys.executable, "-m", "agent", "run", "--nvd-base-url", server.url]
        if extra:
            args += extra
        return subprocess.run(args, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True)

    def test_successful_run_reports_counts_and_writes_rules(self):
        s = FakeServer()
        r = self.run_cli(s)
        self.assertEqual(r.returncode, 0, r.stderr)
        line = [l for l in r.stderr.splitlines() if l.startswith("run:")]
        self.assertEqual(len(line), 1, r.stderr)
        self.assertRegex(line[0], r"^run: seen=\d+ skipped=\d+ written=\d+ failed=\d+$")
        self.assertIn("written=1", line[0])
        self.assertIn("skipped=2", line[0])
        self.assertTrue((Path(self.work) / "rules" / "CVE-2026-10001.conf").is_file())
        self.assertTrue((Path(self.work) / "skipped" / "CVE-2026-10002.json").is_file())
        self.assertTrue((Path(self.work) / "skipped" / "CVE-2026-10003.json").is_file())
        log = git(self.work, "log", "--oneline", "-1")
        self.assertIn("001-rule-agent", log)

    def test_second_run_is_noop(self):
        s = FakeServer()
        self.run_cli(s)
        s2 = FakeServer()
        r = self.run_cli(s2)
        self.assertEqual(r.returncode, 0, r.stderr)
        line = [l for l in r.stderr.splitlines() if l.startswith("run:")][0]
        self.assertIn("written=0", line)
        self.assertIn("failed=0", line)

    def test_nvd_failure_exits_nonzero(self):
        s = FakeServer(nvd_status=503, nvd_body=b"unavailable")
        r = self.run_cli(s)
        self.assertEqual(r.returncode, 1)
        self.assertIn("503", r.stderr)

    def test_llm_failure_exits_nonzero(self):
        s = FakeServer(llm_status=503)
        r = self.run_cli(s)
        self.assertEqual(r.returncode, 1)
        self.assertRegex(r.stderr, r"failed=[1-9]")

    def test_bad_llm_answer_exits_nonzero(self):
        s = FakeServer(llm_content="{not json")
        r = self.run_cli(s)
        self.assertEqual(r.returncode, 1)
        self.assertIn("failed=1", r.stderr)

    def test_validator_rejection_removes_files_and_records_skipped(self):
        # A rule that fails validation (here: a '%' in the @rx, which
        # ModSecurity reads as a macro) must not stay in the tree.
        bad = json.loads(json.dumps(LLM_VALID))
        bad["rule"] = bad["rule"].replace('"(?i)', '"(?i)(?:x|%)', 1)
        s = FakeServer(llm_content=json.dumps(bad))
        r = self.run_cli(s)
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertFalse((Path(self.work) / "rules" / "CVE-2026-10001.conf").exists())
        self.assertFalse((Path(self.work) / "tests" / "CVE-2026-10001.json").exists())
        skipped = list((Path(self.work) / "skipped").glob("CVE-2026-10001.json"))
        self.assertEqual(len(skipped), 1, r.stderr)
        self.assertIn("validator-rejected", skipped[0].read_text())

    def test_dry_run_writes_nothing(self):
        s = FakeServer()
        r = self.run_cli(s, ["--dry-run"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((Path(self.work) / "rules").exists())
        self.assertEqual(git(self.work, "log", "--oneline").strip().count("\n"), 0)
        self.assertIn("written=1", r.stderr)


if __name__ == "__main__":
    unittest.main()
