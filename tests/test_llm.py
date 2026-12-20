import json
import unittest

from agent.llm import LlmError, RuleProposal, propose_rule
from tests.support import REPO_ROOT, load_json


class FakeResponse:
    def __init__(self, status: int, body: bytes = b""):
        self.status = status
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def chat_response(content: str) -> bytes:
    return json.dumps({"choices": [{"message": {"content": content}}]}).encode()


class TestLlm(unittest.TestCase):
    def test_valid_answer_parses_to_proposal(self):
        content = (REPO_ROOT / "tests/fixtures/llm/valid.json").read_text()
        seen = []

        def opener(url, timeout, headers, body):
            seen.append((url, headers, json.loads(body)))
            return FakeResponse(200, chat_response(content))

        cve = load_json("tests/fixtures/nvd/page1.json")["vulnerabilities"][0]["cve"]
        p = propose_rule(
            cve, llm_url="http://llm:8080/v1", model="hermes", api_key="",
            timeout=10, opener=opener,
        )
        self.assertIsInstance(p, RuleProposal)
        self.assertTrue(p.rule.startswith("SecRule"))
        self.assertEqual(p.test["expected_status"], 403)
        self.assertEqual(seen[0][0], "http://llm:8080/v1/chat/completions")
        self.assertEqual(seen[0][2]["model"], "hermes")

    def test_no_rule_answer_is_not_a_proposal(self):
        content = (REPO_ROOT / "tests/fixtures/llm/no_rule.json").read_text()
        cve = load_json("tests/fixtures/nvd/page1.json")["vulnerabilities"][2]["cve"]
        p = propose_rule(
            cve, llm_url="http://llm:8080/v1", model="hermes", api_key="",
            timeout=10, opener=lambda u, t, h, b: FakeResponse(200, chat_response(content)),
        )
        self.assertIsNone(p)

    def test_broken_answer_is_retried_once(self):
        good = (REPO_ROOT / "tests/fixtures/llm/valid.json").read_text()
        calls = []

        def opener(u, t, h, b):
            calls.append(1)
            content = "{\"cve\": \"CVE-2026-10001\", \"rule\": \"SecRule AR" if len(calls) == 1 else good
            return FakeResponse(200, chat_response(content))

        cve = load_json("tests/fixtures/nvd/page1.json")["vulnerabilities"][0]["cve"]
        p = propose_rule(cve, llm_url="http://llm:8080/v1", model="hermes", api_key="", timeout=10, opener=opener)
        self.assertIsInstance(p, RuleProposal)
        self.assertEqual(len(calls), 2)

    def test_unparseable_answer_raises(self):
        content = (REPO_ROOT / "tests/fixtures/llm/unparseable.json").read_text()
        with self.assertRaises(LlmError):
            propose_rule(
                {"id": "CVE-2026-10001"}, llm_url="http://llm:8080/v1", model="hermes",
                api_key="", timeout=10, opener=lambda u, t, h, b: FakeResponse(200, chat_response(content)),
            )

    def test_http_error_raises(self):
        with self.assertRaises(LlmError) as cm:
            propose_rule(
                {"id": "CVE-2026-10001"}, llm_url="http://llm:8080/v1", model="hermes",
                api_key="", timeout=10, opener=lambda u, t, h, b: FakeResponse(503, b"down"),
            )
        self.assertIn("503", str(cm.exception))

    def test_network_error_raises(self):
        def opener(u, t, h, b):
            raise OSError("no route")

        with self.assertRaises(LlmError):
            propose_rule(
                {"id": "CVE-2026-10001"}, llm_url="http://llm:8080/v1", model="hermes",
                api_key="", timeout=10, opener=opener,
            )

    def test_missing_rule_field_raises(self):
        cve = {"id": "CVE-2026-10001"}
        bad = json.dumps({"cve": "CVE-2026-10001", "test": {"payload": "x", "expected_status": 403}})
        with self.assertRaises(LlmError):
            propose_rule(
                cve, llm_url="http://llm:8080/v1", model="hermes", api_key="", timeout=10,
                opener=lambda u, t, h, b: FakeResponse(200, chat_response(bad)),
            )


if __name__ == "__main__":
    unittest.main()
