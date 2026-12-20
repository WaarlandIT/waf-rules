import json
import unittest

from agent.nvd import NvdError, NvdQuery, fetch_window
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


class TestNvd(unittest.TestCase):
    def test_window_parameters(self):
        seen = []

        def opener(url, timeout):
            seen.append(url)
            return FakeResponse(200, (REPO_ROOT / "tests/fixtures/nvd/page1.json").read_bytes())

        cves = fetch_window(
            NvdQuery(start="2026-12-19T06:00:00Z", end="2026-12-19T12:00:00Z"),
            api_key="k",
            opener=opener,
        )
        self.assertEqual(len(seen), 1, "one query per run window (NFR-4)")
        url = seen[0]
        self.assertIn("lastModStartDate=2026-12-19T06%3A00%3A00Z", url)
        self.assertIn("lastModEndDate=2026-12-19T12%3A00%3A00Z", url)
        self.assertIn("apiKey=k", url)
        self.assertEqual([c["id"] for c in cves], ["CVE-2026-10001", "CVE-2026-10002", "CVE-2026-10003"])

    def test_no_api_key_still_queries(self):
        seen = []

        def opener(url, timeout):
            seen.append(url)
            return FakeResponse(200, b'{"vulnerabilities": []}')

        cves = fetch_window(
            NvdQuery(start="a", end="b"), api_key="", opener=opener
        )
        self.assertEqual(cves, [])
        self.assertNotIn("apiKey", seen[0])

    def test_http_429_raises(self):
        with self.assertRaises(NvdError) as cm:
            fetch_window(NvdQuery(start="a", end="b"), api_key="", opener=lambda u, t: FakeResponse(429, b""))
        self.assertIn("429", str(cm.exception))

    def test_http_500_raises(self):
        with self.assertRaises(NvdError) as cm:
            fetch_window(NvdQuery(start="a", end="b"), api_key="", opener=lambda u, t: FakeResponse(500, b"boom"))
        self.assertIn("500", str(cm.exception))

    def test_unparseable_body_raises(self):
        with self.assertRaises(NvdError):
            fetch_window(NvdQuery(start="a", end="b"), api_key="", opener=lambda u, t: FakeResponse(200, b"not json"))

    def test_network_error_raises(self):
        def opener(url, timeout):
            raise OSError("connection refused")

        with self.assertRaises(NvdError) as cm:
            fetch_window(NvdQuery(start="a", end="b"), api_key="", opener=opener)
        self.assertIn("NVD", str(cm.exception))

    def test_window_defaults_from_config(self):
        from agent.nvd import query_for_window
        from datetime import datetime, timezone

        q = query_for_window(datetime(2026, 12, 19, 12, tzinfo=timezone.utc), 6.0)
        self.assertEqual(q.start, "2026-12-19T06:00:00Z")
        self.assertEqual(q.end, "2026-12-19T12:00:00Z")


if __name__ == "__main__":
    unittest.main()
