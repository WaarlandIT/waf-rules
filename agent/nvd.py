"""FR-2/NFR-4: one NVD API 2.0 query per run window.

The HTTP opener is injectable so tests never touch the network (P7).
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

DEFAULT_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NvdError(RuntimeError):
    """NVD could not be reached or answered with an error. Always fatal (P13)."""


@dataclass(frozen=True)
class NvdQuery:
    start: str
    end: str


def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def query_for_window(now: datetime, window_hours: float) -> NvdQuery:
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    start = now - timedelta(hours=window_hours)
    return NvdQuery(start=_fmt(start), end=_fmt(now))


def _opener(url: str, timeout: float):
    return urllib.request.urlopen(url, timeout=timeout)


def fetch_window(query: NvdQuery, api_key: str = "", *, opener=None, base_url: str = DEFAULT_BASE_URL,
                 timeout: float = 60.0) -> list[dict]:
    """Return the CVE objects in the window. Raises NvdError on any failure."""
    params = {"lastModStartDate": query.start, "lastModEndDate": query.end}
    if api_key:
        params["apiKey"] = api_key
    url = base_url + "?" + urllib.parse.urlencode(params)
    opener = opener or _opener
    try:
        with opener(url, timeout) as resp:
            status = getattr(resp, "status", 200)
            body = resp.read()
    except OSError as exc:
        raise NvdError(f"NVD request failed ({url.split('?')[0]}): {exc}") from exc
    if status != 200:
        raise NvdError(f"NVD answered HTTP {status} for window {query.start}..{query.end}")
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise NvdError(f"NVD answered with unparseable JSON: {exc}") from exc
    vulns = data.get("vulnerabilities")
    if vulns is None:
        raise NvdError("NVD answer has no 'vulnerabilities' field")
    cves = []
    for item in vulns:
        cve = item.get("cve") if isinstance(item, dict) else None
        if not cve or not cve.get("id"):
            raise NvdError(f"NVD item without a CVE id: {item!r}")
        cves.append(cve)
    return cves
