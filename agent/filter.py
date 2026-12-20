"""FR-4: decide whether a CVE is web-exploitable and has a known workaround.

This is a deterministic pre-filter, not the final verdict: the model sees the
CVE afterwards and may still return "no rule". The tables below are the only
policy and are meant to be read and edited by a human.
"""

from __future__ import annotations

from dataclasses import dataclass

# CWEs that describe an attack reachable through HTTP request data.
WEB_CWES = {
    "CWE-79",   # XSS
    "CWE-89",   # SQL injection
    "CWE-94",   # code injection
    "CWE-78",   # OS command injection
    "CWE-22",   # path traversal
    "CWE-918",  # SSRF
    "CWE-611",  # XXE
    "CWE-502",  # deserialization
    "CWE-1321", # prototype pollution
    "CWE-434",  # unrestricted upload
    "CWE-95",   # eval injection
    "CWE-98",   # file inclusion
    "CWE-601",  # open redirect
    "CWE-352",  # CSRF (flawed defence)
    "CWE-287",  # auth bypass
    "CWE-306",  # missing auth
    "CWE-90",   # LDAP injection
    "CWE-917",  # expression language injection
    "CWE-1336", # template injection
}

# Reference tags or URL words that show a workaround/exploit is documented.
WORKAROUND_TAGS = {"patch", "vendor advisory", "exploit", "third party advisory", "mitigation"}
WORKAROUND_URL_WORDS = ("advisory", "exploit", "poc", "proof-of-concept", "github.com", "packetstorm")


@dataclass(frozen=True)
class Decision:
    eligible: bool
    reason: str


def _cwes(cve: dict) -> set[str]:
    found = set()
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            value = (d.get("value") or "").upper()
            if value.startswith("CWE-"):
                found.add(value)
    return found


def _description(cve: dict) -> str:
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en":
            return d.get("value") or ""
    return ""


def _has_known_workaround(cve: dict) -> bool:
    for ref in cve.get("references") or []:
        url = (ref.get("url") or "").lower()
        tags = {t.lower() for t in ref.get("tags") or []}
        if tags & WORKAROUND_TAGS:
            return True
        if any(word in url for word in WORKAROUND_URL_WORDS):
            return True
    description = _description(cve).lower()
    return any(word in description for word in ("exploit", "workaround", "mitigation"))


def assess_web_exploitable(cve: dict) -> Decision:
    """Return Decision(eligible, reason). Never raises on a sparse CVE."""
    if not isinstance(cve, dict) or not cve.get("id"):
        return Decision(False, "missing-field")
    if not cve.get("weaknesses") and not cve.get("descriptions"):
        return Decision(False, "missing-field")
    if not (_cwes(cve) & WEB_CWES):
        return Decision(False, "no-web-cwe")
    if not _has_known_workaround(cve):
        return Decision(False, "no-known-workaround")
    return Decision(True, "web-cwe")
