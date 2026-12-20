"""FR-5: ask the model for a ModSecurity rule + testcase for one CVE.

OpenAI-compatible /chat/completions. The answer must be a JSON object with a
`rule` string and a `test` object; anything else is an error, never a guess.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass


class LlmError(RuntimeError):
    """The model was unreachable or answered outside the contract (P13)."""


@dataclass(frozen=True)
class RuleProposal:
    cve: str
    rule: str
    test: dict


SYSTEM_PROMPT = (
    "You write ModSecurity rules for a WAF protecting many web sites. Reply with ONE JSON object, no prose, "
    "no markdown fences. Shape: {\"cve\": \"CVE-...\", \"rule\": \"SecRule ...\", \"test\": {\"cve\": \"CVE-...\", "
    "\"payload\": \"<request parameter/value that must be blocked>\", \"expected_status\": 403, "
    "\"benign_request\": \"<legitimate value that must pass>\", \"rationale\": \"<one line>\"}}. "
    "Use a unique numeric id starting with 1001 followed by the CVE sequence number. Use phase:2,deny,status:403,log. "
    "If no workable rule exists, reply with {\"cve\": ..., \"rule\": \"\", \"reason\": \"...\"}."
)


def _prompt(cve: dict) -> str:
    desc = ""
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en":
            desc = d.get("value") or ""
            break
    refs = [r.get("url", "") for r in cve.get("references") or []][:8]
    cwes = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            if d.get("value"):
                cwes.append(d["value"])
    return json.dumps({
        "id": cve.get("id"),
        "description": desc,
        "cwe": cwes,
        "references": refs,
    }, ensure_ascii=False)


def _default_opener(url, timeout, headers, body):
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    return urllib.request.urlopen(req, timeout=timeout)


def propose_rule(cve: dict, *, llm_url: str, model: str, api_key: str = "", timeout: float = 120.0,
                 opener=None) -> RuleProposal | None:
    """Return a proposal, or None when the model declines to write a rule."""
    opener = opener or _default_opener
    url = llm_url.rstrip("/") + "/chat/completions"
    body = json.dumps({
        "model": model,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": _prompt(cve)},
        ],
    }).encode()
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    cve_id = cve.get("id", "")
    try:
        with opener(url, timeout, headers, body) as resp:
            status = getattr(resp, "status", 200)
            raw = resp.read()
    except (OSError, urllib.error.URLError) as exc:
        raise LlmError(f"LLM request for {cve_id} failed ({llm_url}): {exc}") from exc
    if status != 200:
        raise LlmError(f"LLM answered HTTP {status} for {cve_id}")
    try:
        envelope = json.loads(raw)
        content = envelope["choices"][0]["message"]["content"]
        proposal = json.loads(content)
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise LlmError(f"LLM answer for {cve_id} is not the required JSON: {exc}") from exc
    if not isinstance(proposal, dict):
        raise LlmError(f"LLM answer for {cve_id} is not a JSON object")
    rule = proposal.get("rule")
    if not isinstance(rule, str):
        raise LlmError(f"LLM answer for {cve_id} has no 'rule' string")
    if not rule.strip():
        return None
    test = proposal.get("test")
    if not isinstance(test, dict):
        raise LlmError(f"LLM answer for {cve_id} has no 'test' object")
    return RuleProposal(cve=cve_id, rule=rule.strip(), test=test)
