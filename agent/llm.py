"""FR-5: ask the model for a ModSecurity rule + testcase for one CVE.

OpenAI-compatible /chat/completions. The answer must be a JSON object with a
`rule` string and a `test` object; anything else is an error, never a guess.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass


MAX_RULE_CHARS = 700


class LlmError(RuntimeError):
    """The model was unreachable or answered outside the contract (P13)."""


@dataclass(frozen=True)
class RuleProposal:
    cve: str
    rule: str
    test: dict


SYSTEM_PROMPT = (
    "You write ModSecurity v2 (ModSecurity 2.x / libmodsecurity) rules for a WAF protecting many web sites. "
    "Reply with ONE JSON object, no prose, no markdown fences. Shape: {\"cve\": \"CVE-...\", "
    "\"rule\": \"SecRule ...\", \"test\": {\"cve\": \"CVE-...\", \"payload\": \"<request parameter/value "
    "that must be blocked>\", \"expected_status\": 403, \"benign_request\": \"<legitimate value that must pass>\", "
    "\"rationale\": \"<one line>\"}}.\n\n"
    "SYNTAX (exact):\n"
    "  SecRule <TARGETS> \"@rx <regex without double quotes>\" "
    "\"id:<number>,phase:2,deny,status:403,log,msg:'<short text with the CVE id>',severity:CRITICAL\"\n"
    "  - ONE line only. Never use line continuations (\\ at end of line) and never split the action list.\n"
    "  - The action list is plain, NOT escaped and NOT itself wrapped in escaped quotes: write "
    "\"id:...,phase:2,...\" between normal double quotes.\n"
    "  - Inside the regex use NO quote characters at all (neither \" nor '): use \\x22 or \\x27 when a "
    "quote is needed, so the operator stays balanced. Keep the regex short and specific to the CVE.\n"
    "  - Use phase:2,deny,status:403,log and an id of the form 900xxxxx (unique, derived from the CVE number).\n"
    "  - Total rule length under 600 characters; the regex must be short (at most 5 alternatives) and must not loop.\n"
    "  - The test payload must match the rule (403) and the benign request must not.\n"
    "  - Use only common ModSecurity targets (ARGS, ARGS_NAMES, REQUEST_URI, REQUEST_HEADERS, REQUEST_COOKIES, "
    "REQUEST_FILENAME); never invent targets like XML:RequestBody.\n"
    "  - Emit exactly ONE SecRule statement; never append a second SecRule on the same line.\n"
    "  - The test JSON must contain cve (string), payload (non-empty string), expected_status (integer 403), "
    "benign_request (string), rationale (string).\n"
    "If no workable rule exists, reply with {\"cve\": ..., \"rule\": \"\", \"reason\": \"...\"}. "
    "The JSON must be complete and valid: no trailing text, no second object."
)


_USER_TAIL = (
    "\n\nWrite the rule as ONE line, under 600 characters, with normal double quotes around the "
    "unescaped action list. Keep the regex short: at most 5 alternatives."
)


def _retry_tail(attempt: int) -> str:
    """Extra instruction after a failed attempt: force less output."""
    if attempt == 0:
        return ""
    return "\n\nYour previous answer was cut off or too long. Reply with a SHORT valid JSON object only."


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
                 opener=None, attempts: int = 2) -> RuleProposal | None:
    """Return a proposal, or None when the model declines to write a rule.

    A small local model sometimes runs away mid-JSON (truncated output, repeated
    fragments). Those attempts are retried once before the CVE is counted as
    failed; a decline (empty rule) is final and is never retried.
    """
    opener = opener or _default_opener
    url = llm_url.rstrip("/") + "/chat/completions"
    cve_id = cve.get("id", "")
    last_error: LlmError | None = None
    for attempt in range(max(1, attempts)):
        body = json.dumps({
            "model": model,
            "temperature": 0,
            "max_tokens": 900,
            "response_format": {"type": "json_object"},
            "chat_template_kwargs": {"enable_thinking": False},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": _prompt(cve) + _USER_TAIL + _retry_tail(attempt)},
            ],
        }).encode()
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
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
            last_error = LlmError(f"LLM answer for {cve_id} is not the required JSON: {exc}")
            continue
        if not isinstance(proposal, dict):
            last_error = LlmError(f"LLM answer for {cve_id} is not a JSON object")
            continue
        rule = proposal.get("rule")
        if not isinstance(rule, str):
            last_error = LlmError(f"LLM answer for {cve_id} has no 'rule' string")
            continue
        if not rule.strip():
            return None
        if len(rule) > MAX_RULE_CHARS:
            last_error = LlmError(
                f"LLM rule for {cve_id} is {len(rule)} chars, over the {MAX_RULE_CHARS} limit")
            continue
        test = proposal.get("test")
        if not isinstance(test, dict):
            last_error = LlmError(f"LLM answer for {cve_id} has no 'test' object")
            continue
        return RuleProposal(cve=cve_id, rule=rule.strip(), test=test)
    raise last_error or LlmError(f"LLM answer for {cve_id} failed")
