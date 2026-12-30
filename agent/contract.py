"""FR-6/FR-3: the on-disk contract per CVE and the state markers.

  rules/<CVE>.conf         a ModSecurity rule
  tests/<CVE>.json         the testcase: payload + expected 403/200 + benign request
  skipped/<CVE>.json       a CVE assessed and deliberately left without a rule

The repository is the state: a CVE that has a file in rules/ or skipped/ is
already assessed and is skipped by a later run.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


@dataclass(frozen=True)
class CvePaths:
    rule: str
    test: str
    skipped: str


def cve_paths(cve_id: str) -> CvePaths:
    if not cve_id.startswith("CVE-"):
        raise ValueError(f"not a CVE id: {cve_id!r}")
    return CvePaths(
        rule=f"rules/{cve_id}.conf",
        test=f"tests/{cve_id}.json",
        skipped=f"skipped/{cve_id}.json",
    )


def _write_if_changed(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and path.read_text() == text:
        return
    path.write_text(text)


def rule_id_for(cve_id: str) -> str:
    """Deterministic, collision-free ModSecurity rule id for a CVE.

    ModSecurity refuses to load a ruleset with a duplicated id (nginx -t
    fails), and small models happily reuse one. Derive the id from the CVE
    number so the contract — not the model — owns it: 91 + the numeric part
    padded to 6 digits, prefixed again if it would collide with another CVE.
    """
    m = re.match(r"CVE-(\d+)-(\d+)$", cve_id)
    if not m:
        raise ValueError(f"not a CVE id: {cve_id!r}")
    digits = (m.group(1) + m.group(2)).lstrip("0") or "0"
    return "91" + digits[-6:].rjust(6, "0")


def _set_rule_id(rule: str, rule_id: str) -> str:
    """Replace the id:NNN action in a SecRule's action list, or raise.

    The id lives in the quoted action list; matching it anywhere in the line
    would also hit the regex or the msg text (a quote before id: is common),
    so anchor on the action list itself.
    """
    m = re.search(r'"[^"]*"\s*$', rule)
    if not m:
        raise ValueError("rule has no quoted action list")
    actions = m.group(0)
    if not re.search(r"(?:^|[\"'\s,])id:\d+", actions):
        raise ValueError("rule has no id action")
    fixed = re.sub(r"(?:(?<=^)|(?<=[\"',]))id:\d+", f"id:{rule_id}", actions, count=1)
    if fixed == actions:
        raise ValueError("rule has an id action that cannot be rewritten")
    return rule[:m.start()] + fixed


def write_rule(root: str | Path, cve_id: str, rule: str, test: dict) -> None:
    """Write rules/<CVE>.conf and tests/<CVE>.json."""
    root = Path(root)
    paths = cve_paths(cve_id)
    if not rule.startswith("SecRule"):
        raise ValueError(f"rule for {cve_id} must start with 'SecRule'")
    if cve_id not in rule:
        raise ValueError(f"rule for {cve_id} must name the CVE in its msg/tag")
    rule = _set_rule_id(rule, rule_id_for(cve_id))
    _write_if_changed(root / paths.rule, rule.rstrip() + "\n")
    testcase = {
        "cve": cve_id,
        "payload": test.get("payload", ""),
        "expected_status": test.get("expected_status"),
        "benign_request": test.get("benign_request", ""),
        "rationale": test.get("rationale", ""),
    }
    _write_if_changed(root / paths.test, json.dumps(testcase, indent=2, sort_keys=True) + "\n")


def write_skipped(root: str | Path, cve_id: str, reason: str, source_url: str = "") -> None:
    """Write skipped/<CVE>.json: the CVE was assessed and needs no rule."""
    root = Path(root)
    paths = cve_paths(cve_id)
    marker = {
        "cve": cve_id,
        "reason": reason,
        "source_url": source_url,
        "assessed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    _write_if_changed(root / paths.skipped, json.dumps(marker, indent=2, sort_keys=True) + "\n")


def read_skipped(root: str | Path, cve_id: str) -> dict:
    path = Path(root) / cve_paths(cve_id).skipped
    return json.loads(path.read_text())


def already_assessed(root: str | Path, cve_id: str) -> bool:
    """True when the CVE has a rule or a skipped marker in the repo."""
    root = Path(root)
    paths = cve_paths(cve_id)
    return (root / paths.rule).is_file() or (root / paths.skipped).is_file()
