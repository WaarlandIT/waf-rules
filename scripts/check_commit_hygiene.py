#!/usr/bin/env python3
"""Check commit messages for SDD hygiene (P19).

Every commit must name either the feature id it belongs to, e.g.
`feat(001-<name>): ...`, or carry the escape-hatch line `SDD: skipped (<reason>)`
for changes small enough to need no spec.

Usage:
    python3 scripts/check_commit_hygiene.py                # commits ahead of origin/main
    python3 scripts/check_commit_hygiene.py <git-rev-range> # e.g. origin/main..HEAD

Exit 0 = every commit in range is accounted for, exit 1 = at least one is not.
Needs a git checkout; it is a commit-time gate, not a document gate.
"""

from __future__ import annotations

import re
import subprocess
import sys

FEATURE_ID_RE = re.compile(r"^\w+\((0*\d+-[a-z0-9-]+)\):", re.IGNORECASE)
SKIP_RE = re.compile(r"^SDD:\s*skipped\s*\(.+\)", re.IGNORECASE | re.MULTILINE)


def commits(rev_range: str) -> list[str]:
    out = subprocess.run(
        ["git", "log", "--format=%H%x00%B%x00", rev_range],
        capture_output=True, text=True, check=True,
    ).stdout
    parts = out.split("\x00")
    # format emits <sha>\0<body>\0<sha>\0<body>\0... so pairs are (sha, body)
    pairs = [(parts[i].strip(), parts[i + 1]) for i in range(0, len(parts) - 1, 2)]
    return [f"{sha[:8]}\x00{body}" for sha, body in pairs]


def default_range() -> str:
    for candidate in ("origin/main..HEAD", "HEAD~20..HEAD"):
        try:
            subprocess.run(["git", "rev-parse", "--verify", candidate],
                           capture_output=True, check=True)
            return candidate
        except subprocess.CalledProcessError:
            continue
    return "HEAD"


def main(argv: list[str]) -> int:
    rev_range = argv[1] if len(argv) > 1 else default_range()
    try:
        entries = commits(rev_range)
    except subprocess.CalledProcessError as exc:
        print(f"commit hygiene: cannot read git history for {rev_range!r}: {exc}")
        return 1

    bad = []
    for entry in entries:
        sha, body = entry.split("\x00", 1)
        subject = body.strip().splitlines()[0] if body.strip() else ""
        # A merge commit carries no change of its own; its parents are checked.
        if subject.startswith("Merge "):
            continue
        if FEATURE_ID_RE.match(subject) or SKIP_RE.search(body):
            continue
        bad.append((sha, subject))

    if bad:
        print(f"commit hygiene: {len(bad)} commit(s) in {rev_range} name neither a "
              f"feature id nor 'SDD: skipped (<reason>)' (P19)\n")
        for sha, subject in bad:
            print(f"  FAIL  {sha}  {subject}")
        return 1

    print(f"commit hygiene: OK -- {len(entries)} commit(s) in {rev_range} accounted for")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
