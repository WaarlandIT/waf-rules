#!/usr/bin/env python3
"""Verify the .specs/ tree: structure, template idioms, traceability, gates.

Deliberately has no dependencies -- it must run on a bare python3 in CI and in
any repo this template is copied into. Exit 0 = the documents are consistent,
exit 1 = at least one problem, each printed with its file.

What it checks
  1. required files exist (constitution, README, one template per document)
  2. principles P1..Pn are numbered contiguously, each has a `Checkable:` line,
     and that line names a command, a test or a review criterion (P10)
  3. a Definition of Done section exists
  4. each template still contains its required idioms
  5. every feature folder has spec.md, plan.md and tasks.md
  6. traceability both ways, for FR-n AND NFR-n: every id in a spec appears in
     its plan and its tasks; every id cited in plan/tasks exists in the spec (P8)
  7. a plan's constitution check mentions every principle in the constitution (P18)
  8. every implementation task is preceded by the test task it makes pass (P6)
  9. a worked example states that it is not approved

It does NOT test approval. Approval is a conversation, not a file attribute --
so an example that claims to be approved is a failure, not a pass.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPECS = ROOT / ".specs"

REQUIRED_FILES = [
    SPECS / "constitution.md",
    SPECS / "README.md",
    SPECS / "templates" / "spec-template.md",
    SPECS / "templates" / "plan-template.md",
    SPECS / "templates" / "tasks-template.md",
]

# Idioms whose absence changes the meaning of the workflow, not just the prose.
TEMPLATE_IDIOMS: dict[str, list[str]] = {
    "spec-template.md": [
        "**WHEN**",
        "THE SYSTEM SHALL",
        "**IF**",
        "FR-",
        "NFR",
        "[NEEDS CLARIFICATION]",
        "Edge cases",
        "Out of scope",
        "Accessibility",
    ],
    "plan-template.md": [
        "Technical approach",
        "Architecture and affected components",
        "Data model changes",
        "API / interface contracts",
        "Constitution check",
        "Risks and alternatives",
        "Testing strategy",
        "Rollout",
    ],
    "tasks-template.md": [
        "[ ]",
        "[x]",
        "[P]",
        "Tests first",
        "Done checklist",
    ],
}

# Requirement ids may carry a lowercase letter suffix (FR-9a, FR-16a).
# Without the optional suffix those ids are invisible to every traceability
# check, which silently disables the check instead of failing it.
FR_RE = re.compile(r"\bFR-(\d+[a-z]?)\b")
NFR_RE = re.compile(r"\bNFR-(\d+[a-z]?)\b")
PRINCIPLE_RE = re.compile(r"^##[\s\u00a0]+P(\d+)[\s\u00a0]*(?:--|\u2014|\u2013)", re.MULTILINE)
TASK_RE = re.compile(r"^\s*-\s*\[( |x|X)\]\s*(T\d+)\b(.*)$", re.MULTILINE)

errors: list[str] = []


def fail(where: str, msg: str) -> None:
    errors.append(f"{where}: {msg}")


def rel(p: Path) -> str:
    try:
        return str(p.relative_to(ROOT))
    except ValueError:
        return str(p)


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8") if p.is_file() else ""


def principle_blocks() -> dict[int, str]:
    """Map principle number -> its body text, taken from the constitution."""
    text = read(SPECS / "constitution.md")
    blocks: dict[int, str] = {}
    matches = list(PRINCIPLE_RE.finditer(text))
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        blocks[int(m.group(1))] = text[m.end():end]
    return blocks


def check_required_files() -> None:
    for p in REQUIRED_FILES:
        if not p.is_file():
            fail(rel(p), "required file is missing")


def check_constitution() -> None:
    path = SPECS / "constitution.md"
    if not path.is_file():
        return
    text = read(path)

    blocks = principle_blocks()
    if not blocks:
        fail(rel(path), "no principles found (expected '## P1 -- <title>')")
        return

    nums = sorted(blocks)
    if nums != list(range(1, len(nums) + 1)):
        fail(rel(path), f"principle numbering is not contiguous from P1: {nums}")

    for n, body in blocks.items():
        if "Checkable:" not in body:
            fail(rel(path), f"P{n} has no 'Checkable:' line (P10)")
            continue
        criterion = body.split("Checkable:", 1)[1].strip()
        # P10: the check must name something runnable, or an explicit review call.
        if not re.search(r"`|\.py\b|\.sh\b|test|review criterion|grep|check_", criterion):
            fail(rel(path),
                 f"P{n}'s Checkable line names no command, test or review criterion (P10)")

    if "## Definition of Done" not in text:
        fail(rel(path), "no '## Definition of Done' section")


def check_templates() -> None:
    for name, idioms in TEMPLATE_IDIOMS.items():
        path = SPECS / "templates" / name
        if not path.is_file():
            continue
        text = read(path)
        for idiom in idioms:
            if idiom not in text:
                fail(rel(path), f"required idiom is missing: {idiom!r}")


def feature_dirs() -> list[Path]:
    base = SPECS / "features"
    if not base.is_dir():
        return []
    return sorted(p for p in base.iterdir() if p.is_dir())


def req_ids(text: str) -> set[str]:
    """Requirement ids as canonical 'FR-n' / 'NFR-n' strings."""
    return ({f"FR-{n}" for n in FR_RE.findall(text)}
            | {f"NFR-{n}" for n in NFR_RE.findall(text)})


def check_traceability(d: Path, spec: str) -> None:
    spec_ids = req_ids(spec)
    for doc in ("plan.md", "tasks.md"):
        path = d / doc
        if not path.is_file():
            continue
        cited = req_ids(read(path))
        for rid in sorted(spec_ids - cited):
            fail(rel(path), f"{rid} is in the spec but not mentioned here (P8)")
        for rid in sorted(cited - spec_ids):
            fail(rel(path), f"{rid} is cited here but does not exist in spec.md (P8)")


def check_constitution_coverage(d: Path) -> None:
    plan = d / "plan.md"
    if not plan.is_file():
        return
    text = read(plan)
    if "Constitution check" not in text:
        fail(rel(plan), "no 'Constitution check' section (P18)")
        return
    section = text.split("Constitution check", 1)[1]
    for n in sorted(principle_blocks()):
        if not re.search(rf"\bP{n}\b", section):
            fail(rel(plan), f"constitution check does not list P{n} (P18)")
    if "pass" not in section and "justified exception" not in section:
        fail(rel(plan), "constitution check has no verdict values (P18)")


def check_test_before_code(d: Path) -> None:
    """Every task that references another task must reference one above it.

    Ordering is judged by explicit reference, not by guessing a task's type from
    its wording: a task description may say "Replace", "Switch" or "Extend"
    rather than "Implement", and keyword sniffing silently matched nothing.

    Two rules, both positional:
      * a referenced task must exist and sit above the referencing task -- this
        is what makes the test-first gate real ("until T004 passes must fail
        before" is meaningless if T004 comes later);
      * a task that carries requirement ids and is not itself a test task must
        reference the test task it satisfies (P6), unless it is a verification
        task in the Verification section, which asserts the whole suite.
    """
    path = d / "tasks.md"
    if not path.is_file():
        return
    tasks = list(TASK_RE.finditer(read(path)))

    # Section each task belongs to, so Verification tasks are not demanded a test.
    section_of: dict[str, str] = {}
    current = ""
    for m in TASK_RE.finditer(read(path)):
        headings = re.findall(r"^###\s+(.+)$", read(path)[:m.start()], re.MULTILINE)
        current = headings[-1].strip().lower() if headings else ""
        section_of[m.group(2)] = current

    all_ids = {m.group(2) for m in tasks}

    def writes_test(m: re.Match[str]) -> bool:
        return bool(re.search(r"\btest\w*\b", m.group(3), re.IGNORECASE))

    # A test task legitimately points forward ("must fail before T004"), so only
    # a reference from a NON-test task is judged positionally.
    test_ids = {m.group(2) for m in tasks if writes_test(m)}

    for i, m in enumerate(tasks):
        tid, body = m.group(2), m.group(3)
        above = {t.group(2) for t in tasks[:i]}
        this_is_test = writes_test(m)

        for ref in sorted({f"T{r}" for r in re.findall(r"\bT(\d{3})\b", body)} - {tid}):
            if ref not in all_ids:
                fail(rel(path), f"{tid} references {ref}, which does not exist (P6)")
            elif not this_is_test and ref in test_ids and ref not in above:
                fail(rel(path),
                     f"{tid} makes {ref} pass, but {ref} appears below it -- a "
                     f"test task must come before what it verifies (P6)")

        is_verification = "verification" in section_of.get(tid, "")
        cites_requirement = bool(re.search(r"\b(N?FR-\d+[a-z]?)\b", body))
        references_task = bool(re.search(r"\bT\d{3}\b", body))
        if this_is_test or is_verification or not cites_requirement:
            continue
        if not references_task:
            fail(rel(path),
                 f"{tid} cites a requirement but names no test task it makes "
                 f"pass (P6)")


def check_features() -> None:
    for d in feature_dirs():
        docs = {n: d / n for n in ("spec.md", "plan.md", "tasks.md")}
        for name, path in docs.items():
            if not path.is_file():
                fail(rel(d), f"feature folder is missing {name}")
        if not docs["spec.md"].is_file():
            continue

        spec = read(docs["spec.md"])
        check_traceability(d, spec)
        check_constitution_coverage(d)
        check_test_before_code(d)

        # An example must state that it is NOT approved, so nobody builds
        # against it. Look for a positive approval claim ("status: approved",
        # "**APPROVED**") and fail if one is present anywhere in the example:
        # the surrounding prose ("do not write code against it") reasons about
        # approval too, so a bare substring test for "not approved" would pass
        # a document that claims to be approved.
        if d.name.startswith("0") and "example" in d.name:
            text = (spec + "\n" + read(docs["plan.md"])).lower()
            has_disclaimer = re.search(r"not[\s-]+approved|unapproved", text) is not None
            positive_claim = re.search(
                r"(?:status|state)\s*:?\s*\**\s*(?:is\s+)?approved", text
            ) is not None
            if not has_disclaimer or positive_claim:
                fail(rel(docs["spec.md"]),
                     "worked example must state it is not approved and must not "
                     "claim 'status: approved' -- an agent may not infer approval "
                     "from a demo document")


def main() -> int:
    check_required_files()
    check_constitution()
    check_templates()
    check_features()

    if errors:
        print(f"spec check: {len(errors)} problem(s)\n")
        for e in errors:
            print(f"  FAIL  {e}")
        return 1

    n = len(feature_dirs())
    print(f"spec check: OK -- structure, templates and traceability all consistent ({n} feature(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
