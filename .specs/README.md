# .specs — Spec-Driven Development

The specification is the source of truth. Every feature moves through
**Spec → Plan → Tasks → Implementation**, and no production code is written
before the spec and plan are approved.

```
spec.md  ->  plan.md  ->  tasks.md  ->  code  ->  verify
 (what)      (how)       (order)       (builds)   (traces)
```

Each arrow is a stop. The agent writes one document, waits for approval, and
does not proceed until it has one.

## Layout

```
.specs/
├── constitution.md              # it is the law: P1..P22, each with a Checkable line, + Definition of Done
├── README.md                    # this file — how the workflow works here
├── templates/
│   ├── spec-template.md         # WHAT — EARS criteria, FR/NFR ids, edge cases, out of scope
│   ├── plan-template.md         # HOW — approach, contracts, constitution check, risks, test map
│   └── tasks-template.md        # ORDER — test task above the code it verifies, [P], requirement ids
└── features/
    └── NNN-feature-name/        # one folder per feature, numbered, never reused
        ├── spec.md
        ├── plan.md
        └── tasks.md
```

`NNN` is zero-padded and never reused. The folder name is the feature id, and it
appears in every commit message for that feature.

## The six steps

### 1. Specify

Create `features/NNN-name/spec.md` from `templates/spec-template.md`. Fill it in
from observed behaviour, not from imagination. Record anything you cannot decide
as `[NEEDS CLARIFICATION]`.

**Stop and wait for approval.** Every `[NEEDS CLARIFICATION]` is resolved by
asking a human — never by guessing and never by writing code that assumes an
answer. This is the gate where scope is agreed, so it is the cheapest place to
change your mind.

### 2. Plan

Create `plan.md` from the template. Include the constitution check, filled in
now rather than later (P18), and at least one alternative you rejected and why.

**Stop and wait for approval.** The plan is where architecture is agreed; an
architecture argument held during implementation is a rewrite.

### 3. Tasks

Create `tasks.md` from the template: small ordered tasks, each naming its
requirement ids, each test task above the implementation it verifies.

**Stop and wait for approval.** The task list is the estimate and the contract
for "done"; approving it means approving what will be touched.

### 4. Implement

Work the list top to bottom, ticking a box only when its test ran and passed.
Run the tests after each task — not at the end. If a task turns out to be two,
split it in `tasks.md` first, then do the work.

### 5. Verify

Confirm every acceptance criterion in `spec.md` is met **and traced to a passing
test**. Run the full suite, not just the new tests, and `./scripts/check.sh`. The
Definition of Done in the constitution is the checklist.

### 6. Sync

If implementation revealed that the spec was wrong, correct the **spec first**,
in its own commit, with the reason — then the plan, then the tasks, then the
code. The spec and the code must never disagree at rest.

## Rules the agent must follow

- **Never write production code for a feature without an approved spec and
  plan.** If there is no feature folder, the first deliverable is the spec.
- **Never silently fill a gap in a spec.** Ask. A plausible guess in code is
  indistinguishable from a requirement nobody agreed to.
- **Never tick a task whose test has not run and passed.**
- **Small fixes may skip SDD** — a typo, a trivial bug, a dependency patch — but
  must be recorded: `SDD: skipped (<reason>)` in the commit message. Anything
  that changes observable behaviour is a feature.
- **Never renumber `FR-n` / `NFR-n`** once implementation has started; ids are
  how traceability works.

## Checking the documents

```
./scripts/check.sh            # spec check + the project suite
python3 scripts/check_specs.py # just the documents
```

No third-party dependencies; it runs on a bare `python3`. It verifies:

- required files and templates exist
- principles are numbered `P1..Pn` contiguously, each has a `Checkable:` line
- a `Definition of Done` section exists
- templates still contain their required idioms (EARS, `FR-`/`NFR-`,
  `[NEEDS CLARIFICATION]`, constitution check, `[P]`)
- every feature folder has all three documents
- **traceability both ways** — each `FR-n` / `NFR-n` in a spec appears in its
  plan and its tasks, and no plan or task cites an id the spec lacks
- a plan's constitution check covers every principle
- a worked example states it is *not* approved

It deliberately does **not** test approval. Approval is a conversation, not a
file attribute; a test for it would only teach the agent to fabricate approval
metadata.

CI runs the same command (`.gitlab-ci.yml`, job `spec-check`).


