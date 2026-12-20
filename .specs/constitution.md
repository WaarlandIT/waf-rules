# Constitution

Non-negotiable principles for this repository. Every principle is short, specific
and checkable — a rule with no way to verify it is decoration and gets deleted
(P10). Principles marked `[ASSUMPTION]` were inferred from general practice
rather than observed in this repository's history: review those first. The
unmarked ones come from the SDD brief this repository was built to.

A principle is changed by amending this file in its own commit, and the change
arrives together with its check.

---

# A. Architectural principles

## P1 — The spec is the source of truth

A feature exists as `spec.md` -> `plan.md` -> `tasks.md` before any production
code is written. When code and spec disagree, the spec is wrong and is corrected
first, in its own commit, with the reason.

Why: code that no document asked for cannot be reviewed, and a spec that is
quietly outgrown stops being read at all — after which the "workflow" is a
folder of stale markdown.

Checkable: every `FR-n` in a spec appears in its plan's testing strategy and in
its tasks; `scripts/check_specs.py` fails otherwise.

## P2 — Separate WHAT from HOW

`spec.md` describes behaviour observable from outside. Naming a function, file,
table, endpoint or library means it belongs in `plan.md`. A plan may not
introduce behaviour the spec does not require — if it needs to, the spec goes
back for approval.

Why: the two documents are reviewed by different questions ("is this the right
thing?" and "is this the right way?"). Mixed together, neither gets answered.

Checkable: review criterion — a plan that names a new behaviour with no matching
`FR-n` is rejected in review.

## P3 — Dependencies point one way

The verifier is never imported by what it verifies: `scripts/check_specs.py`
reads `.specs/`, and nothing under `.specs/` or in project code imports it.
Project code is layered — entry point -> logic -> I/O, never the reverse — and
no module imports its way into a cycle.

Why: a cycle makes every module loadable only as part of the cycle, which is the
first step to a codebase nobody can test in isolation.

Checkable: `scripts/check_imports.py` reports no cycle and no import of
`check_specs` from outside `scripts/`; `check_specs.py` itself imports only the
standard library.

## P4 — New code goes in a named package; the root is closed `[ASSUMPTION]`

New modules land in a directory whose name says what they do. The repository
root holds only project-level files (README, licence, CI config, dotfiles).
Moving existing files is a feature in its own right, with its own spec, done
when asked.

Why: "tidy up while you are in there" turns a reviewed change into an unreviewed
one, and a refactor bundled with a fix cannot be bisected when the fix is wrong.

Checkable: review criterion — a new loose file in the root, or a diff that moves
unrelated files, is split or rejected.

## P5 — One canonical description of every behaviour

A behaviour is documented in exactly one place and referenced elsewhere by id
(`FR-n` from the spec, `P<n>` from this file). Duplicating a rule across two
documents is how they start to disagree.

Why: two copies of a rule are two rules, and the reader has no way to know which
one is current.

Checkable: review criterion — a template that restates a principle instead of
citing `P<n>`, or a plan that restates an `FR-n` instead of citing it, is
rejected.

---

# B. Testing standards

## P6 — Tests come before the code they verify

Each behaviour gets a task that writes the failing test, then a task that makes
it pass. A task is ticked only when its test ran and passed.

Why: a test written afterwards records what the code does, including the bug.

Checkable: `tasks.md` lists every test task above the implementation it covers,
and `check_specs.py` fails when a task's `[x]` appears before its test task.

## P7 — Tests are isolated and repeatable

No test writes to a shared database, real mail account, live site or production
API. Use a temp dir, an in-memory store, or a recorded fixture. Anything that
would touch the network is a fixture, not a live call.

Why: tests that depend on live state fail for reasons unrelated to the change,
and the first instinct on such a failure is to re-run until green.

Checkable: `./scripts/check.sh` passes twice in a row with the network down;
any test needing the network is a fixture, not a live call.

## P8 — Traceability is bidirectional

Every requirement id is reachable from both ends: each `FR-n` and `NFR-n` in a
spec appears in its plan's testing strategy and in its tasks, and no plan or task
cites an id the spec does not contain.

Why: an id that exists only in the spec was never implemented; an id that exists
only in the tasks was never specified. Both are how a feature ships half-built.

Checkable: `scripts/check_specs.py` fails on any untraced or phantom
`FR-n` / `NFR-n`.

## P9 — The documents are tested too, not just the code

`scripts/check_specs.py` asserts the tree's structure, that templates still
contain their required idioms, and the traceability rules of P8. It runs in CI on
every push.

Why: a workflow nobody checks drifts exactly like a README does — templates get
renamed, a feature folder loses its plan, the constitution gains a principle no
plan references.

Checkable: `python3 scripts/check_specs.py` is a CI job and exits non-zero on
failure.

## P10 — Every principle has a check

A principle without a `Checkable:` line is decoration and gets deleted. A new
principle arrives with its check in the same change.

Why: unenforceable rules ("write clean code") are skimmed and then ignored,
which trains everyone to skim the enforceable ones too.

Checkable: `check_specs.py` requires a `Checkable:` line under every `P<n>`, and
requires that line to name a command, a test, or an explicit review criterion.

## P11 — Test types required `[ASSUMPTION]`

Every feature ships at least one **unit** test (the logic in isolation) and,
when it has an external boundary (file, network, subprocess, CLI), at least one
**integration** test that crosses that boundary. End-to-end runs against live
systems are not part of the default suite — they are a rollout step in
`plan.md` > Rollout.

Why: unit tests catch logic errors cheaply; integration tests catch the boundary
mistakes that unit tests are structurally blind to, which is where this kind of
project actually breaks.

Checkable: each feature's plan has a "Testing strategy" table naming a test type
per requirement id; a feature with a boundary and no integration test is
rejected in review.

## P12 — Coverage means "a test fails if this is deleted" `[ASSUMPTION]`

New logic is covered by a test that fails when the line is removed. There is no
percentage target — a coverage number that rises while assertions fall is noise.

Why: a target optimises for the metric; deletion tests optimise for the
behaviour.

Checkable: for each new function touching a requirement, review asks "which
test fails if this branch is removed?" — with no answer, the task is not done.

---

# C. Code-quality rules

## P13 — A silent failure is a bug, not an outcome

When the system cannot do what it was asked, it says so: a zero-result query, a
missing field, an upstream that answered 429, a file that is not there. Never
swallowed, never converted into a plausible-looking empty answer. A run that
cannot complete exits non-zero.

Why: the expensive defects are the ones that look like success — a sync that
reports "0 new" because it silently failed to authenticate, a crawler that
writes nothing and exits 0.

Checkable: every spec has an edge-case table stating what is observable in each
failure state; every zero-result path has a test asserting the message; the
verifier has a test proving it exits 1 on seeded breakage.

## P14 — Error messages are written for the person who must act on them

An error names what was attempted, what was found, and what to do next. No bare
exception passthrough to the user, no `except: pass`, no `"error"` with no
detail.

Why: the reader of an error is usually the person under time pressure at 2am,
and a message they cannot act on turns a five-minute fix into an hour.

Checkable: review criterion — every raised or printed error carries the path,
identifier or value that caused it.

## P15 — Names say what, not how

Modules, functions and variables are named for the behaviour they represent.
Booleans read as assertions (`is_valid`, not `flag`). Counts carry their unit in
the name (`timeout_seconds`, not `timeout`).

Why: a name is the only documentation read at every call site.

Checkable: review criterion — a name that names a technique rather than a
behaviour (`process_data`, `handle`, `do_work`) is rejected.

## P16 — Output is structured, levelled and greppable

Progress goes to stderr, data to stdout. Every run reports its outcome on one
line with stable keys so it can be grepped or alerted on.

Why: the one-line outcome is what an operator actually reads, and output that
cannot be grepped on a schedule cannot be alerted on.

Checkable: `scripts/check_specs.py` prints one summary line with a stable
`spec check:` prefix and exits 0/1; its output format is asserted by a test in
`tests/test_check_specs.py`.

## P17 — Secrets never enter the tree

Credentials, tokens and passwords come from the environment or a git-ignored
file. `.env.example` lists the keys with dummy values; `.env` is ignored.

Why: history is forever, and removing a secret from the current commit does not
remove it from the previous ones.

Checkable: `grep -rniE '(api[_-]?key|token|password)\s*[:=]\s*["'"'"'][^"'"'"']{8,}'`
over tracked files returns nothing; `git check-ignore .env` succeeds.

## P18 — Exceptions are argued before, not after

The constitution check in `plan.md` is filled in while planning. An exception is
a written decision with a reason; an exception discovered during implementation
means the plan was wrong and is amended first.

Why: an exception argued after the fact was not a decision, it was a defence.

Checkable: no plan reaches tasks with a blank verdict cell;
`check_specs.py` fails a plan whose constitution check does not list every
principle from this file.

## P19 — Small fixes may skip the ceremony, not the record

A typo, a dependency patch, a one-line bug fix needs no spec. It needs
`SDD: skipped (<reason>)` in the commit message. Anything that changes an
observable behaviour or adds a requirement does not qualify.

Why: an escape hatch that is written down stays narrow; one that is implicit
becomes the default path.

Checkable: `scripts/check_commit_hygiene.py` passes on every commit message in
the pushed range — each names either a feature id or the `SDD: skipped (...)`
line.

---

# D. Simplicity rules

## P20 — Prefer the standard library and the existing pattern

Standard library before a dependency, one file before a package, an explicit
value before a config system, the pattern already in the repo before a new one.
A dependency that is added is justified in the plan with what it replaces.

Why: every dependency is a permanent review, upgrade and security surface, and
the cost is paid by whoever inherits the repo.

Checkable: review criterion — a new dependency in the diff with no matching line
in the plan's risks/alternatives table is rejected.

## P21 — No speculative abstraction

An abstraction arrives with its second real caller, not its first imagined one.
No plugin systems, no generic "service layer", no configuration for values that
have never changed.

Why: an abstraction without a second caller is a guess with a maintenance bill,
and it hides the one concrete case that actually exists.

Checkable: review criterion — a class or interface introduced for a single
caller, with no plan line naming the second, is rejected.

## P22 — Delete before you add

When the simpler approach removes an existing mechanism, that is the better
change. At equal behaviour, a change that deletes more than it adds is preferred.

Why: the maintenance cost is paid by whoever reads the file next, and they pay
per line, not per feature.

Checkable: review criterion — a plan that adds a mechanism alongside an existing
one must say why the existing one cannot be extended.

---

## P23 — The licence is AGPL-3.0, settled before the first push

Every project bootstrapped from this template ships under **AGPL-3.0**, from its
first commit. The `LICENSE` file is the verbatim FSF text (copy it from this
template, do not retype or summarise it), and the README states AGPL-3.0 and why
the network clause applies. If a project has a reason to use a different licence,
that reason goes in this section as an argued exception before any code is
written — not into a commit message afterwards.

Why: a permissive licence on a public repository is a grant, and a grant cannot
be taken back from anyone who already cloned it. A project that starts on MIT
"for now" has permanently licensed its first release that way, whatever the
`LICENSE` file says a year later. The network clause also matters for services:
a modified copy served over a network must offer its source, which is the case
these tools are most often deployed in.

Checkable: `head -1 LICENSE` is the GNU Affero header, the README contains no
claim of another licence, and `md5sum LICENSE` matches the template's — a gate
in the release procedure, not a matter of review.

---

## Definition of Done

A feature is done when, and only when:

- [ ] Every acceptance criterion in `spec.md` has a passing test (P6, P12)
- [ ] No `[NEEDS CLARIFICATION]` remains in `spec.md`
- [ ] Every `FR-n` and `NFR-n` traces to a plan row and at least one task (P8)
- [ ] Each requirement's test type is stated — unit, and integration where a boundary exists (P11)
- [ ] `plan.md`'s constitution check lists every principle and still holds as merged (P18)
- [ ] `python3 scripts/check_specs.py` exits 0 and CI is green (P9)
- [ ] Spec, plan, tasks and code agree; where the spec was wrong it was corrected first (P1)
- [ ] Committed with the feature id, or with `SDD: skipped (<reason>)` (P19)
- [ ] No new dependency without a plan line justifying it (P20)
