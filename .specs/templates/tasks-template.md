# Tasks template

Copy to `.specs/features/NNN-name/tasks.md` **after the plan is approved**.

The executable breakdown. Work top to bottom.

- Each task fits one focused session. If it does not, split it.
- Every task names the requirement ids it satisfies (`FR-n`, `NFR-n`), so
  tracing works in both directions (P8).
- The **test comes before the code it verifies** (P6): one task writes the
  failing test, the next makes it pass. Never the other way round.
- `[P]` marks a task that can run in parallel with the one above it.
- Dependencies beyond simple ordering are stated inline: `(after T003)`.
- Tick `[x]` only when the task's test ran and passed.

## Tasks

### Setup

- [ ] T001 <setup step> (P<n> if it enforces a constitution principle)

### Tests first

- [ ] T002 Write `tests/test_<area>.py` covering FR-1 -> must fail before T004 (FR-1)
- [ ] T003 [P] Write `tests/test_<area>.py` covering FR-2 (FR-2)

### Implementation

- [ ] T004 Implement <component> until T002 passes (FR-1)
- [ ] T005 [P] Implement <component> until T003 passes (FR-2, NFR-2)

### Verification

- [ ] T006 Run the full suite — every file passes, including the new one
- [ ] T007 Confirm each acceptance criterion has a passing test (P12)
- [ ] T008 Run `./scripts/check.sh` — spec check and suite both green (P9)
- [ ] T009 Update the docs this repo tests, and the release-note line

## Done checklist

- [ ] No `[NEEDS CLARIFICATION]` left in `spec.md`
- [ ] Every `FR-n` / `NFR-n` traces to a plan row and a task (P8)
- [ ] Constitution check in `plan.md` still holds (P18)
- [ ] Spec, plan and code agree — if the spec was wrong, it was corrected first (P1)
- [ ] Committed with the feature id, e.g. `feat(NNN-name): ...`
