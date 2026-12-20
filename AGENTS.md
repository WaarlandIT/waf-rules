# Agent instructions

This repository uses Spec-Driven Development. **The specification is the source
of truth.** Read `.specs/constitution.md` first — it is the law, and every rule
in it has a check.

## The workflow — and where you stop

| step | you produce | then |
|---|---|---|
| 1. Specify | `.specs/features/NNN-name/spec.md` | **stop, wait for approval** |
| 2. Plan | `plan.md` + constitution check | **stop, wait for approval** |
| 3. Tasks | `tasks.md` | **stop, wait for approval** |
| 4. Implement | code, one task at a time, test first | run tests after each task |
| 5. Verify | evidence that every criterion has a passing test | full suite + `./scripts/check.sh` |
| 6. Sync | spec corrected first if it was wrong | commit both, spec first |

Do not collapse these gates. The approval stop is the point of the process: it
is where a human changes scope before it costs anything.

## Non-negotiable

- **Never write production code for a feature without an approved spec and
  plan.** If there is no feature folder, the first deliverable is the spec.
- **Never silently fill a gap in a spec.** If `spec.md` contains
  `[NEEDS CLARIFICATION]`, stop and ask. Do not resolve it by guessing in code.
- **Never tick a task whose test has not run and passed.**
- **If implementation shows the spec was wrong, correct the spec first** — its
  own commit, with the reason — then the plan, then the tasks, then the code.
  Spec and code must never disagree at rest.
- **Never renumber `FR-n` / `NFR-n`** once implementation has started.

- **No silent failure** (P13) — a zero-result call, a missing field, a rejected
  credential or an upstream 4xx/5xx is reported, never swallowed into an empty
  success. A run that cannot complete exits non-zero.
- **Test before code** (P6) — the failing test task comes first, the
  implementation second.
- **Isolated tests** (P7) — no real database, mailbox, live site or production
  API. Fixtures and temp dirs. The suite passes twice in a row with the network
  down.
- **Stdlib and existing patterns first** (P20) — a new dependency needs a line in
  the plan's risks/alternatives table explaining what it replaces.
- **Small fixes need a record** (P19) — anything changing observable behaviour is
  a feature; anything else needs `SDD: skipped (<reason>)` in the commit message.

## Before you say you are done

```
./scripts/check.sh
```

plus the full test suite — not just the new tests. Both green, or it is not done.

## Commits

`<type>(<feature-id>): <what changed>`, for example:

```
`feat(001-<name>): <what changed>`
fix(002-report-format): keep the rejected count in the one-line report
chore: bump pinned runner image
```

The feature id is the folder name under `.specs/features/`. Commits that skip
SDD carry `SDD: skipped (<reason>)` instead.

## Do not

- Do not create a `.specs/features/NNN-*` folder without the three documents.
- Do not add a dependency the plan does not justify (P20).
- Do not introduce an abstraction with a single caller and no named second (P21).
- Do not move unrelated files in the same change; that is its own feature (P4).
- Do not change or drop the licence. It is AGPL-3.0 from the first commit (P23);
  a different licence is an argued exception in the constitution, decided before
  any code is written, never a commit-message afterthought.
