# Plan template

Copy to `.specs/features/NNN-name/plan.md` **after the spec is approved**.

This document describes **HOW**. It may not introduce behaviour the spec does not
require — if it needs to, the spec goes back for approval (P2).

## Technical approach and rationale

The shape of the solution and the one or two decisions that matter, each with
its reason. Not a tutorial, and not a restatement of the spec.

## Architecture and affected components

| module / file | change | why |
|---|---|---|

State the dependency direction that results and cite the principle governing it
(P3 one-way dependencies, P4 root closed for new code).

## Data model changes

```
-- exact statements or schema, so review is about the schema, not a guess
```

Say what happens to existing rows or files, and whether a migration is enough or
a backfill is needed. `n/a` when nothing is persisted.

## API / interface contracts

```
CLI:  <cmd> [--flag VALUE]
  exit 0 -> <what it means>
  exit 1 -> <what it means>
  stderr: <stable prefix>: <message>

library: <signature>
  <arg> -> <return>          # what a caller may rely on
  raises <Error> when <condition>
```

List the existing callers that must keep working.

## Constitution check

Filled in **while planning** (P18). One row per principle in
`.specs/constitution.md`, no blank verdict cells. Anything other than `pass`
needs a justification, argued now rather than after implementation.

| principle | verdict | note |
|---|---|---|
| P1 spec is the source of truth | pass | |
| P2 WHAT/HOW separated | pass | |
| P3 dependencies point one way | pass | |
| P4 root closed | pass | |
| P8 traceability bidirectional | pass | |
| P13 no silent failure | pass | |

This template shows a subset so it stays readable; a real plan lists **every**
principle, and the verifier fails a plan that omits one.

## Risks and alternatives considered

| risk / alternative | impact | mitigation / why rejected |
|---|---|---|

At least one alternative that was **not** taken, with the reason. A plan with no
alternatives was not thought about.

## Testing strategy

Every requirement id from the spec appears here, with its test type (P11) and
what it proves. Requirements with no test are the ones that ship broken.

| req | type | test file | what it proves |
|---|---|---|---|
| FR-1 | unit | `tests/test_<area>.py` | ... |
| NFR-1 | integration | `tests/test_<area>_cli.py` | ... |

Test tasks come before the implementation they verify (P6).

## Rollout

How it ships and how you will know it worked: version bump, release-note line,
anything needing a backfill, and the check to run immediately after deploy.
End-to-end verification against a live system belongs here, not in the default
suite (P11).
