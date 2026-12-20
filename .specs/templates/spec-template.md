# Spec template

Copy to `.specs/features/NNN-name/spec.md`.

This document describes **WHAT** and **WHY**. Never how. If you catch yourself
naming a function, a file, a table, an endpoint or a library, that line belongs
in `plan.md` (P2) — move it there.

A section that genuinely does not apply gets `n/a` and one line saying why.
Never silence: silence reads as "nobody thought about it".

## Summary

One paragraph: what is added or changed, and one sentence on why it matters.

## Problem statement

What is wrong today, concretely. Observed, not assumed — if it came from a bug,
name the record, log line or command output that showed it. State what the
current behaviour costs.

## Users / personas affected

| persona | what they do with this | how they are affected |
|---|---|---|

## User stories

### US-1: <short title>

As a <persona>, I want <capability> so that <outcome>.

Acceptance criteria in **EARS** form. One observable behaviour each, never
describing internals:

- **WHEN** <trigger> **THE SYSTEM SHALL** <observable response>
- **IF** <undesired condition> **THEN THE SYSTEM SHALL** <observable response>
- **WHILE** <state> **THE SYSTEM SHALL** <observable response>
- **WHERE** <optional feature or config> **THE SYSTEM SHALL** <observable response>

## Functional requirements

Ids are stable and are never renumbered once implementation starts. SHALL is
mandatory, SHOULD preferred, MAY optional. Every row must trace to a plan row
and at least one task (P8).

| id | requirement | from |
|---|---|---|
| FR-1 | The system shall ... | US-1 |

## Non-functional requirements

Only the ones that will actually be measured. An unchecked NFR is decoration.

| id | requirement | how it is measured |
|---|---|---|
| NFR-1 | Performance: ... | timed test with a fixture |
| NFR-2 | Security: ... | test, or an explicit review criterion |
| NFR-3 | Accessibility: ... | e.g. readable without colour, keyboard-only path, contrast |

Accessibility rows are `n/a` for a repository with no user interface, with that
one line saying so.

## Edge cases and error states

| situation | expected behaviour | observable how |
|---|---|---|
| upstream 429 / 500 | ... | log line + run record |
| valid but empty result | ... | |
| record lacks the filtered field | ... | |
| data is stale | ... | |
| input file missing or unreadable | ... | exit code + stderr |

"Nothing happens" is acceptable only when stated and justified here (P13).

## Out of scope

What this feature deliberately does not do, so review does not have to guess.

## Open questions

- [NEEDS CLARIFICATION] <question> — who can answer it, and what changes
  depending on the answer.

The agent stops and asks about each of these rather than filling the gap (P1).
