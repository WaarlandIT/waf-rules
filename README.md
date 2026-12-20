# Waf Rules

WAF ruleset agent: crawl CVE/advisory sources, compose and publish validated ModSecurity rules + tests. Built spec-first: every feature moves
**spec -> plan -> tasks -> code**, and a dependency-free script plus a CI job
keep the documents honest.

```
spec.md   WHAT   — problem, personas, user stories, EARS acceptance criteria, FR/NFR, edge cases
plan.md   HOW    — approach, contracts, constitution check, risks, rejected alternative, test map
tasks.md  ORDER  — test task above the code it verifies, requirement ids on every task
```

## What is in here

| path | what it is |
|---|---|
| `.specs/constitution.md` | 23 principles (P1–P23), each with a one-line rule, a why, and a **Checkable** criterion, plus a Definition of Done |
| `.specs/templates/` | the three document templates |
| `.specs/README.md` | the day-to-day workflow for humans |
| `AGENTS.md` | the short imperative rules an AI agent loads first |
| `scripts/check_specs.py` | verifies structure, template idioms and FR traceability; no dependencies |
| `.gitlab-ci.yml` | runs the spec check as a required job |
| `docs/stack.md` | how to wire your stack's test runner into the same CI pipeline |
| `.env.example` | the keys to copy into a git-ignored `.env` |

## Getting started

This project was bootstrapped from the SDD template. The requirements
interview fills `.specs/features/001-*/spec.md` before any code is written:
no plan, no implementation until that spec has no `[NEEDS CLARIFICATION]`.


## Why the check exists

A workflow nobody checks drifts exactly like a README does: templates get
renamed, a feature folder loses its plan, the constitution gains a principle no
plan references, and the "spec" becomes a folder of stale markdown nobody reads
before writing code. `scripts/check_specs.py` is what makes the workflow survive
contact with a busy week.

It does **not** test whether a feature is approved. Approval is a conversation,
not a file attribute — and a test for it only teaches an agent to fill in an
"approved: yes" line.

## Local check

```
./scripts/check.sh          # or: python3 scripts/check_specs.py
```

Exit 0 = consistent. Exit 1 prints every problem with its file and line of
context. No packages required beyond `python3`.

## Licence

AGPL-3.0 — see `LICENSE`. Every project bootstrapped from this template is
AGPL-3.0 from its first commit (P23), and the `LICENSE` file here is the
verbatim FSF text, ready to copy unchanged.

The network clause is the reason: a modified copy of this software served over
a network must offer its source to the people using it. Running it unmodified,
or modifying it for private use, carries no obligation.
