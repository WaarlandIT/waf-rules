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
| `.specs/features/001-rule-agent/` | spec, plan and tasks of the agent |
| `AGENTS.md` | the short imperative rules an AI agent loads first |
| `agent/` | the service: `cli` (entry), `nvd`, `filter`, `llm`, `contract`, `validate`, `publish`, `config` |
| `tests/` | fixtures + the isolated suite (no network) |
| `scripts/check_specs.py` | verifies structure, template idioms and FR traceability; no dependencies |
| `scripts/check.sh` | all gates: spec check, tests, validator, commit hygiene |
| `.gitlab-ci.yml` | spec check, tests and the rule validator |
| `.env.example` | the keys to copy into a git-ignored `.env` |

## How a run works

1. **Collect** — one NVD API 2.0 query for the window since the last run
   (`WINDOW_HOURS`, default 6). A CVE already in `rules/` or `skipped/` is
   skipped: the repo is the state, there is no database.
2. **Filter** — a CVE is only a candidate when its CWE is a web CWE and its
   references/advisory mention a known workaround, exploit or PoC. The rest is
   recorded in `skipped/<CVE>.json` with the reason.
3. **Compose** — the model (OpenAI-compatible `/chat/completions`) writes a
   `SecRule` line and a testcase: block payload with expected 403, benign
   value with expected 200.
4. **Validate** — deterministic: contract (SecRule, id, msg, status, matching
   testcase), the syntax and scope checks (FR-12/FR-13: no raw
   `REQUEST_HEADERS` or raw-URI quote/extension-deny patterns), and the
   runtime gate (FR-14): every `@rx` is compiled and must not match ordinary
   traffic — sitemap.xml, robots.txt, a plain page, a quoted query, a JSON
   field, a browser user-agent or the sec-ch-ua header. With
   `VALIDATE_WITH_MODSEC=1` also `nginx -t` in the modsec image. A failure
   means no publish and a non-zero exit.

   **A rule may never 403 a normal visitor.** That is the boundary between a
   WAF rule and an outage: the 2025-13793 and CVE-2018-8415 rules scanned raw
   headers/URI with quote ladders and extension deny-lists and turned every
   page into 403 until FR-12..FR-14 were added.
5. **Publish** — one commit on `main` of the rules repo, pushed to `origin`.
   The GitHub mirror is a separate step, not part of this agent.
6. **Report** — one line on stderr: `run: seen=N skipped=N written=N failed=N`.

```
python -m agent run [--window-hours N] [--max-rules N] [--dry-run]
python -m agent validate [--path DIR]
```

## Getting started

Copy `.env.example` to `.env`, set `LLM_URL`/`LLM_MODEL` and `REPO_PATH`,
then run `python -m agent run --dry-run` before the first real run.

A cron entry (every `INTERVAL_HOURS`, default 6) is the trigger; one run is
one commit. Nothing is written when `--dry-run` is set.

## Release note

Each feature lands under its id in the commit subject, e.g.
`feat(001-rule-agent): ...` (P19), and the rules commit itself is
`feat(001-rule-agent): run rules CVE-..., ...`.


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
