# Tasks: 001-rule-agent

Executable breakdown. Test task above the implementation it verifies (P6).
Tick `[x]` only when the test ran and passed.

## Tasks

### Setup

- [ ] T001 Create `agent/__init__.py`, `agent/config.py` (env read, refuse on bad value) with `tests/test_config.py` green (P17, P13)
- [ ] T002 Create `tests/fixtures/nvd/` (één CVE-API-pagina, één leeg venster, één 429) en `tests/fixtures/llm/` (geldig rule-antwoord, onparsebaar antwoord) (P7)

### Tests first

- [ ] T003 Write `tests/test_filter.py` covering FR-4: web-CWE + workaround -> eligible, niet-web-CWE -> overgeslagen, geen workaround -> overgeslagen (FR-4)
- [ ] T004 Write `tests/test_nvd.py` covering FR-2, NFR-4: fixture -> juiste query-window, één verzoek per run; 429/5xx -> fout (FR-2, NFR-4)
- [ ] T005 [P] Write `tests/test_llm.py` covering FR-5, NFR-1: geldig antwoord parst; onbereikbaar/onparsebaar -> fout (FR-5, NFR-1)
- [ ] T006 [P] Write `tests/test_contract.py` covering FR-6, FR-3: schrijft `rules/*.conf` + `tests/*.json` + `skipped/*.json`; bestaande CVE -> geen wijziging (FR-6, FR-3)
- [ ] T007 [P] Write `tests/test_validate.py` covering FR-7, NFR-5: kapotte rule -> fout; schone tree -> leeg; zelfde invoer -> zelfde uitkomst (FR-7, NFR-5)
- [ ] T008 [P] Write `tests/test_validate_cli.py` covering FR-8: `validate` exit 1 op seeded breuk, 0 op schoon (FR-8)
- [ ] T009 [P] Write `tests/test_publish.py` covering FR-9, FR-10: N rules -> één commit; 0 rules -> geen commit; geen github-push in de code (FR-9, FR-10)
- [ ] T010 [P] Write `tests/test_cli.py` covering FR-1, FR-11: run -> einde met `run: seen=… skipped=… written=… failed=…` en exit 0/1 (FR-1, FR-11)
- [ ] T011 [P] Write `tests/test_secrets.py` covering NFR-2: geen secret in tracked files, `.env` ignored (NFR-2)

### Implementation

- [ ] T012 Implement `agent/filter.py` until T003 passes (FR-4)
- [ ] T013 Implement `agent/nvd.py` until T004 passes (FR-2, NFR-4)
- [ ] T014 [P] Implement `agent/llm.py` until T005 passes (FR-5, NFR-1)
- [ ] T015 [P] Implement `agent/contract.py` until T006 passes (FR-6, FR-3)
- [ ] T016 [P] Implement `agent/validate.py` + `python -m agent validate` until T007/T008 pass (FR-7, FR-8, NFR-5)
- [ ] T017 [P] Implement `agent/publish.py` until T009 passes (FR-9, FR-10)
- [ ] T018 Implement `agent/cli.py` + `agent/__main__.py` until T010 passes (FR-1, FR-11)
- [ ] T019 [P] Add `.env.example` (dummy) en `scripts/check.sh` (spec check + tests + validate) until T011 passes (NFR-2, P9)

### Verification

- [ ] T020 Run the full suite — every file passes, including the new ones
- [ ] T021 Run `./scripts/check.sh` twice with the network down (NFR-3, P7)
- [ ] T022 Confirm each acceptance criterion in spec.md has a passing test (P12, NFR-6 n/a — geen UI)
- [ ] T023 Update README (how to run, cron, contract) en de release-note regel

## Done checklist

- [ ] No `[NEEDS CLARIFICATION]` left in `spec.md`
- [ ] Every `FR-n` / `NFR-n` traces to a plan row and a task (P8)
- [ ] Constitution check in `plan.md` still holds (P18)
- [ ] Spec, plan and code agree — if the spec was wrong, it was corrected first (P1)
- [ ] Committed with the feature id, e.g. `feat(001-rule-agent): ...`
