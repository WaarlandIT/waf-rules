# Plan: WAF rule agent (001-rule-agent)

Spec: `.specs/features/001-rule-agent/spec.md` (goedgekeurd).
Soortgelijke opzet als `cve-agent`: stdlib-only Python-service, repo = state,
fixtures voor alle externe bronnen, `scripts/check.sh` als gate.

## Technical approach and rationale

De agent is een kleine Python-service met dezelfde lagen als cve-agent
(entry point -> logica -> I/O), stdlib-only (P20):

- CLI: `python -m agent run [--window-hours N] [--max-rules N] [--dry-run]` en
  `python -m agent validate` (de validator over de working tree). `run` doet
  alles in één keer; de scheduler is cron (geen eigen klok in de agent).
- NVD-collector: één paginaverzoek per run op de CVE API (API 2.0) met
  `lastModStartDate`/`lastModEndDate` (FR-2, NFR-4), met API-key uit de
  omgeving; 429/5xx vangen we af (P13). Optioneel: de NVD JSON 2.0 feed als
  fallback, niet in v1.
- Beoordeling (FR-4) gebeurt deterministisch vóór het model: een CVE is
  *in aanmerking* als de CWE een web-CWE is (79/89/94/78/22/918/…) én er
  minstens één referentie of description een Confluence/advisory/PoC noemt.
  De web-CWE-lijst en de referentie-heuristiek staan in één module met een
  vaste, leesbare tabel. Dit is een filter, niet de eindbeslissing: het model
  krijgt de CVE en de referenties en kan "geen rule" teruggeven.
- Model: één call per CVE via een OpenAI-compatibel `/v1/chat/completions`
  endpoint (Hermes-model), gevraagd om JSON met `secrule`, `test_payload`,
  `test_expected_status`, `benign_request`, `rationale`. Onbereikbaar of
  onparsebaar = CVE mislukt, niet publiceren (FR-5, NFR-1).
- Contract (FR-6): per CVE `rules/CVE-YYYY-NNNN.conf` en
  `tests/CVE-YYYY-NNNN.json`; overgeslagen CVE's in `skipped/<CVE>.json`.
  De marker is een bestand in de repo (FR-3, repo = state).
- Validator (FR-7, FR-8): `agent/validate.py` controleert per gevonden `.conf`:
  bestand bestaat, begint met `SecRule`, heeft een `id:` en `msg:` in de action,
  en er is een testcase met minstens één payload en een verwachte status (403
  of 200). Syntaxis-check is een echte ModSecurity-check: de validator roept de
  `modsec-nginx`-image aan via `docker run --rm modsecurity-nginx
  nginx -t` niet in de unit-tests (die draaien zonder docker); in de agent-run
  is een `docker`-check optioneel (config `VALIDATE_WITH_MODSEC=1`) en in CI
  draait hij in de job met de image. Fout = niet pushen (FR-7).
- False-positive-guard (FR-12): de validator weigert een rule die het ruwe
  `REQUEST_HEADERS` scant met een quote/bracket-ladderpatroon (`\x22.*\x22.*\x22`,
  `.*\x22`, `<.*>`): dat matcht elke browser-header (sec-ch-ua) en blokkeert de
  hele site met 403. Scope de rule op de kwetsbare parameter (ARGS) of op een
  benoemde header (`REQUEST_HEADERS:X-...`).
- False-positive-guard (FR-13): de validator weigert een kale quote/backtick-
  klasse op de ruwe URI (matcht elke quoted querywaarde of JSON-body) en een
  extensie-deny-lijst op content-types (`\.(xml|json)$` blokkeert sitemaps,
  feeds en docs; ook de niet-vastleggende vorm `\.(?:svg|xml)$` telt).
  Blokkeren van executables/backups blijft toegestaan.
- Runtime-gate (FR-14): de validator compileert elk `@rx` en weigert een rule
  die op een vaste set gewone verzoekwaarden matcht (sitemap, robots.txt,
  pagina, quoted query, query met apostrof als `O'Reilly`, JSON-veld met
  quotes, browser user-agent, sec-ch-ua) voor een variabele die de rule
  target. Dit is de gate die de 403-epidemie had voorkomen.
- Publicatie (FR-9): `git add`, `git commit` met één commit per run,
  `git push origin main` via de HTTPS-token uit de omgeving. Geen commit als
  er geen geldige rule is.
- Overgeslagen CVE's (FR-4): ook als marker vastgelegd (`skipped/<CVE>.json`
  met reden), zodat een volgende run ze niet opnieuw beoordeelt (FR-3).
- Rapport (FR-11): één regel op stderr met stabiele sleutels
  `run: seen=N skipped=N written=N failed=N` en exit non-zero bij `failed>0`.

Bovengrens: `--max-rules` defaults 25 per run (spec is aangepast, zie hieronder);
de rest blijft onverwerkt voor de volgende cyclus.

## Architecture and affected components

| module / file | change | why |
|---|---|---|
| `agent/__main__.py` | CLI entry point | P3: entry -> logic -> I/O |
| `agent/cli.py` | argumenten, run-loop, exitcodes | FR-1, FR-11 |
| `agent/nvd.py` | NVD API 2.0 query + foutafhandeling | FR-2, NFR-4 |
| `agent/filter.py` | web-CWE tabel + referentie-heuristiek | FR-4 |
| `agent/llm.py` | OpenAI-compatibele call, JSON-parse | FR-5, NFR-1 |
| `agent/contract.py` | schrijven/lezen van `.conf`, testcase, skipped-marker | FR-6, FR-3 |
| `agent/validate.py` | deterministische validator | FR-7, FR-8, NFR-5 |
| `agent/publish.py` | git add/commit/push | FR-9, FR-10 |
| `agent/config.py` | env-config, fout bij ongeldige waarden | P13, NFR-2 |
| `scripts/check.sh` | spec check + validator + tests | P9 |
| `scripts/check_specs.py` | bestaand, ongewijzigd | — |
| `.gitlab-ci.yml` | jobs: spec check, tests, validator | FR-8 |
| `.env.example` | `NVD_API_KEY`, `LLM_URL`, `LLM_MODEL`, `LLM_API_KEY`, `REPO_URL`, `REPO_TOKEN`, `INTERVAL_HOURS`, `VALIDATE_WITH_MODSEC` | P17 |
| `tests/` | fixtures + unit/integration tests per module | P7, P11 |

Dependency direction: entry (`__main__` -> `cli`) -> logic (`filter`, `contract`,
`validate`, `publish`) -> I/O (`nvd`, `llm`, git via subprocess). Geen module
importeert `cli`; `check_specs.py` wordt nergens geïmporteerd (P3, P4: geen
losse bestanden in de root behalve projectbestanden).

## Data model changes

Geen database. De repo is de state (zoals cve-agent).

```
rules/CVE-YYYY-NNNN.conf         # ModSecurity rule, SecRuleEngine-compatible
tests/CVE-YYYY-NNNN.json         # {cve, payload, expected_status, benign_request, rationale}
skipped/CVE-YYYY-NNNN.json       # {cve, reason, source_url, assessed_at}
```

`skipped/` is nieuw; bestaande `.conf`/testcase-bestanden blijven staan (geen
migratie nodig). Een CVE die al in `rules/` of `skipped/` staat, wordt
overgeslagen (FR-3).

## API / interface contracts

```
CLI:  python -m agent run [--window-hours N] [--max-rules N] [--dry-run]
  exit 0 -> run geslaagd (ook met 0 nieuwe CVE's); stderr eindigt met
            "run: seen=N skipped=N written=N failed=N"
  exit 1 -> ten minste een fout (NVD, model, validatie, push, config)
  stderr: "run: ..." / "error: <wat er misging, met waarde>

CLI:  python -m agent validate [--path DIR]
  exit 0 -> elke rules/*.conf heeft een geldige testcase (contract + syntaxis)
  exit 1 -> ten minste een afgekeurde rule; stderr noemt bestand + reden

library: filter.assess_web_exploitable(cve: dict) -> Decision
  Decision.eligible: bool
  Decision.reason: str            # "web-cwe" | "no-web-cwe" | "no-known-workaround"
  raises nothing; een ontbrekend veld in de CVE is reden "missing-field"

library: validate.validate_tree(root: Path, modsec_check: Callable | None = None) -> list[str]
  retireert een lijst foutmeldingen; leeg = geldig
```

Bestaande callers: geen (nieuw project). De WAF-spec consumoert alleen het
contract hierboven, niet deze API.

## Constitution check

Fill in while planning (P18).

| principle | verdict | note |
|---|---|---|
| P1 spec is the source of truth | pass | spec eerst geamendeerd voor FR-4/FR-3 markers; code volgt hierna |
| P2 WHAT/HOW separated | pass | plan noemt modules/bestanden; spec geen |
| P3 dependencies point one way | pass | entry -> logic -> I/O; `scripts/check_imports.py` niet aanwezig in template, review check |
| P4 root closed | pass | code in `agent/` en `tests/`; alleen CI/env/README in root |
| P5 one canonical description | pass | FR's worden geciteerd, niet herhaald |
| P6 tests before code | pass | tasks: test-taak boven implementatie |
| P7 tests isolated | pass | fixtures voor NVD/model/git; geen netwerk |
| P8 traceability bidirectional | pass | elke FR/NFR in testing strategy + tasks |
| P9 documents tested | pass | `scripts/check_specs.py` + tests in CI |
| P10 every principle has a check | pass | constitutie ongewijzigd |
| P11 test types | pass | unit + integratie (subprocess git, HTTP via fixture) |
| P12 coverage = deletion test | pass | per FR een assert; review vraag |
| P13 no silent failure | pass | elke fout -> non-zero + stderr; edge cases in spec |
| P14 error messages for the actor | pass | fout noemt CVE/bestand + reden |
| P15 names say what | pass | namen beschrijvend |
| P16 output structured | pass | `run: seen=… skipped=…` op stderr; data op stdout |
| P17 secrets never in tree | pass | `.env.example` dummy; `.env` ignored |
| P18 exceptions argued before | pass | hier ingevuld |
| P19 small fixes skip ceremony not record | pass | commits met `001-rule-agent` |
| P20 stdlib first | pass | alleen stdlib; `docker` is optioneel, geen Python-dep |
| P21 no speculative abstraction | pass | geen plugins/services; één filtertabel |
| P22 delete before add | pass | n.v.t. — nieuw project |
| P23 licence AGPL-3.0 | pass | template-LICENSE ongewijzigd |

## Risks and alternatives considered

| risk / alternative | impact | mitigation / why rejected |
|---|---|---|
| Model schrijft een rule die syntactisch klopt maar de payload niet matcht | verkeerde 403-voorwaarde of dode rule | validator + testcase (payload moet 403 geven in de modsec-check; in CI met image) |
| CVE-volume per 6 uur te groot | run duurt uren / rate limit NVD | `--max-rules 25` per run; NVD API-key (50/s) (FR-4) |
| NVD API 2.0 rate limit zonder key | 5 requests/30s, trage run | key aanbevolen; fout -> zichtbaar (P13) |
| Alternatief: deterministische regel-generator zonder LLM (sjablonen per CWE) | geen model-kosten, maar dekt alleen sjabloon-CVE's | afgewezen: Ron koos LLM + deterministische validator (interview) |
| Alternatief: MR per run i.p.v. direct op main | reviewbaar, maar vertraagt de WAF-bron | afgewezen: direct op main, validator is de poort (interview) |
| Alternatief: eigen scheduler in de agent | extra mechanisme | afgewezen: cron, zoals cve-agent (P22) |
| Alternatief: database voor state | extra dienst | afgewezen: repo = state (zoals cve-agent) |
| `docker` in de validator | traag in CI / niet in unit-tests | optioneel via env; unit-tests gebruiken een injecteerbare check-functie |

## Testing strategy

| req | type | test file | what it proves |
|---|---|---|---|
| FR-1 | integration | `tests/test_cli.py` | run start, exit 0, telling op stderr; cron-config bestaat (README) |
| FR-2 | integration | `tests/test_nvd.py` | fixture-NVD-antwoord -> juiste query-parameters en window |
| FR-3 | integration | `tests/test_publish.py` | bestaande CVE in rules/ of skipped/ -> geen wijziging, telling |
| FR-4 | unit | `tests/test_filter.py` | web-CWE + workaround -> eligible; anders overslaan |
| FR-5 | integration | `tests/test_llm.py` | fixture-endpoint -> JSON parse; onbereikbaar -> fout |
| FR-6 | unit | `tests/test_contract.py` | schrijft .conf + testcase met payload en 403/200 |
| FR-7 | unit + integration | `tests/test_validate.py` | kapotte rule -> fout, geen push; geldige -> leeg |
| FR-8 | integration | `tests/test_validate_cli.py` | `validate` exit 1 op seeded breuk, 0 op schoon |
| FR-9 | integration | `tests/test_publish.py` | één commit voor N rules; 0 rules -> geen commit |
| FR-10 | review | — | geen GitHub-push in de code (grep); aparte stap |
| FR-11 | integration | `tests/test_cli.py` | fout -> exit 1 + `failed=N`; succes -> exit 0 |
| FR-12 | unit | `tests/test_validate.py` | raw `REQUEST_HEADERS` met quote/bracket-ladder -> fout; benoemde header (REQUEST_HEADERS:X-) -> toegestaan |
| FR-13 | unit | `tests/test_validate.py` | kale quote-klasse of content-extensie-deny-lijst (ook `\\.(?:...)`) op de raw URI -> fout; .exe/.sh/.bak-lijst -> toegestaan |
| FR-14 | unit | `tests/test_validate.py` | rule die matcht op gewone traffic (quote in URI, browser-UA, `O'Reilly`, JSON-veld met quotes) -> fout |
| NFR-1 | integration | `tests/test_nvd.py`, `tests/test_llm.py` | fout -> non-zero + melding |
| NFR-2 | review | — | `grep` op secrets in CI; `.env` ignored |
| NFR-3 | integration | `./scripts/check.sh` | twee keer groen zonder netwerk |
| NFR-4 | unit | `tests/test_nvd.py` | één query per window |
| NFR-5 | unit | `tests/test_validate.py` | zelfde invoer -> zelfde fout/uitkomst |
| NFR-6 | n/a | — | geen UI |

## Rollout

- Eerste run lokaal tegen een wegwerp-repo (`--dry-run` + fixture NVD),
  daarna één echte run met `LLM_URL` naar het Hermes-endpoint.
- Cron elke 6 uur (`INTERVAL_HOURS=6`) op hermes-test, zoals cve-agent.
- Direct na deploy: `python -m agent run --dry-run` en `python -m agent validate`;
  daarna de eerste echte run controleren op `run: …`-regel en `git log` van de
  bron-repo.
- GitHub-mirror is een latere, aparte stap (FR-10).
