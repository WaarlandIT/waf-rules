# Feature: WAF rule agent — van NVD-CVE naar een gevalideerde ModSecurity-rule

Status: **goedgekeurd** (requirements-interview rondes 1-2 + akkoord na de
twee open punten: overgeslagen-marker in `skipped/`, bovengrens 25 rules per
run).

## Summary

Een periodiek draaiende agent die nieuwe CVE's uit NVD ophaalt, beoordeelt of
een CVE via webverkeer te misbruiken is en of een bekende workaround/signature
bestaat, en per zulke CVE een ModSecurity-rule plus een testcase laat schrijven
door het Hermes-model. Een deterministische validator in de agent-run en in CI
keurt het resultaat goed of af; alleen een goedgekeurde rule landt op `main`
van de bron-repo. Doel: de WAF (apart project `hermes/modsec-waf`) krijgt een
stroom gevalideerde rules zonder handwerk.

## Problem statement

De WAF-spec (`hermes/modsec-waf`, eigen FR-nummering) gaat ervan uit dat er een aparte
agent is die per CVE een `.conf` met testcase produceert in
`github.com/WaarlandIT/waf-rules`, maar die agent bestaat nog niet. Zonder de
agent is de rules-repo leeg en is de WAF afhankelijk van handwerk per CVE.

## Users / personas affected

| persona | what they do with this | how they are affected |
|---|---|---|
| Ron (beheerder) | laat de agent op een schedule draaien, accordeert de spec en de eerste run | krijgt een rules-bron zonder per-CVE handwerk |
| WAF (consumer) | leest de rules-repo zodra die gepubliceerd is | krijgt alleen door de validator goedgekeurde rules |
| Site-eigenaar / derde | schakelt de WAF voor een site | wordt beschermd tegen bekende web-CVE's |

## User stories

### US-1: Periodiek nieuwe CVE's van NVD ophalen

Als beheerder wil ik dat de agent op een vast interval NVD doorloopt sinds de
vorige run, zodat nieuwe CVE's zonder handwerk worden beoordeeld.

- **WHEN** een run start **THE SYSTEM SHALL** NVD doorlopen voor het venster
  sinds de laatste geslaagde run (standaard de afgelopen 6 uur) en elk gevonden
  CVE beoordelen.
- **WHEN** een CVE al eerder is verwerkt in de bron-repo **THE SYSTEM SHALL**
  die CVE overslaan zonder de repo te wijzigen.
- **IF** de NVD-bron onbereikbaar is of een HTTP-fout geeft **THEN THE SYSTEM
  SHALL** de run als mislukt rapporteren met de fout, zonder een lege run te
  claimen, en bij de volgende cyclus herproberen.

### US-2: Alleen web-misbruikbare CVE's met bekende werkwijze worden rule

Als WAF-consument wil ik alleen rules ontvangen voor CVE's die via het web te
misbruiken zijn en waarvoor een bekende workaround/signature bestaat, zodat de
rules-repo geen ruis bevat.

- **WHEN** een CVE niet via webverkeer te misbruiken is **THE SYSTEM SHALL**
  er geen rule voor schrijven en de CVE als overgeslagen vastleggen.
- **WHEN** een CVE wel web-misbruikbaar is maar er geen bekende
  workaround/signature/PoC in de bronnen staat **THE SYSTEM SHALL** er geen
  rule voor schrijven en de CVE als overgeslagen vastleggen.
- **WHEN** een CVE wel web-misbruikbaar is én een bekende werkwijze heeft
  **THE SYSTEM SHALL** een rule voorstellen die de payload/match afdekt.

### US-3: Het model schrijft de rule en de testcase

Als beheerder wil ik dat het Hermes-model per CVE een ModSecurity-rule plus een
testcase schrijft, zodat de rule niet op mijn handwerk wacht.

- **WHEN** een CVE in aanmerking komt **THE SYSTEM SHALL** het model bevragen
  met de CVE-beschrijving, de bekende payload(s) en de referenties, en het
  antwoord opnemen als de voorgestelde rule en testcase.
- **IF** het model onbereikbaar is of een antwoord geeft dat niet aan het
  contract voldoet **THEN THE SYSTEM SHALL** de CVE niet publiceren, als
  mislukt rapporteren, en bij een volgende run opnieuw proberen.

### US-4: Het contract per CVE

Als beheerder wil ik een vaste vorm per CVE zodat de WAF en de validator die
kunnen controleren.

- **WHEN** de agent een CVE publiceert **THE SYSTEM SHALL** een `.conf`-bestand
  in `rules/` afleveren en een testcase-bestand met minstens één payload en de
  verwachte uitkomst (403 voor een blokkerende payload, 200 voor legitiem
  verkeer).

### US-5: Deterministische validatie is de poort

Als beheerder wil ik dat een kapotte rule nooit gepubliceerd wordt, zodat de
WAF niet stukgaat door een fout van de agent.

- **WHEN** de agent een rule aanbiedt **THE SYSTEM SHALL** die valideren op
  contract en ModSecurity-syntaxis en pas na een geslaagde validatie op `main`
  van de bron-repo committen.
- **IF** de validatie faalt **THEN THE SYSTEM SHALL** niet pushen, de run als
  mislukt rapporteren en de fout noemen.
- **WHEN** de CI-pipeline van de bron-repo draait **THE SYSTEM SHALL** dezelfde
  validatie uitvoeren en falen bij een ongeldige rule.

### US-6: Publicatie op de bron-repo

Als beheerder wil ik rules direct op `main` van de bron-repo (GitLab
`hermes/waf-rules`), zodat de mirror-stap naar publieke GitHub ze kan oppakken.

- **WHEN** een run één of meer geldige rules oplevert **THE SYSTEM SHALL** deze
  in één commit op `main` van de bron-repo committen.
- **WHEN** een run geen geldige rule oplevert **THE SYSTEM SHALL** geen commit
  maken en de run met tellingen (gezien/overgeslagen/geschreven/mislukt)
  rapporteren.

## Functional requirements

| id | requirement | from |
|---|---|---|
| FR-1 | De agent draait periodiek (cron/interval, standaard 6 uur) en is ook handmatig als eenmalige run te starten. | US-1 |
| FR-2 | Elke run bevraagt NVD voor het venster sinds de laatste geslaagde run (standaard de afgelopen 6 uur). | US-1 |
| FR-3 | De bron-repo is de state: een CVE die al als verwerkt (rule of overgeslagen) is vastgelegd, wordt overgeslagen zonder wijziging. | US-1 |
| FR-4 | Een CVE wordt alleen rule als hij web-misbruikbaar is én de bronnen een bekende workaround/signature/PoC noemen; anders wordt hij als overgeslagen vastgelegd. Per run worden maximaal 25 rules geschreven; de rest wacht op de volgende cyclus. | US-2 |
| FR-5 | Het model (Hermes, OpenAI-compatibel endpoint) schrijft per in aanmerking komende CVE de rule en de testcase. | US-3 |
| FR-6 | Per CVE levert de agent op: een `.conf` in `rules/` en een testcase met minstens één payload en de verwachte 403/200. | US-4 |
| FR-7 | De agent voert een deterministische validatie (contract + ModSecurity-syntaxis + aanwezigheid testcase) uit vóór publicatie; falen = niet pushen + run mislukt. | US-5 |
| FR-8 | De CI-pipeline van de bron-repo draait dezelfde validator en faalt op een ongeldige rule. | US-5 |
| FR-9 | De agent committ alle geldige rules van een run in één commit op `main` van GitLab `hermes/waf-rules`; zonder geldige rule geen commit. | US-6 |
| FR-10 | De GitHub-spiegel (`github.com/WaarlandIT/waf-rules`) is een aparte stap, geen onderdeel van deze agent. | US-6 |
| FR-11 | Elke run rapporteert op één regel de tellingen (CVE's gezien, overgeslagen, geschreven, mislukt) en een non-zero exit bij falen (P13). | US-1, US-3 |
| FR-12 | De validator weigert een rule die ruwe `REQUEST_HEADERS` scant met een patroon dat ook op gewone browser-headers matcht (quotes/`<`/`>`-algemeenheden), zodat een rule nooit alle normale bezoekers met 403 blokkeert. | US-5 |
| FR-13 | De validator weigert een rule die op de ruwe URI een kale quote/backtick-klasse of een extensie-deny-lijst op content-types (html, php, xml, json, js, css, txt, svg, csv, yaml) matcht — ook in de niet-vastleggende vorm `\.(?:...)` — die blokkeert gewone URL's in plaats van een exploit. | US-5 |
| FR-14 | De validator compileert het `@rx` van elke rule en weigert de rule als die matcht op gewone verzoekwaarden (sitemap, robots.txt, een pagina, een query met apostrof zoals `O'Reilly`, een JSON-veld met quotes erin, browser user-agent en sec-ch-ua) voor een variabele die de rule target. | US-5 |

## Non-functional requirements

| id | requirement | how it is measured |
|---|---|---|
| NFR-1 | Model-fout of NVD-fout is nooit een stille lege success-run. | test met fixture-fout -> non-zero exit + melding |
| NFR-2 | Geen credentials in de tree; tokens en API-keys komen uit de omgeving. | `grep` in CI + review (P17) |
| NFR-3 | Tests draaien zonder netwerk (fixtures voor NVD, model en git). | `./scripts/check.sh` twee keer met netwerk uit (P7) |
| NFR-4 | Eén NVD-query per run-window, niet per CVE. | test op het aantal queries in een fixture-run |
| NFR-5 | De validator is deterministisch en heeft geen model nodig. | test: dezelfde invoer geeft dezelfde uitkomst |
| NFR-6 | Accessibility: n/a — geen user interface. | n/a |

## Edge cases and error states

| situation | expected behaviour | observable how |
|---|---|---|
| NVD onbereikbaar / 5xx / 429 | run mislukt, fout met statuscode, volgende cyclus herproben | exit non-zero + stderr |
| venster terug, nul nieuwe CVE's | run eindigt succesvol met telling 0, geen commit | run-regel op stderr |
| CVE niet web-misbruikbaar | overgeslagen, geen rule | marker in repo |
| CVE web-misbruikbaar zonder bekende workaround | overgeslagen, geen rule | marker in repo |
| model onbereikbaar | CVE niet gepubliceerd, run mislukt, melding | exit non-zero + stderr |
| model-antwoord buiten contract | CVE niet gepubliceerd, run mislukt, melding | exit non-zero + stderr |
| validate faalt op een rule | niet pushen, run mislukt, fout noemt CVE + reden | exit non-zero + stderr |
| CVE al eerder verwerkt | overslaan, geen wijziging | telling "overgeslagen" |
| repo niet schrijfbaar / push faalt | run mislukt, fout blijft zichtbaar, geen halve push | exit non-zero + stderr |

## Out of scope

- De WAF zelf (`hermes/modsec-waf`) en de modsecurity-nginx image.
- De publieke GitHub-mirror: aparte stap/cron, wel het contract gebruiken.
- Management-UI, database, web-endpoint.
- Detection-only rules of rules zonder bewezen werkwijze.
- Multi-tenant/meerdere organisaties.

## Open questions

Geen — alle vragen uit de interviewrondes zijn beantwoord.
