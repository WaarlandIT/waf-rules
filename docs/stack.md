# Wiring your stack into the same two gates

Every project built from this template keeps two gates: the **spec check** (does
not change — it is stack-agnostic) and the **test suite** (extraordinarily
stack-specific). Only the second job needs editing.

`.gitlab-ci.yml` ships with `spec-check` live and a commented `test` job for
Python. Pick your row below, paste the job in, delete the others.

## Python (no framework beyond stdlib)

```yaml
test:
  stage: test
  image: python:3.12-slim
  script:
    - python3 -m unittest discover -s tests -v
```

## Python + pytest

```yaml
test:
  stage: test
  image: python:3.12-slim
  script:
    - pip install --no-cache-dir -r requirements.txt
    - python3 -m pytest -q
```

The constitution's "tests before code" (P4) does not depend on the runner. Do
not introduce pytest into a repo whose existing tests are standalone scripts
just to satisfy this template — that reformats the repo as a side effect of
adopting a process, which is exactly what P12 forbids.

## Node / TypeScript

```yaml
test:
  stage: test
  image: node:22-slim
  script:
    - npm ci
    - npm test
```

Cache `node_modules/` with `cache: { key: { files: [package-lock.json] }, paths: [node_modules/] }`
once the suite gets slow.

## Go

```yaml
test:
  stage: test
  image: golang:1.23
  script:
    - go vet ./...
    - go test ./...
```

The spec check still runs in the `python:3.12-slim` job — `check_specs.py` reads
markdown, not Go.

## Anything else (Makefile convention)

```yaml
test:
  stage: test
  image: <your image>
  script:
    - make test
```

`make test` is the contract. Keep the target name, swap the implementation.

## Making both gates required

In GitLab: **Settings -> Merge requests -> Merge checks -> Pipelines must
succeed**, and protect `main` (Settings -> Repository -> Protected branches ->
Allowed to merge: Maintainers). A gate that can be merged past is decoration
(P7).

## Keeping the suite runnable offline

P5 asks that the suite pass twice in a row with the network down. Before adding
the job, run it locally with the network off once. Anything that fails is a
test that depends on live state — replace it with a fixture now, while the
project is new and it costs nothing.
