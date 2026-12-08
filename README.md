# Sammati

Sammati keeps a tamper-evident record of who consented to what, knows where each person's data lives, finds personal data
nobody wrote down, and carries out erasure across every store, with a signed receipt for each step. It is built for the
technical side of India's Digital Personal Data Protection Act, 2023 and the DPDP Rules, 2025.

The name is Sanskrit for consent and agreement.

> **Not legal advice.** Sammati implements technical measures. It does not make an organisation compliant, and the legal
> reference data in `src/sammati/legal.py` is summarised from secondary sources as of December 2026. Have counsel check it
> against the Gazette text before relying on any of it. See `docs/DPDP_MAPPING.md` and `docs/LIMITATIONS.md`.

Python 3.11 or newer, standard library only. No runtime dependencies. Every example and number here comes from invented
data: a synthetic online shop whose customers, phone numbers, Aadhaar-shaped and PAN-shaped values are generated.

## What it does

| Piece | What it gives you |
|---|---|
| **Purpose registry** | Each reason you use personal data, written once, versioned and linted (specific, not bundled, basis named, children's rules stated). |
| **Consent ledger** | Append-only, hash-chained record of every grant and withdrawal, with the evidence of how consent was given. Child and guardian rules enforced when the consent is recorded. |
| **Gate** | One call, `gate.check(person, purpose, fields, actor)`, that says yes or no and logs the answer in a second tamper-evident chain. |
| **Inventory** | Which stores (SQLite, JSONL, CSV, third-party processors) hold which fields for which purposes. |
| **Erasure engine** | One rule decides what to erase and what to keep, per field and person. Resumable jobs, retries with backoff, per-step verification, a hash-chained receipt for each step, and a signed certificate that names no identifiers. |
| **Retention sweeper** | Finds people whose data outlived its purpose, sends the advance notice, then erases. |
| **Backup guard** | After a backup restore, replays recorded erasures so erased people do not come back, while keeping anyone who signed up again afterwards. |
| **Discovery** | Scans files and databases for Aadhaar (Verhoeff checksum), PAN, UPI addresses, mobile numbers and email, and reports what the inventory does not declare. Shows masked samples only. |
| **Rights, breach, webhook** | Data Principal request tracker with deadlines; breach register with the 72-hour Board clock; signed Consent Manager webhook with replay protection. |
| **API and CLI** | A small JSON HTTP server and a command line over all of it. |

## Try it in two minutes

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"          # the runtime needs nothing; dev adds pytest, ruff, mypy

sammati demo                     # builds a synthetic shop and walks through discovery, withdrawal, erasure, tampering
sammati eval                     # the synthetic evaluation (a few seconds)
pytest -q -W error               # 168 tests
```

`docs/sample-output/` holds what these print, plus a signed erasure certificate, a posture report and a discovery report.

## Use it on your own system

```bash
sammati init ./work              # keys (mode 0600), starter registry and inventory
$EDITOR ./work/registry.toml ./work/inventory.toml     # see examples/ for a full shop
sammati check ./work             # lint both files; exit 1 on errors

sammati consent grant ./work --id email=asha@example.com --purpose newsletter \
        --channel web --evidence method=checkbox --evidence notice_id=nl-v1
sammati consent withdraw ./work --id email=asha@example.com --purpose newsletter --channel web
sammati erase ./work --id email=asha@example.com --id user_id=u_1 --certificate
sammati discover /var/app/data --workdir ./work --fail-on-shadow       # exit 1 if undeclared personal data is found
sammati sweep ./work --dry-run   # who is past retention, without creating anything
sammati ledger verify ./work     # exit 1 if any chain is broken
sammati report ./work            # one-page posture report
sammati serve ./work             # JSON API on 127.0.0.1:8480; tokens are in ./work/keys
```

From Python, `examples/integrate.py` shows the calls a product backend makes. `examples/consent-manager-sender.py` signs and
sends a webhook event.

Exit codes: `0` fine, `1` something needs attention (a chain fails to verify, lint errors, shadow data with
`--fail-on-shadow`), `2` bad usage or configuration.

### Pass every identifier you know

A person is found through any identifier you registered for them (email, user id, phone). Erasure then looks in each store
by whichever identifier that store is keyed on, and Sammati stores only keyed hashes of identifiers, so it cannot recover a
value you did not supply. If you give an email but an analytics file is keyed by user id, that step is reported as
"skipped: no identifier supplied", the job ends `incomplete`, and the certificate lists it under `not_erased`. It never
claims success it could not verify.

## The erasure rule

For each field and person, Sammati collects the purposes that still justify holding it:

- a **consent** purpose counts only if the ledger says consent is currently granted (and never when the person asked for erasure);
- a **legal obligation** always counts, for its retention period;
- a **legitimate use** counts until its retention ends (and not when the person asked for erasure).

The hold period is the longest retention among those purposes, indefinite if one has none, and zero if none counts. Rows
older than the hold are erased; newer rows are kept and listed with the reason. See `docs/ARCHITECTURE.md`.

## Layout

```
src/sammati/     engine (about 5,000 lines): ledger, gate, erasure, connectors, discovery, API, CLI
tests/           168 tests: unit, property, fault injection, concurrency (threads and processes), API, fuzz
scripts/bench.py rough timings on synthetic data
examples/        registry, inventory and config for the demo shop; integration and webhook scripts
docs/            architecture, DPDP mapping, threat model, evaluation, limitations, synopsis, report outline, viva Q&A
docs/sample-output/  console output, JSON reports, a signed certificate
```

## Checks that run in CI

`ruff`, `mypy`, `pytest -W error` on Python 3.11, 3.12 and 3.13, `sammati eval`, `sammati demo`, and an install with no dev
extras. The synthetic evaluation fails the build if erasure leaves data behind, touches another person's rows, or if an
edit to the ledger goes undetected when an external anchor is held.

## What it does not do

Read `docs/LIMITATIONS.md` before using it for anything real. The short version: it does not give legal advice, it cannot
erase from systems it has no connector for, file stores are rewritten whole on each erasure so they suit small and medium
files, the consent-manager webhook format is this project's own design, Aadhaar-shaped numbers that happen to pass the
checksum are indistinguishable from real ones by structure, and the tamper-evidence only protects against edits you can
detect with an anchor you keep somewhere the attacker cannot write.

## Licence

MIT. See `LICENSE`.
