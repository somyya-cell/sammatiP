# DPDP mapping

> **Not legal advice.** This table says which part of Sammati is meant to support which provision of the Digital Personal
> Data Protection Act, 2023 and the DPDP Rules, 2025, as summarised from public secondary sources in December 2026. It was
> not checked against the Gazette text by a lawyer. Section and rule numbers, periods and commencement dates must be
> confirmed against the official texts before anyone relies on them. A tool cannot make an organisation compliant; most
> obligations are about decisions and processes, not software.

All numbers below live in `src/sammati/legal.py` and, where an organisation may reasonably choose differently, in
`Policy`, which `sammati.toml` can override under `[policy]`.

## Commencement as encoded

The Rules were notified on 13 November 2025. As reported: the Board and definitions provisions (Rules 1, 2, 17-21) took
effect on notification; the Consent Manager provisions (Rule 4) 12 months later; the remaining operational provisions
(Rules 3, 5-16, 22, 23) 18 months later. `sammati legal` prints the state as of today's date.

## What supports what

| Provision (as summarised) | Sammati component | What it does | What it leaves to you |
|---|---|---|---|
| s.6: consent is free, specific, informed, unconditional, unambiguous, by clear affirmative action, limited to necessary data | Registry lint; ledger evidence rules | Requires a named purpose, `data_fields`, a notice id and a stated method; warns on bundling and vague wording; refuses consent evidence without a method or for the wrong notice version | Writing a notice a person can understand; making the consent flow free of coercion and dark patterns |
| s.6(4): withdrawal as easy as giving | `withdraw()`, API and CLI | One call records it and starts erasure | Putting a withdraw control in your product |
| s.6(6) and s.8(7): stop processing and erase on withdrawal, and have processors do the same, unless law requires retention | Erasure engine, processor connector | Plans from the ledger, erases fields only that purpose justified, asks processors and waits for confirmation | Having a contract and an endpoint with each processor |
| s.8(7): erase when the purpose is no longer served | Retention sweeper | Finds data past each purpose's `retention_days`, gives notice, erases | Choosing the retention periods |
| s.6(7)-(9) and Rule 4: Consent Managers | Webhook | Authenticates events by signature, rejects replays, applies each once to the same ledger | The wire format is this project's own (see LIMITATIONS); a registered Consent Manager's real interface may differ |
| s.7(a): data voluntarily provided for a specified purpose | `legitimate_use` basis | Requires a `basis_ref` and a `retention_days` so nothing is held open-endedly | Deciding which uses qualify |
| s.8(5) and Rule 6: reasonable security safeguards, including logs | Tamper-evident chains, gate, access log, key handling | Detects edits to consent history, access decisions and erasure receipts; refuses key files others can read | Encryption at rest, access control, monitoring, backups, incident response |
| s.8(6) and Rule 7: breach intimation | Breach register | Starts a 72-hour clock from the moment of awareness, tracks intimation, detailed report, extension and notices, drafts outlines | Deciding whether an incident is a breach; filing with the Board; writing to the people affected |
| s.9 and Rules 10-12: children and verifiable parental consent; no tracking or targeted advertising directed at children | Registry `children` rules, ledger, gate | Per purpose: `forbidden`, `verifiable_consent` (needs guardian evidence), or `exempt` (needs the named exemption). Tracking-type flags are refused for children | Verifying a guardian's identity and relationship |
| s.11-14 and Rule 14: information, correction, erasure, grievance, nomination; 90-day outer limit | Rights tracker, `access_report`, `erase_person` | Tracks each request with an internal target (30 days) and the 90-day limit; produces a no-raw-values summary of what is held, why, and with whom | Verifying who is asking; correcting data in your systems |
| Rule 8 and Third Schedule: erase after three years of inactivity, with 48 hours' notice, for specified classes | Retention jobs, `erasure_notice_hours` | Sends the notice through your notifier before erasing and will not erase until it has gone out | Whether the Schedule applies to you, and what counts as inactivity for your product |
| Penalty schedule | None | | Understanding exposure |

Rule 8 and the Third Schedule, as summarised, apply to specified large e-commerce, online-gaming and social-media classes.
Sammati's 48-hour notice applies to every retention-driven job regardless of class, which is the safer default.

## Choices that are design, not law

- The 30-day rights target, the 35-day tombstone life, the 365-day access-log retention and the 5-minute webhook replay
  window are defaults chosen here.
- A retention-driven erasure notice is sent through whatever you plug in as the notifier; Sammati only guarantees it does
  not erase before the notifier returned without raising.
- The legal-obligation example in the demo (2,920 days for invoices) is illustrative and is not a statement of any
  provision's period.

## What to have a lawyer confirm first

1. The commencement dates and which rules apply to your organisation and class.
2. The retention period that applies to each record type you keep for a legal obligation, and the provision it comes from.
3. Whether your processing relies on consent or on a listed legitimate use, purpose by purpose.
4. What counts as "verifiable" parental consent for your product, and whether any exemption applies.
5. The exact content and timing of breach notices and the Board report.
6. Whether you are, or may be designated, a Significant Data Fiduciary, which brings duties Sammati does not address.
