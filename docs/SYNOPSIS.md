# Synopsis

**Title.** Sammati: a consent ledger, data inventory and erasure-propagation engine for India's Digital Personal Data
Protection Act.

**Problem.** The DPDP Act and Rules put duties on organisations that handle personal data: record what each person agreed to
and let them withdraw as easily as they gave it; stop processing and erase when consent is withdrawn or the purpose is
served, and have processors do the same; keep data no longer than needed; protect it with reasonable safeguards, including
logs; report breaches on a clock; and answer people's requests. Most organisations cannot say where a person's data is,
cannot prove what they consented to, and erase by hand. A consent checkbox is not a system.

**Objectives.**
1. Keep a tamper-evident record of consent, with evidence, per purpose and notice version, with child and guardian rules
   enforced at the point of recording.
2. Hold a map of where personal data lives and why, and check it against what is actually on disk.
3. Decide what to erase and what to keep with one explicit rule, carry the erasure out across stores and processors, verify
   it, and issue a signed statement that names no identifiers.
4. Survive crashes, retries, concurrent writers and backup restores without erasing the wrong person or resurrecting an
   erased one.
5. Be small enough to read: standard library only, one SQLite file, a few thousand lines.

**Scope.** Python 3.11+ library, command line and JSON API. Connectors for SQLite, JSONL, CSV and third-party processors.
Components: purpose registry, consent ledger, gate, inventory, erasure engine and retention sweeper, backup guard,
discovery, rights tracker, breach register, Consent Manager webhook.

**Out of scope.** Legal advice or certification; notice drafting; user interface; encryption at rest; connectors to
specific vendors; anything that depends on a specific Consent Manager's interface.

**Method.**
- Identity as random ids with keyed-hash aliases, so identifiers are not stored and any one of them finds the person.
- Append-only SQLite tables whose triggers reject edits, with hash chains and an external anchor to detect the rest.
- A single erasure formula over purposes, bases and retention, producing resumable, journalled, verified steps.
- Tombstones that replay recorded erasures after a restore, protecting people who signed up again.
- Discovery by structure (Verhoeff checksum for Aadhaar, layout for PAN) with masked output.
- Evaluation on generated data with dev and holdout corpora, randomised invariant checks, attack simulations on the hash
  chains, and a randomised model-based test of the ledger.

**Expected output.** About 5,000 lines of source, about 170 tests, a synthetic evaluation, documentation including a mapping to
the Act and Rules and a threat model.

**Tools.** Python standard library; pytest, ruff, mypy for development.

**Novelty.** Not a consent-banner product or a policy generator. The contribution is the link between the three things that
are usually separate: the consent record, the map of where data lives, and the deletion machinery, with verification and
tamper evidence on each, and an honest account of what the tool cannot know.

**Risks and mitigations.** Legal reading changes: periods are configuration and the reference data is dated and flagged.
Connectors lie: re-count after erasure, label processor confirmations as unverified. Over-claiming: limits are written down.

**References.** The Digital Personal Data Protection Act, 2023; the Digital Personal Data Protection Rules, 2025; Verhoeff,
*The Theory of Error-Detecting Codes*. Check the official Gazette texts directly.
