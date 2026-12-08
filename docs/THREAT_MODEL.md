# Threat model

Sammati holds the evidence of consent and drives deletion of personal data, so it is a target and a tool for mistakes.
This document lists what it defends against, how, and what it does not.

## Assets

1. The consent history, which proves what each person agreed to and when.
2. The ability to erase: a forged or replayed instruction could erase the wrong person, and a suppressed one could leave
   data behind.
3. The identity map, which links identifiers to people.
4. Keys: `master.key` (identity hashing), `receipt.key` (certificate signing), `webhook.secret`, and the two API tokens.
5. Transient identifiers held in jobs, the outbox file and processor requests.

## Trust assumptions

- The host, the Python interpreter and the work directory's file permissions are trusted. Anyone who can read
  `keys/master.key` and the database can recompute identifier hashes for guessed values. Anyone who can write the database
  and the keys can forge anything.
- Your stores and processors do what their connectors say.
- The clock is right. Consent expiry, notice periods and deadlines all depend on it.

## Threats and responses

| # | Threat | Response | Residual risk |
|---|---|---|---|
| 1 | Someone edits consent history (flip a withdrawal to a grant, delete a withdrawal) | Triggers block `UPDATE`/`DELETE`; hash chain detects edits, deletions in the middle or front, and reordering | Deleting newest rows or rewriting the whole chain is invisible without an external anchor. Record `sammati ledger head` somewhere the database owner cannot write |
| 2 | The database is stolen | Identifiers are stored only as keyed hashes; the certificate holds none; job identifiers are scrubbed on completion | With the master key too, guessed identifiers can be confirmed. The `identifiers` column of an unfinished job and the outbox file hold raw values for a short time. Keep `keys/` apart from backups of `state/` |
| 3 | A forged webhook grants or withdraws consent | HMAC-SHA-256 over timestamp and body; 5-minute window; `event_id` applied once; 32 KB cap; constant-time compare | Anyone holding `webhook.secret` can forge. Rotate it if shared |
| 4 | A replayed webhook | Timestamp window plus `event_id` remembered (the sweeper forgets ids older than a day) | An event replayed after 24 hours with a fresh timestamp and a new signature is a new event; senders must use unique ids |
| 5 | API abuse: oversized or hostile bodies, token guessing, flooding | 64 KiB cap, content-type check, depth limit, timeouts, per-address rate limit, fixed worker pool, constant-time token compare, tokens of 256 bits | Rate limiting is per address and in memory (a proxy should also limit); plain HTTP |
| 6 | Injection through identifiers or column names | Values are always bound parameters; table and column names are validated against a strict pattern when the inventory is loaded and again at use | An inventory file you do not control can still point Sammati at tables you did not intend; protect it like code |
| 7 | Path escape or symlink tricks in store locations | Locations resolve inside the work directory, symlinks that leave it are refused; discovery never follows symlinks | Locations are resolved once, when the work directory is opened. A store file swapped for a symlink afterwards would be followed, so keep the work directory's permissions tight |
| 8 | Erasing the wrong person | Matching is on exact identifiers (case-insensitive); an erasure request needs a registered person; the sweeper reports unknown subjects and never erases them; the certificate and receipts say what happened | Two people sharing an identifier (a family email) are indistinguishable. Sammati raises `IdentityConflict` rather than merging, but cannot know a shared inbox is shared |
| 9 | Erasure that silently did not happen | Each local step is re-counted afterwards; unparseable lines that mention the person block "done"; missing identifiers produce `skip` and an `incomplete` job; processors are labelled "not independently verifiable" | A connector that lies, or data in a system with no connector |
| 10 | A crash halfway through erasure | Steps are independent and journalled; a restart continues; file writes are atomic (`fsync` and rename) | A store modified by another application between Sammati's read and write loses that change if the other application does not use the same lock (see LIMITATIONS) |
| 11 | A backup restore resurrects erased people | Tombstones and `replay-tombstones` | Only within `tombstone_ttl_days`, only for local stores, and only if the restore happens before the tombstone expires |
| 12 | Resource exhaustion during discovery | Per-file and per-column caps, no symlinks, skip binaries, bounded patterns, hostile-input tests | A directory of millions of small files is cut off at 5,000 |
| 13 | Leaking personal data through Sammati's own output | Discovery shows masked samples; the posture report and API responses carry counts and ids, not raw values; errors never include tracebacks | `access_log` actor names and the free-text `detail` of rights requests are whatever you put in them |
| 14 | Mistakes in configuration | `sammati check` lints purposes and inventory; `Sammati.open` refuses to start on errors | A lint pass is not a legal review |

## Things deliberately not done

- No encryption of the state database. Use disk or filesystem encryption; the secrets of interest are separate files.
- No user accounts, roles or audit of operators beyond the two API tokens. Put an access-management layer in front.
- No attempt to defend against a malicious operator with write access to the database and keys.
