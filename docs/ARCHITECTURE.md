# Architecture

Everything runs in one process against one SQLite file (the state database) plus the stores you declare. There is no
service to deploy beyond the optional HTTP server, and no runtime dependency outside the Python standard library.

```
                 +------------------+        +--------------------+
 registry.toml ->| Registry (lint)  |        | inventory.toml     |
                 +---------+--------+        +----------+---------+
                           |                            |
   grant / withdraw        v                            v
 ----------------> +---------------+   status   +---------------+   plan    +---------------+
                   |  Consent      |----------->|  Erasure      |<----------| Retention     |
 webhook --------->|  Ledger       |            |  engine       |           | sweeper       |
 (signed)          |  (hash chain) |            |  (jobs, steps,|           +---------------+
                   +-------+-------+            |   receipts)   |
                           ^                    +---+-------+---+
   may I use this?         |                        |       |
 ----------------> +-------+-------+     erase/count|       | ask/confirm
                   |     Gate      |        +-------v--+  +-v-------------+
                   | (access log,  |        |Connectors|  | Processors    |
                   |  hash chain)  |        |sqlite    |  | (third party) |
                   +---------------+        |jsonl csv |  +---------------+
                                            +----------+
 Identity map: random pid per person; identifiers stored only as keyed hashes (aliases)
 Discovery: reads files and databases, compares with the inventory, reports shadow data
 Rights tracker, breach register: small state machines with deadlines
```

## State database

One SQLite file in WAL mode with `synchronous=FULL`, `foreign_keys=ON`, and a 30 second busy timeout. Writes use
`BEGIN IMMEDIATE`, so two writers queue instead of deadlocking, and nested use of `db.tx()` joins the outer transaction.
Each thread gets its own connection; the pool of connections is tracked so `close()` closes all of them, and connections
of threads that have ended are closed when the next one opens. The HTTP server uses a fixed pool of eight worker threads
for the same reason: one thread per request would mean one connection per request.

Tables: `meta`, `identities`, `aliases`, `unlinked`, `consent_events`, `access_log`, `rights_requests`, `erasure_jobs`,
`erasure_steps`, `erasure_receipts`, `tombstones`, `breaches`, `webhook_seen`.

## Identity

A person is a random `pid`. The identifiers they are known by (email, user id, phone) are stored only as
`HMAC-SHA-256(master_key, "name:normalised_value")` in the `aliases` table. Normalisation is NFKC plus case folding; phone
numbers reduce to the last ten digits. The master key lives in `keys/master.key` (mode 0600; Sammati refuses to start if
others can read it).

Consequences: the ledger holds no raw identifier, an attacker with only the database cannot recover emails, and the same
person is found by any registered identifier. Erasure *unlinks*: it deletes the alias and identity rows and records the
`pid` in `unlinked`, after which no identifier resolves to that person. The consent history rows stay (they are the proof
that consent was given and withdrawn), but nothing links them to a living identifier. If registering a new identifier would
join two existing people, Sammati raises `IdentityConflict` instead of merging them.

## Tamper-evident tables

`consent_events`, `access_log` and `erasure_receipts` are append-only hash chains. Each row stores `prev_hash` and
`hash = SHA-256(prev_hash + "\n" + canonical JSON of the row's payload columns)`; the genesis `prev_hash` is 64 zeros. SQLite triggers reject
`UPDATE` and `DELETE` on these tables, so ordinary code cannot edit history; the chain exists for the case where someone
with file access drops the triggers and edits anyway.

`verify()` recomputes every link. It detects an edited row, a deleted row in the middle or at the front, and swapped rows.
It cannot detect deletion of the newest rows, or a rewrite of the whole chain with every later hash recomputed, unless you
hold an **anchor**: the `(seq, hash)` of a head you recorded somewhere the attacker cannot write (a ticket, a signed log, a
second system). With an anchor both are detected. `sammati ledger head` prints the value to record. The evaluation in
`docs/EVALUATION.md` measures all seven cases.

The access log is the one table that may shrink: logs are kept for a minimum period, not forever (`log_retention_days`, 365 by default), so `prune()` deletes only a
contiguous old prefix and stores the last removed `(seq, hash)` as a base in `meta`, which `verify()` then starts from.

## Consent ledger

`grant(pid, purpose, channel, evidence)` checks, before writing anything:

1. the purpose exists and relies on consent (recording consent for a legitimate-use purpose would be misleading);
2. `evidence.method` says how the person agreed;
3. `evidence.notice_id` matches the notice for this purpose version, and the language is one the notice exists in;
4. for a child or guardian-managed principal: the purpose allows children at all, no tracking-type flags apply, and
   `evidence.guardian` carries `verified: true`, a method and a reference.

A grant when consent is already live for the current purpose version is idempotent and returns the existing row. A
withdrawal with nothing to withdraw records nothing. States are `granted`, `withdrawn`, `none`, `expired` and
`needs-reconsent` (consent was given for an older version of the purpose). `status(pid, purpose, at=...)` answers for a past
moment, which is what you need to show what consent was in force when a message was sent.

## Gate

`check(pid, purpose, fields, actor, role, record_created_at)` denies, with a reason, when: the purpose is unknown; the
person is unknown or unlinked; fields are outside the purpose's declared `data_fields` (minimisation); the role is not
allowed; the person is a child and the purpose forbids it; consent is not currently granted; or, for non-consent bases, the
record is older than the purpose's retention. Every call, allowed or not, is appended to the access log.

## Erasure engine

### One formula

For one field of one person, the engine collects the purposes listed for that field that still count:

| Basis | Counts when |
|---|---|
| consent | the ledger says `granted` now, and the trigger is not an erasure request, and it is not the purpose being withdrawn |
| legal_obligation | always, for its `retention_days` |
| legitimate_use | the trigger is not an erasure request; counts until its retention ends |

`hold` is the largest `retention_days` among counting purposes, or *indefinite* if any counting purpose has none, or *zero*
if none counts. Fields with the same hold are grouped per target. The plan then emits, per group:

- `hold = zero`: `erase` (blank the columns) or `delete` (remove the row when every declared column is in the group and the
  target's row policy is `delete`), or `processor` for a third-party store;
- `hold = N days`: an `erase` step with `older_than = now - N days`, plus a `retain` step describing what is kept and why, but
  only if rows newer than that cutoff exist;
- `hold = indefinite`: a `retain` step, but only if rows exist;
- no connector, or no identifier this target can be matched on: a `skip` step (and the job cannot end `completed`).

A withdrawal only plans steps for fields the withdrawn purpose listed. A retention sweep only plans targets it can match.

### Jobs

Triggers are `withdrawal`, `erasure_request` and `retention`. Statuses: `planned`, `scheduled`, `running`, `partial`,
`awaiting-processors`, `holding`, `blocked`, `incomplete`, `completed`, `cancelled`.

Each step is stored in `erasure_steps` and executed independently. A failed step records its error, increments
`attempts`, and is retried after `min(2^attempts minutes, 24 hours)`. A run that is killed halfway leaves finished steps
finished; the next `run_due()` continues from the first unfinished step and does not repeat the others (tested by raising
`KeyboardInterrupt` mid-job and reopening the work directory).

After each local erase, the engine **re-counts** with the same filter and only marks the step done if nothing is left. For
files it also counts lines it could not parse that mention the person; any such line prevents "done".

A receipt (`erasure_receipts`, hash-chained) is written per executed step. The certificate is a JSON statement of the job:
status, retained items with reasons, items not erased with reasons, and the receipts, signed with HMAC-SHA-256 under
`keys/receipt.key`. It contains no identifiers. Anyone with the key can verify it; it is a tamper seal, not a public-key
signature.

### Processors

A third-party store (an email vendor, an analytics SaaS) is a `ProcessorConnector` with two functions you supply:
`request(job_id, identifiers, columns) -> ack` and `confirm(ack) -> bool`. The engine asks once, stores the ack in the step,
and polls `confirm` on later runs. The receipt says "confirmed by processor; not independently verifiable", because that is
all Sammati knows.

### Retention jobs

`sweep()` finds people with rows past a field's retention horizon (grouped by horizon, and only rows that still hold a
value), creates a job per person only if some local step has something to erase, and sends an advance notice through the
notifier (by default a JSONL outbox file for your mailer). The job's start is set to 48 hours after the notice was
sent; if the notifier raises, the job is `blocked` and retried, and nothing is erased before a notice has gone out. When the
job runs it re-plans: a person who became active again has fresher rows, so there is less or nothing to erase and the job
cancels itself. Subjects found in a store but unknown to the ledger are **reported, never erased**.

### Holding

An erasure request for someone whose tax records must be kept ends `holding`, not `completed`. The job checks once a day and
writes no receipts until something has aged out; when the last retained row passes its period, the job finishes and unlinks
the person.

### Tombstones and restores

When a withdrawal or erasure job finishes its executable steps, the engine writes `(keyed tag, job id, erased_at)` for each
alias, valid for `tombstone_ttl_days` (35 by default, a design choice that should exceed your backup retention).
`sammati replay-tombstones` after a restore scans the stores, matches rows by the same keyed tags, and re-applies that job's
erase and delete steps. A row is touched only if its time value is earlier than `min(step cutoff, erased_at)`, so a person
who signed up again after the erasure keeps the new rows. A row with no usable time value is left alone.

## Connectors

All connectors implement `count`, `erase`, `past`, `tag_rows`, `erase_refs` and `unresolved`.

- **SQLite**: opened by path (never created), identifiers validated, values bound as parameters, `COLLATE NOCASE` matching.
  Redaction sets columns to `NULL`, or to `''` / `0` when the column is `NOT NULL`.
- **JSONL and CSV**: read under an advisory file lock, rewritten to a temporary file with `fsync` and `os.replace`. Lines
  the erasure did not touch stay byte-identical. Read-only calls reuse a parsed snapshot while the file's inode, size and
  mtime are unchanged and use per-column indexes, so sweeping thousands of people parses the file once.
- **Processor**: described above.

Store locations are resolved against the work directory and may not escape it or traverse a symlink out of it.

## Discovery

For each file: SQLite (opened `mode=ro`), CSV, JSONL, or text. Structured sources are sampled per column (5,000 values); a
column is reported when at least half its values are exactly an identifier, or when a column name hints at the kind and one
value matches. Free text reports any validated identifier. Findings carry counts and masked samples (`XXXX XXXX 1234`,
`ABC****F`, `r***@example.com`), never raw values. Files over 50 MB, symlinks, binary files and more than 5,000 files are
skipped and counted. With an inventory, each finding is marked `declared` or `SHADOW`.

Detection rules: Aadhaar is 12 digits, first digit 2-9, passing the Verhoeff check, not one repeated digit, and not
preceded by reference words (UTR, RRN, txn, order, invoice and similar) unless an Aadhaar word is nearby. PAN is five
letters, four digits, one letter, with the fourth letter one of `ABCFGHLJPT`. UPI needs a known handle. Indian mobile
numbers need a `+91`/`0` prefix or a nearby phone word. Email needs a dotted domain.

## API

`sammati serve` runs a stdlib HTTP server. See the module docstring of `api.py` for the routes. Two bearer tokens (`app`,
`admin`), constant-time comparison, a 64 KiB body cap, content-type check, JSON depth limit, 15 second socket timeout, a
per-address rate limit, fixed worker pool, and error bodies that never contain stack traces. TLS is not terminated here:
run it on a private network or behind a reverse proxy.

## Rights and breach

`Rights` is a small state machine (`received` -> `verified` -> `in_progress` -> `closed`) with an internal target
(`rights_sla_days`, 30 by default) and the statutory outer limit (`grievance_days`, 90). Request detail is replaced by its
hash when the request is closed. `BreachRegister` starts a 72-hour clock when you record the moment you became aware,
tracks the initial intimation, the detailed report, any Board-granted extension and the number of principals notified, and
prints draft outlines to check against Rule 7.
