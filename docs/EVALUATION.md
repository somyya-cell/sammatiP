# Evaluation

Everything here is measured on generated data. No real person's data was used, and nothing here says how Sammati would
perform on your data. Reproduce it with `sammati eval` (a few seconds) and `python scripts/bench.py`. The raw output is in
`docs/sample-output/eval.json` and `eval-console.txt`.

## 1. Discovery (identifier detection)

**Corpora.** For each split, 150 lines for each of five kinds (750 positives: Aadhaar, PAN, UPI address, mobile number,
email), each kind written in four sentence templates (Aadhaar and mobile numbers also in several formats), plus 300 decoys. Decoys are meant to hurt: random 12-digit numbers that fail the
Verhoeff check, 12-digit numbers that *pass* it (about one in ten random ones do) in payment-reference wording, 13-digit
millisecond timestamps, ten-digit order ids that look like mobile numbers, PAN-shaped codes with an invalid fourth letter,
UUIDs or SHA-256 hashes, IP addresses, `@property` and `@app.route` lines, `user@localhost`, 16-digit card numbers,
version strings, prices, pincodes, dates and quantities.

**What was tuned and what was not.** Detector rules were adjusted after looking at errors on `dev`: the word `ph` was
added to the phone hint list, reference words (UTR, RRN, txn, order, invoice, settlement...) suppress Aadhaar-shaped
numbers, and card numbers written in groups of four, and bare `91`-prefixed twelve-digit numbers, were excluded after `dev`
showed them as false positives. `holdout` uses different wording, formats and UPI handles. It was written by the same
author and a few of its errors were seen while choosing the reference words, so **it is a second
synthetic corpus, not a blind test**.

| Split | Hits counted | Precision (95% interval) | Recall (95% interval) | TP / FP / FN |
|---|---|---|---|---|
| dev | all | 1.000 [0.995, 1.000] | 1.000 [0.995, 1.000] | 750 / 0 / 0 |
| dev | high confidence only | 1.000 [0.993, 1.000] | 0.780 [0.749, 0.808] | 585 / 0 / 165 |
| holdout | all | 0.987 [0.976, 0.993] | 0.992 [0.983, 0.996] | 744 / 10 / 6 |
| holdout | high confidence only | 1.000 [0.993, 1.000] | 0.739 [0.706, 0.769] | 554 / 0 / 196 |

Intervals are Wilson intervals. "High confidence" means the detector had a strong signal: an identifier word in the hint
or column name (for Aadhaar, PAN, mobile numbers), grouped Aadhaar digits, or a `+91` prefix. UPI and email hits are
always high. A PAN, mobile number or plain 12-digit Aadhaar without such a signal is reported at medium confidence, which
is why recall for "high only" is lower.

**Holdout errors, all of them.** Ten false positives: 12-digit numbers that pass the Verhoeff check in wording the
reference-word rule does not cover ("batch ... done", "id ... released"). Six misses: mobile numbers introduced as "reach me
on ...", a phrase not in the phone-word list. Both are the failure modes to expect on real data.

**What this does not show.** Real logs are messier. A 12-digit payment reference number that passes the checksum and
appears with no reference word is indistinguishable from an Aadhaar number by structure. Discovery output is a list for a
person to review, not a decision.

## 2. Erasure invariants

`eval_erasure` builds 40 random shops (8 to 25 customers, random seeds), picks a person, applies a random trigger
(withdrawal of marketing or analytics consent, or a full erasure request), advances the clock through several job runs, and
checks:

| Check | Passed |
|---|---|
| nothing of the person's remains that no purpose justified keeping | 40 / 40 |
| other people's rows are byte-for-byte unchanged | 40 / 40 |
| data a legal obligation requires us to keep is still there | 40 / 40 |
| the signed certificate verifies | 40 / 40 |
| the certificate contains no identifier | 40 / 40 |
| the receipt chain verifies | 40 / 40 |

A crash in any scenario counts as a failure. There were none. The unit and integration tests add the cases this does not
reach: processor failures and backoff, a killed process resuming without repeating steps, notice failures, identifier
gaps, backup restores with re-signup, retention jobs cancelling when the person became active, and two threads erasing the
same person.

## 3. Tamper evidence

Each case edits a *copy* of a database whose triggers were dropped first (what an attacker with file access would do), then
runs `verify` once without an anchor and once with the `(seq, hash)` recorded earlier.

| Attack | Detected without anchor | Detected with anchor |
|---|---|---|
| change a grant into a withdrawal | yes | yes |
| change the evidence of a row | yes | yes |
| delete a row in the middle | yes | yes |
| delete the first row | yes | yes |
| swap two rows | yes | yes |
| delete the newest row | **no** | yes |
| rewrite the chain from an edited row onward, recomputing every hash | **no** | yes |

The two "no" results are inherent to a hash chain with no outside witness, and the reason `sammati ledger head` exists.

## 4. Concurrency

Eight threads performed 600 grant, withdraw and gate operations on overlapping people with no errors, and both chains
verified afterwards. Separately, tests run twelve threads against one person and four spawned processes against one
database; grants and withdrawals strictly alternate, the chain stays valid, and no "database is locked" error escapes.

A randomised test compares the ledger against a small reference model across 600 random operations (grant, grant with
expiry, withdraw, advance time) on five people and checks the state after every step.

## 5. Timings

`python scripts/bench.py --users 2000`, on the machine that produced these docs (a shared cloud sandbox; treat as orders of
magnitude). Full output: `docs/sample-output/bench-2000-users.txt`.

| Operation | Time |
|---|---|
| build the synthetic shop (2,000 customers, consents) | 1.5 s |
| 2,000 logged gate checks | 0.50 s (about 4,000 / s) |
| verify the consent chain / access log chain | 0.012 s / 0.010 s |
| retention dry run over 2,000 people | 3.2 s |
| create and run retention jobs for 2,000 people | 39 s (about 51 people / s) |
| 100 full erasure requests | 3.6 s (about 28 / s) |
| verify the erasure receipt chain | 0.033 s |
| discovery over a 11.8 MB, 200,000-line log | 2.0 s |
| discovery over a SQLite table, 20,000 rows x 3 columns (5,000 sampled) | 0.06 s |

An earlier version of the retention sweep was far slower (the figures were not kept): every file lookup re-parsed the
whole JSONL and CSV file, so the cost grew with people times file size. Snapshot caching with per-column indexes fixed
it, and a test covers cache invalidation.
Erasing one person from a JSONL or CSV file still rewrites the whole file, so bulk erasure from a large file is
quadratic; see LIMITATIONS.

## 6. Static checks

`ruff` (rules E, F, W, B, S, UP) and `mypy` are clean on the source and tests. The suite runs with `-W error`, so a
resource leak (an unclosed database or file) fails a test. Python 3.11 and 3.13 were used for the clean-room runs.

## 7. What was not tested

- Any real database other than SQLite, and any real processor, Consent Manager or email system.
- Real personal data of any kind.
- Performance beyond a few thousand people and about 12 MB of logs.
- The HTTP server under a real network, TLS, or a reverse proxy.
- Legal correctness of any period or rule (see DPDP_MAPPING).
