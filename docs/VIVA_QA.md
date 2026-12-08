# Viva questions and answers

Written to be said in under a minute. Where a question has a trap, the honest answer is given.

## Concepts

**1. What does the DPDP Act require of consent, in engineering terms?**
Consent must be free, specific, informed, unconditional and unambiguous, given by a clear affirmative action, limited to the
data necessary for a stated purpose, and withdrawable as easily as it was given. In code that means a purpose registry (so
"specific" has a definition), evidence stored with each grant (method, notice version, language), a ledger that records
withdrawals too, and a withdrawal path that actually deletes.

**2. Why is the consent record an append-only hash chain and not just a table?**
Because its value is as evidence. If someone can quietly flip a withdrawal into a grant, the record proves nothing. Triggers
stop ordinary code from updating or deleting; the hash chain detects someone who bypasses the triggers by editing the file.

**3. Can the chain be defeated?**
Yes, two ways, and the evaluation shows both: deleting the newest rows, and rewriting every hash from an edited row onward.
Neither is visible without a witness outside the database. That is why `ledger head` prints a value to record elsewhere. A
chain turns "undetectable" into "detectable if you kept the anchor", not into "impossible".

**4. Why store identifiers as keyed hashes?**
So a stolen database does not hand over emails and phone numbers, and so the consent history can outlive the identifiers: when a
person is erased, their alias rows are deleted, and the history rows no longer link to anyone. HMAC with a secret key, not a
plain hash, because email addresses are guessable and a plain hash could be reversed by trying candidates.

**5. State the erasure rule.**
For each field and person, collect the purposes that still justify holding it: consent only if the ledger says it is granted
(and not when the person asked for erasure), a legal obligation always for its retention period, a legitimate use until its
retention ends (and not on an erasure request). The hold is the longest retention among those, indefinite if one has none,
and zero if none count. Rows older than the hold are erased; newer ones are kept and the reason is recorded.

**6. A person withdraws consent for marketing. Why isn't their email erased from the users table?**
Because the email is also needed for running their account, a different purpose with its own basis. Withdrawal removes the
data only that purpose justified. The step list says what was kept and why, and the certificate repeats it.

**7. Why does an erasure request leave the job in "holding" instead of "completed"?**
If invoices must be kept for years, the request is only partly satisfied now. The job stays open, checks once a day, writes
nothing while nothing has aged out, and finishes (and unlinks the person) when the last retained row passes its period.
Calling it completed would be a false statement.

**8. How do you know the erasure actually happened?**
After each local erase the engine re-counts with the same filter and only marks the step done if nothing is left. For files
it also looks for lines it could not parse that mention the person, and refuses "done" if there are any. For processors it
records only that the processor confirmed, and labels that as not independently verifiable.

## Design choices

**9. Why one SQLite file and the standard library?**
The tool holds evidence and deletes personal data, so it should be easy to audit and to run in a locked-down environment.
SQLite gives transactions, triggers and WAL with no server. The cost is a single writer at a time, which is fine at the
volumes consent events arrive.

**10. How do you handle two things writing at once?**
Each thread has its own connection; writes use `BEGIN IMMEDIATE` so they queue; grant and withdraw check the current state
inside the write transaction so two concurrent grants cannot both be recorded. Tested with twelve threads on one person and
four processes on one database.

**11. What happens if the process is killed halfway through an erasure?**
Steps are stored individually. Finished steps stay finished; the next run continues from the first unfinished one. File
writes go to a temporary file, are fsynced and renamed, so a kill leaves the old file or the new one. One test raises a
KeyboardInterrupt in the middle of a job, reopens the work directory and checks the job completes without repeating steps.

**12. What is a tombstone and why is it needed?**
Backups contain people you have since erased. Restore one and they are back. A tombstone remembers, as keyed hashes, that
someone was erased, for longer than the backup retention. After a restore, `replay-tombstones` re-applies the recorded
erase steps. It only touches rows older than the erasure, so a person who signed up again afterwards keeps their new data.

**13. Why does a retention erasure wait 48 hours?**
The Rules, as summarised, require advance notice before this kind of erasure for specified classes. Sammati sends a notice
through your notifier, and will not erase until the notifier returned without error; if it fails, the job is blocked and
retried. When the job finally runs it re-plans, so a person who came back in the meantime keeps their newer data.

**14. The sweeper found a customer in a store but not in the consent ledger. What does it do?**
Reports it and does nothing. No consent history means a person should decide, because the data may be something else, or the
identifier may belong to someone unregistered. Erasing on a guess is worse than leaving it for review.

## Discovery

**15. How does the Aadhaar detector work and how often is it wrong?**
Twelve digits, first digit 2 to 9, passing the Verhoeff check digit, not all one digit. About one in ten random twelve-digit
numbers passes, so a payment reference can look like an Aadhaar number. The detector ignores numbers preceded by words like
UTR, txn, order or invoice, and by default it reports medium confidence unless there is a separator or an Aadhaar word nearby.
On the synthetic holdout the false positives that remain are numbers in wording it does not know ("batch ... done").

**16. Why only show masked samples?**
A tool that finds personal data should not become another place that stores it. Findings carry counts and masks such as
`XXXX XXXX 1234`.

**17. Is the holdout set a fair test?**
Not blind. I wrote both corpora and changed rules after seeing dev errors, and saw a few holdout errors while choosing
reference words. It shows the rules are not just memorised templates, nothing more. A fair test needs data I did not write.

## Evaluation and honesty

**18. What did the evaluation find that you then fixed?**
Card numbers written in groups of four were read as Aadhaar numbers; twelve-digit ids starting with 91 were read as phone
numbers; the retention sweep created pointless repeat jobs for people whose data was legitimately kept; a finished erasure
request stayed "holding" forever because the retain step did not check whether anything was left; and a sweep over thousands
of people was very slow because every lookup re-parsed the file. Each has a test.

**19. What is the biggest thing this tool cannot do?**
Erase from a system it has no connector for, and tell you which systems those are. The inventory is only as complete as the
people who wrote it; discovery narrows the gap but only finds what it recognises.

**20. Are the periods and rule numbers legally correct?**
They come from secondary sources and have not been checked by a lawyer against the Gazette. They are settings, they are
dated, and `docs/DPDP_MAPPING.md` lists what to have confirmed first. The tool says so in its help text and its reports.

**21. If you had another month?**
A real Postgres connector with row-level erasure, an interface to whichever Consent Manager standard emerges, a blind
evaluation set from someone else, independent legal review of the mapping, and a proper test of backup restore against a real
database snapshot.

## Traps

**22. "Does using this make us DPDP compliant?"**
No. It supports some technical duties. Compliance depends on notices, lawful grounds, security, processes and decisions the
tool does not make.

**23. "Why not just delete the row?"**
Because a row is not a person. The same person is in several stores under different identifiers, some of the data must be
kept by law, processors hold copies, backups bring them back, and you need to show afterwards what you did. Deleting a row is
one step of that.
