# Report outline

A suggested structure for the written project report, with what each chapter should contain and where in this repository the
material is.

1. **Introduction** (3 pages). The DPDP Act in one page: who is a Data Fiduciary, what consent has to be, the rights, the
   breach clock. The gap between "we have a checkbox" and "we can prove it and act on it". Objectives.
2. **Background and related work** (6 pages). Consent management products, privacy engineering patterns (purpose limitation,
   data minimisation), the GDPR experience with erasure, hash chains and transparency logs, and why a log alone is not
   tamper-proof without an outside witness. State clearly that legal reference data comes from secondary sources.
3. **Requirements** (3 pages). From `docs/DPDP_MAPPING.md`: each obligation, whether it is technical, and what part of it software can
   support.
4. **Design** (10 pages). Identity and keyed hashes; the state database; the ledger and its evidence rules; the gate; the
   erasure formula (use the table in `ARCHITECTURE.md`); jobs, steps, receipts; processors; tombstones; discovery.
5. **Implementation** (6 pages). Module-by-module summary; concurrency model (one connection per thread, `BEGIN IMMEDIATE`);
   crash safety (atomic file replace, journalled steps); the connector snapshot cache and why it exists (why a sweep
   over thousands of people no longer re-reads each file per person).
6. **Security analysis** (5 pages). `docs/THREAT_MODEL.md`: assets, threats, responses, residual risk. The two tamper cases a chain cannot catch
   without an anchor.
7. **Evaluation** (8 pages). `docs/EVALUATION.md`: discovery on dev and holdout with intervals, and an honest paragraph on why
   holdout is not blind; erasure invariants; tamper table; concurrency; timings. Include the failures the evaluation found
   (card numbers read as Aadhaar, bare `91` prefixes, repeated no-op retention jobs, retained-forever holding jobs, a
   quadratic file scan) because they show the method working.
8. **Limitations and ethics** (3 pages). `docs/LIMITATIONS.md`. Synthetic data only. Not legal advice. Who is harmed if erasure is wrong
   in each direction.
9. **Conclusion and future work** (2 pages). A connector SDK; a real Consent Manager interface when one is published; a
   Postgres backend; a UI for rights requests; independent legal review.
10. **Appendices.** Sample outputs (`docs/sample-output/`), configuration reference, test list.

**Figures worth drawing.** The architecture diagram; the erasure decision table; a timeline of one retention job (notice,
48 hours, erase, hold); the hash chain with an anchor; the precision and recall table with intervals.
