"""Rough timings on synthetic data. Run: python scripts/bench.py [--users 5000]. Numbers depend on your disk and CPU; treat them as orders of magnitude."""
from __future__ import annotations

import argparse
import os
import random
import shutil
import sqlite3
import sys
import tempfile
import time
from datetime import UTC, datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from sammati.demo import FakeProcessor, build_demo, ids_of, open_demo, synthetic_aadhaar, synthetic_pan, synthetic_phone  # noqa: E402
from sammati.discover import discover  # noqa: E402
from sammati.timeutil import FixedClock  # noqa: E402


def timed(label: str, fn, n: int = 1) -> None:
    t = time.perf_counter()
    fn()
    dt = time.perf_counter() - t
    per = f"  ({n / dt:,.0f}/s)" if n > 1 else ""
    print(f"{label:<52} {dt:8.3f} s{per}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--users", type=int, default=2000)
    a = ap.parse_args()
    clock = FixedClock(datetime(2026, 12, 7, 9, 0, tzinfo=UTC))
    tmp = tempfile.mkdtemp(prefix="sammati-bench-")
    try:
        t0 = time.perf_counter()
        info = build_demo(os.path.join(tmp, "shop"), clock, users=a.users)
        label = f"build synthetic shop, {a.users} users (consents included)"
        print(f"{label:<52} {time.perf_counter() - t0:8.3f} s")
        sm = open_demo(info["workdir"], clock, FakeProcessor(polls_needed=0))
        people = info["people"]
        pid = sm.identities.resolve_any(ids_of(people[0]))
        timed("gate.check, one person, 2000 calls (each is logged)", lambda: [sm.gate.check(pid, "account", ["email"], "bench") for _ in range(2000)], 2000)
        timed("ledger.verify (consent chain)", lambda: sm.ledger.verify())
        timed("gate.verify (access-log chain)", lambda: sm.gate.verify())
        timed("sweeper dry run (find who is past retention)", lambda: sm.sweeper.sweep(dry_run=True))
        timed("sweeper: create jobs and run due (after 3 days)", lambda: (sm.sweeper.sweep(), clock.advance(days=3), sm.erasure.run_due()))
        timed("erase_person x100 (full plan, run, receipts)", lambda: [sm.erase_person(ids_of(p)) for p in people[1:101]], 100)
        timed("erasure receipts verify", lambda: sm.erasure.verify_receipts())
        r = random.Random(1)
        shadow = os.path.join(tmp, "shadow")
        os.makedirs(shadow)
        with open(os.path.join(shadow, "big.log"), "w", encoding="utf-8") as fh:
            for i in range(200_000):
                fh.write(f"2026-12-07T09:00:{i % 60:02d}Z INFO req {r.randint(10**9, 10**10)} ok latency_ms {r.randint(1, 900)}\n")
                if i % 1000 == 0:
                    fh.write(f"debug kyc aadhaar={synthetic_aadhaar(r)} pan={synthetic_pan(r)} phone {synthetic_phone(r)}\n")
        size = os.path.getsize(os.path.join(shadow, "big.log")) / 1e6
        timed(f"discover: {size:.1f} MB log, 200k lines", lambda: discover(shadow), 1)
        c = sqlite3.connect(os.path.join(shadow, "wide.db"))
        c.execute("CREATE TABLE t (a TEXT, b TEXT, c TEXT)")
        c.executemany("INSERT INTO t VALUES (?,?,?)", [(f"x{i}", synthetic_phone(r), "note") for i in range(20000)])
        c.commit()
        c.close()
        timed("discover: sqlite, 20k rows x 3 columns (first 5000 sampled)", lambda: discover(os.path.join(shadow, "wide.db")))
        sm.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
