"""How an application talks to Sammati. Run from the repository root:

    python examples/integrate.py

It builds the synthetic shop in a temporary directory, then plays the part of your product backend: it asks
the gate before using data, records a consent, handles a withdrawal and an erasure request, and prints what came back.
Replace the temporary directory with your own work directory (`sammati init`) and the demo stores with your own.
"""
import os
import shutil
import sys
import tempfile
from datetime import UTC, datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from sammati.demo import FakeProcessor, build_demo, ids_of, open_demo  # noqa: E402
from sammati.timeutil import FixedClock  # noqa: E402


def main() -> None:
    clock = FixedClock(datetime(2026, 12, 7, 9, 0, tzinfo=UTC))
    tmp = tempfile.mkdtemp(prefix="sammati-example-")
    try:
        info = build_demo(os.path.join(tmp, "shop"), clock, users=20)
        sm = open_demo(info["workdir"], clock, FakeProcessor(polls_needed=0))
        person = info["people"][0]
        ids = ids_of(person)
        pid = sm.identities.resolve_any(ids)

        # 1. Before a campaign job touches this person's email, ask the gate. The answer is logged in a tamper-evident chain.
        d = sm.gate.check(pid, "marketing_email", ["email"], actor="campaign-sender")
        print("gate:", d.allowed, "-", d.reason)

        # 2. Record a consent with evidence of how it was given.
        sm.grant(ids, "marketing_email", "web", {"method": "checkbox", "notice_id": "mk-v1", "language": "en"})
        print("gate:", sm.gate.check(pid, "marketing_email", ["email"], actor="campaign-sender").reason)

        # 3. The person withdraws. The ledger records it and the engine erases what only that purpose justified.
        out = sm.withdraw(ids, "marketing_email", "web")
        clock.advance(minutes=30)
        sm.erasure.run_due()
        job = sm.erasure.view(out["job"].job_id)
        print("withdrawal job:", job.status)

        # 4. Later the same person asks to be erased. What a legal obligation requires us to keep is kept and listed.
        job = sm.erase_person(ids)
        print("erasure request:", job.status)
        cert = sm.erasure.certificate(job.job_id)
        print("kept and why:", [(r["target"], r["reason"]) for r in cert["certificate"]["retained"]])
        print("certificate verifies:", sm.erasure.verify_certificate(cert))
        sm.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
