import multiprocessing as mp
import os
import random
import sys
import threading
from datetime import datetime, UTC

import pytest

from sammati.app import Sammati
from sammati.ledger import ConsentError
from sammati.timeutil import FixedClock

from conftest import ids_of

EV = {"method": "checkbox", "notice_id": "mk-v1", "language": "en"}


def test_threads_hammering_one_person_keep_the_chain_valid(sm):
    pid = sm.register_person({"email": "hot@example.com"})
    errs = []

    def work(seed):
        r = random.Random(seed)
        try:
            for _ in range(40):
                if r.random() < 0.5:
                    sm.ledger.grant(pid, "marketing_email", "web", EV)
                else:
                    sm.ledger.withdraw(pid, "marketing_email", "web")
                sm.gate.check(pid, "marketing_email", ["email"], "svc")
        except Exception as e:
            errs.append(repr(e))
    ts = [threading.Thread(target=work, args=(i,)) for i in range(12)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errs
    assert sm.ledger.verify().ok and sm.gate.verify().ok
    hist = sm.ledger.history(pid, "marketing_email")
    # grants and withdrawals must strictly alternate: the idempotence checks are inside the write transaction
    assert all(a.action != b.action for a, b in zip(hist, hist[1:], strict=False))
    assert hist[0].action == "grant"


def _proc(workdir, n, out):
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
    from sammati.app import Sammati as S
    from sammati.timeutil import Clock
    sm = S.open(workdir, clock=Clock())
    try:
        for i in range(n):
            ids = {"email": f"mp{os.getpid()}_{i}@example.com"}
            sm.grant(ids, "marketing_email", "web", EV)
            pid = sm.identities.resolve_any(ids)
            sm.ledger.withdraw(pid, "marketing_email", "web")
        out.put(("ok", n))
    except Exception as e:
        out.put(("err", repr(e)))
    finally:
        sm.close()


def test_several_processes_share_one_database(shop):
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    procs = [ctx.Process(target=_proc, args=(shop["workdir"], 15, q)) for _ in range(4)]
    [p.start() for p in procs]
    res = [q.get(timeout=120) for _ in procs]
    [p.join(timeout=30) for p in procs]
    assert all(r[0] == "ok" for r in res), res
    sm = Sammati.open(shop["workdir"])
    try:
        assert sm.ledger.verify().ok
        assert sm.db.conn().execute("SELECT COUNT(*) FROM consent_events WHERE channel='web'").fetchone()[0] >= 4 * 15 * 2
    finally:
        sm.close()


def test_two_threads_erasing_the_same_person(sm, shop, clock):
    p = shop["people"][5]
    errs, jobs = [], []

    def work():
        try:
            jobs.append(sm.erase_person(ids_of(p)).job_id)
        except KeyError:
            pass                                   # the other thread finished and unlinked first: acceptable
        except Exception as e:
            errs.append(repr(e))
    ts = [threading.Thread(target=work) for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errs
    for _ in range(4):
        clock.advance(hours=1)
        sm.erasure.run_due()
    assert sm.erasure.verify_receipts().ok


def test_ledger_matches_a_reference_model_under_random_operations(sm, clock):
    r = random.Random(42)
    pids = [sm.register_person({"email": f"fz{i}@example.com"}) for i in range(5)]
    model = {}           # (pid) -> ("grant"|"withdraw", expires_dt or None)
    for step in range(600):
        pid = r.choice(pids)
        op = r.choice(["grant", "grant_days", "withdraw", "wait", "status"])
        if op in ("grant", "grant_days"):
            days = r.randint(1, 20) if op == "grant_days" else None
            sm.ledger.grant(pid, "marketing_email", "web", EV, valid_days=days)
            cur = model.get(pid)
            live = cur and cur[0] == "grant" and not (cur[1] and cur[1] <= clock.now())
            if not live:
                from datetime import timedelta
                model[pid] = ("grant", clock.now() + timedelta(days=days) if days else None)
        elif op == "withdraw":
            e = sm.ledger.withdraw(pid, "marketing_email", "web")
            cur = model.get(pid)
            assert (e is not None) == bool(cur and cur[0] == "grant")
            if e is not None:
                model[pid] = ("withdraw", None)
        elif op == "wait":
            from datetime import timedelta
            clock.advance(days=r.randint(0, 8), hours=r.randint(0, 23))
        cur = model.get(pid)
        want = "none" if cur is None else ("withdrawn" if cur[0] == "withdraw" else ("expired" if cur[1] and cur[1] <= clock.now() else "granted"))
        assert sm.ledger.status(pid, "marketing_email").state == want, (step, op)
    assert sm.ledger.verify().ok


@pytest.mark.parametrize("junk", [
    "", " ", "\x00", "a" * 10000, "'; DROP TABLE identities;--", "ｅｍａｉｌ@example.com", "\u202e@example.com", "😀@example.com", "../../etc/passwd",
])
def test_odd_identifier_values_never_crash_core_paths(sm, junk):
    ids = {"email": junk, "user_id": "u_odd"}
    try:
        pid = sm.register_person(ids)
    except (ValueError, ConsentError):
        return
    if pid:
        sm.gate.check(pid, "account", ["email"], "svc")
        sm.access_report(ids)
    assert sm.ledger.verify().ok


def test_random_api_service_inputs_never_raise_unexpected(sm):
    from sammati.api import ApiError, Service
    svc = Service(sm)
    r = random.Random(7)
    values = [None, 0, -1, 1.5, True, "", "x", "a" * 500, [], {}, [1], {"a": 1}, {"email": "x@example.com"}, {"email": 5}, {"email": ["x"]}]
    paths = ["/v1/consents", "/v1/consents/withdraw", "/v1/consents/query", "/v1/gate/check", "/v1/rights", "/v1/erasure", "/v1/breaches"]
    for _ in range(600):
        body = {k: r.choice(values) for k in r.sample(["identifiers", "purpose", "channel", "evidence", "fields", "actor", "kind", "detail", "summary", "age_class", "valid_days", "erase"], r.randint(0, 8))}
        try:
            status, _ = svc.dispatch("POST", r.choice(paths), "admin", body, {}, b"")
            assert status < 500
        except ApiError as e:
            assert 400 <= e.status < 500
        except Exception as e:
            from sammati.breach import BreachError
            from sammati.identity import IdentityConflict
            from sammati.rights import RightsError
            assert isinstance(e, (ConsentError, RightsError, BreachError, IdentityConflict)), repr(e)
    assert sm.ledger.verify().ok


def test_fixed_clock_arithmetic():
    c = FixedClock(datetime(2026, 1, 1, tzinfo=UTC))
    c.advance(days=1, hours=2)
    assert c.now() == datetime(2026, 1, 2, 2, tzinfo=UTC)
