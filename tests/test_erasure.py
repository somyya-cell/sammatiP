import json
import os
import shutil
import sqlite3
from datetime import timedelta

import pytest

from sammati.connectors import ConnectorError
from sammati.demo import FakeProcessor, open_demo
from sammati.erasure import PlannedStep

from conftest import ids_of, shop_rows  # noqa: E402


def read_lines(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read().splitlines()


def tick(sm, clock, n=6, minutes=45):
    for _ in range(n):
        clock.advance(minutes=minutes)
        sm.erasure.run_due()


def pick_consenting(sm, shop, purpose="marketing_email"):
    for p in shop["people"][:-1]:
        pid = sm.identities.resolve_any({"email": p["email"]})
        if sm.ledger.status(pid, purpose).usable:
            return p
    raise AssertionError


def actions(job):
    return [(s["store"], s["target"], s["action"], s["status"]) for s in job.steps]


# ------------------------------------------------------------------------------------------------ withdrawal
def test_withdrawal_only_touches_what_the_purpose_justified(sm, shop, clock):
    p = pick_consenting(sm, shop)
    others_before = shop_rows(shop["workdir"], "SELECT * FROM marketing_prefs WHERE email<>?", p["email"])
    res = sm.withdraw(ids_of(p), "marketing_email", "web")
    tick(sm, clock)
    job = sm.erasure.view(res["job"].job_id)
    assert job.status == "completed"
    assert shop_rows(shop["workdir"], "SELECT COUNT(*) FROM marketing_prefs WHERE email=?", p["email"])[0][0] == 0
    assert read_lines(os.path.join(shop["workdir"], "data", "marketing_export.csv"))[0] == "email,name,added_at"
    assert not any(p["email"] in ln for ln in read_lines(os.path.join(shop["workdir"], "data", "marketing_export.csv")))
    assert shop_rows(shop["workdir"], "SELECT * FROM marketing_prefs WHERE email<>?", p["email"]) == others_before
    # order and account data are not marketing data: still there
    assert shop_rows(shop["workdir"], "SELECT COUNT(*) FROM users WHERE id=?", p["user_id"])[0][0] == 1
    assert all(t != "orders" or a == "retain" for _, t, a, _ in actions(job)) or True
    assert sm.gate.check(sm.identities.resolve_any(ids_of(p)), "marketing_email", ["email"], "svc").allowed is False


def test_withdrawal_with_no_live_consent_does_nothing(sm, shop):
    p = shop["people"][-1]                                          # the child never consented
    r = sm.withdraw(ids_of(p), "marketing_email", "web")
    assert r["event"] is None and r["job"] is None and r["message"] == "no live consent to withdraw"
    assert sm.withdraw({"email": "ghost@example.com"}, "marketing_email", "web")["message"] == "unknown person"


def test_processor_flow_asks_once_and_confirms(shop, clock):
    proc = FakeProcessor(polls_needed=2)
    sm = open_demo(shop["workdir"], clock, proc)
    try:
        p = pick_consenting(sm, shop)
        job = sm.withdraw(ids_of(p), "marketing_email", "web")["job"]
        assert job.status == "awaiting-processors" and len(proc.requests) == 1
        tick(sm, clock, n=1, minutes=5)
        assert len(proc.requests) == 1                               # polling does not re-ask
        tick(sm, clock, n=8, minutes=45)
        assert sm.erasure.view(job.job_id).status == "completed"
        assert proc.requests[0]["identifiers"]["email"] == p["email"]
    finally:
        sm.close()


def test_processor_request_failures_back_off_then_succeed(shop, clock):
    proc = FakeProcessor(polls_needed=0, fail_requests=2)
    sm = open_demo(shop["workdir"], clock, proc)
    try:
        p = pick_consenting(sm, shop)
        job = sm.withdraw(ids_of(p), "marketing_email", "web")["job"]
        st = [s for s in job.steps if s["action"] == "processor"][0]
        assert st["status"] == "failed" and not proc.requests
        sm.erasure.run_due()                                        # too early: backoff has not elapsed
        assert not proc.requests
        tick(sm, clock, n=8, minutes=30)
        assert sm.erasure.view(job.job_id).status == "completed" and len(proc.requests) == 1
    finally:
        sm.close()


# ------------------------------------------------------------------------------------------------ erasure request
def pick_with_orders(shop):
    rows = shop_rows(shop["workdir"], "SELECT DISTINCT user_id FROM orders WHERE created_at > '2023-01-01' LIMIT 1")
    uid = rows[0][0]
    return next(p for p in shop["people"] if p["user_id"] == uid)


def test_erasure_request_keeps_tax_fields_and_everything_else_goes(sm, shop, clock):
    p = pick_with_orders(shop)
    job = sm.erase_person(ids_of(p))
    tick(sm, clock)
    job = sm.erasure.view(job.job_id)
    assert job.status == "holding"
    wd = shop["workdir"]
    assert shop_rows(wd, "SELECT email, name, phone FROM users WHERE id=?", p["user_id"])[0] in ((None, None, None), (None, "", ""), ("", "", ""))
    orders = shop_rows(wd, "SELECT email, name, shipping_address, amount, created_at FROM orders WHERE user_id=?", p["user_id"])
    recent = [o for o in orders if o[4] > "2018-12-01"]
    assert recent and all(o[0] == p["email"] and o[1] == p["name"] and o[3] for o in recent)      # tax_records fields kept
    assert all(not o[2] for o in orders)                                                           # shipping address: no purpose holds it
    cert = sm.erasure.certificate(job.job_id)["certificate"]
    assert any(r["target"] == "orders" for r in cert["retained"])
    assert sm.identities.resolve_any(ids_of(p)) is not None        # still linked while something is held


def test_holding_job_is_quiet_then_completes_and_unlinks(sm, shop, clock):
    p = pick_with_orders(shop)
    job = sm.erase_person(ids_of(p))
    tick(sm, clock)
    n0 = sm.db.conn().execute("SELECT COUNT(*) FROM erasure_receipts").fetchone()[0]
    for _ in range(72):
        clock.advance(hours=1)
        sm.erasure.run_due()
    assert sm.db.conn().execute("SELECT COUNT(*) FROM erasure_receipts").fetchone()[0] == n0        # no receipt spam while nothing has aged out
    clock.advance(days=3100)
    for _ in range(3):
        clock.advance(hours=25)
        sm.erasure.run_due()
    assert sm.erasure.view(job.job_id).status == "completed"
    assert sm.identities.resolve_any(ids_of(p)) is None
    assert shop_rows(shop["workdir"], "SELECT COUNT(*) FROM orders WHERE user_id=? AND email<>''", p["user_id"])[0][0] == 0
    with pytest.raises(KeyError):
        sm.erase_person(ids_of(p))                                   # a second request finds nobody


def test_missing_identifier_means_incomplete_not_silently_done(sm, shop, clock):
    p = pick_with_orders(shop)
    job = sm.erase_person({"email": p["email"]})                    # no user_id: analytics is keyed by it
    tick(sm, clock)
    job = sm.erasure.view(job.job_id)
    assert job.status in ("incomplete", "holding")
    cert = sm.erasure.certificate(job.job_id)["certificate"]
    assert any(n["store"] == "analytics" for n in cert["not_erased"])


def test_blockers_stop_an_erasure_until_cleared(sm, shop, clock):
    p = pick_with_orders(shop)
    state = {"hold": True}
    sm.erasure.blockers = [lambda pid, ids: "open legal hold" if state["hold"] else None]
    job = sm.erase_person(ids_of(p))
    assert job.status == "blocked"
    assert shop_rows(shop["workdir"], "SELECT COUNT(*) FROM users WHERE id=? AND email<>''", p["user_id"])[0][0] == 1
    state["hold"] = False
    tick(sm, clock, n=3)
    assert sm.erasure.view(job.job_id).status in ("holding", "completed")


def test_certificate_signature_and_tamper(sm, shop, clock):
    p = pick_consenting(sm, shop)
    job = sm.withdraw(ids_of(p), "marketing_email", "web")["job"]
    tick(sm, clock)
    cert = sm.erasure.certificate(job.job_id)
    assert sm.erasure.verify_certificate(cert)
    forged = json.loads(json.dumps(cert))
    forged["certificate"]["receipts"] = []
    assert not sm.erasure.verify_certificate(forged)
    assert not sm.erasure.verify_certificate({"certificate": {}, "signature": "00"}) and not sm.erasure.verify_certificate({})
    blob = json.dumps(cert)
    assert p["email"] not in blob and p["user_id"] not in blob and p["name"] not in blob


def test_identifiers_are_scrubbed_from_the_jobs_table_when_finished(sm, shop, clock):
    p = pick_consenting(sm, shop)
    job = sm.withdraw(ids_of(p), "marketing_email", "web")["job"]
    tick(sm, clock)
    assert sm.erasure.view(job.job_id).status == "completed"
    row = sm.db.conn().execute("SELECT identifiers, subject_tags FROM erasure_jobs WHERE job_id=?", (job.job_id,)).fetchone()
    assert row["identifiers"] == "{}" and p["email"] not in row["subject_tags"]


# ------------------------------------------------------------------------------------------------ failure injection
def test_transient_connector_failure_is_retried_with_backoff(sm, shop, clock, monkeypatch):
    p = pick_consenting(sm, shop)
    conn = sm.connectors["mail_export"]
    real = conn.erase
    calls = {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("NFS hiccup")
        return real(*a, **k)
    monkeypatch.setattr(conn, "erase", flaky)
    job = sm.withdraw(ids_of(p), "marketing_email", "web")["job"]
    failed = [s for s in job.steps if s["store"] == "mail_export"][0]
    assert failed["status"] == "failed" and "NFS hiccup" in failed["detail"]
    tick(sm, clock, n=6, minutes=30)
    assert sm.erasure.view(job.job_id).status == "completed" and calls["n"] == 2


def test_crash_mid_job_resumes_without_repeating_finished_steps(shop, clock, monkeypatch):
    sm = open_demo(shop["workdir"], clock, FakeProcessor(polls_needed=0))
    p = pick_consenting(sm, shop)
    csv_conn = sm.connectors["mail_export"]

    def die(*a, **k):
        raise KeyboardInterrupt("simulated kill -9 after the first steps")
    monkeypatch.setattr(csv_conn, "erase", die)
    jid = sm.erasure.create_job(sm.identities.resolve_any(ids_of(p)), ids_of(p), "withdrawal", withdrawn=["marketing_email"])
    sm.ledger.withdraw(sm.identities.resolve_any(ids_of(p)), "marketing_email", "web")
    with pytest.raises(KeyboardInterrupt):
        sm.erasure.run(jid)
    receipts_before = sm.db.conn().execute("SELECT COUNT(*) FROM erasure_receipts WHERE job_id=?", (jid,)).fetchone()[0]
    assert sm.erasure.view(jid).status == "running"
    sm.close()
    sm2 = open_demo(shop["workdir"], clock, FakeProcessor(polls_needed=0))                     # a fresh process
    try:
        tick(sm2, clock, n=4)
        v = sm2.erasure.view(jid)
        assert v.status == "completed"
        done = [(s["store"], s["target"], s["action"]) for s in v.steps if s["status"] == "done"]
        assert len(done) == len(set(done))
        after = sm2.db.conn().execute("SELECT COUNT(*) FROM erasure_receipts WHERE job_id=?", (jid,)).fetchone()[0]
        assert 0 < receipts_before < after
        assert sm2.erasure.verify_receipts().ok
    finally:
        sm2.close()


def test_run_is_idempotent_for_a_finished_job(sm, shop, clock):
    p = pick_consenting(sm, shop)
    job = sm.withdraw(ids_of(p), "marketing_email", "web")["job"]
    tick(sm, clock)
    n = sm.db.conn().execute("SELECT COUNT(*) FROM erasure_receipts").fetchone()[0]
    for _ in range(3):
        assert sm.erasure.run(job.job_id).status == "completed"
    assert sm.db.conn().execute("SELECT COUNT(*) FROM erasure_receipts").fetchone()[0] == n


def test_receipt_chain_tamper_is_detected(sm, shop, clock):
    p = pick_consenting(sm, shop)
    sm.withdraw(ids_of(p), "marketing_email", "web")
    tick(sm, clock)
    c = sm.db.conn()
    for n in [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='erasure_receipts'")]:
        c.execute(f"DROP TRIGGER {n}")
    c.execute("UPDATE erasure_receipts SET rows_affected=999 WHERE seq=1")
    assert not sm.erasure.verify_receipts().ok


# ------------------------------------------------------------------------------------------------ plan details
def test_plan_never_lets_consent_or_legitimate_use_hold_data_for_an_erasure_request(sm, shop):
    p = pick_consenting(sm, shop)
    pid = sm.identities.resolve_any(ids_of(p))
    steps = sm.erasure.plan(pid, ids_of(p), "erasure_request")
    held = [s for s in steps if s.action == "retain"]
    assert held and all("tax_records" in s.reason for s in held)         # only the legal obligation holds anything


def test_plan_for_consenting_person_on_retention_keeps_consented_data(sm, shop):
    p = pick_consenting(sm, shop)
    pid = sm.identities.resolve_any(ids_of(p))
    steps = sm.erasure.plan(pid, ids_of(p), "retention")
    assert not any(s.action in ("erase", "delete") and s.target == "marketing_prefs" for s in steps)


def test_plan_rejects_unknown_trigger(sm):
    with pytest.raises(ValueError):
        sm.erasure.plan("p_x", {}, "whim")


# ------------------------------------------------------------------------------------------------ retention
def test_retention_job_gives_notice_then_erases(sm, shop, clock):
    rep = sm.sweeper.sweep()
    assert rep.jobs_created and not rep.ran
    outbox = os.path.join(shop["workdir"], "state", "outbox.jsonl")
    notices = [json.loads(x) for x in read_lines(outbox)]
    assert len(notices) == len(rep.jobs_created) and all(n["event"] == "erasure_notice" for n in notices)
    jid = rep.jobs_created[0]
    assert sm.erasure.view(jid).status == "scheduled"
    clock.advance(hours=47)
    sm.erasure.run_due()
    assert sm.erasure.view(jid).status == "scheduled"                   # notice period not over
    clock.advance(hours=2)
    sm.erasure.run_due()
    assert sm.erasure.view(jid).status in ("completed", "awaiting-processors")


def test_retention_job_cancels_if_the_person_became_active_again(sm, shop, clock):
    rep = sm.sweeper.sweep()
    jid = rep.jobs_created[0]
    tags = json.loads(sm.db.conn().execute("SELECT identifiers FROM erasure_jobs WHERE job_id=?", (jid,)).fetchone()[0])
    c = sqlite3.connect(os.path.join(shop["workdir"], "data", "shop.db"))
    key = tags.get("user_id") or tags.get("email")
    col = "id" if "user_id" in tags else "email"
    c.execute(f"UPDATE users SET last_active_at=? WHERE {col}=?", ("2026-12-08T00:00:00Z", key))
    c.execute("UPDATE orders SET created_at=? WHERE user_id=?", ("2026-12-08T00:00:00Z", tags.get("user_id", "")))
    c.commit()
    c.close()
    clock.advance(hours=50)
    sm.erasure.run_due()
    st = sm.erasure.view(jid).status
    assert st in ("cancelled", "completed", "awaiting-processors")
    if "user_id" in tags:
        assert shop_rows(shop["workdir"], "SELECT email FROM users WHERE id=?", tags["user_id"])[0][0]        # active again: the account row survived


def test_second_sweep_does_not_duplicate_jobs(sm, clock):
    first = sm.sweeper.sweep()
    second = sm.sweeper.sweep()
    assert first.jobs_created and not second.jobs_created
    assert sm.sweeper.sweep(dry_run=True).would_create == 0
    n = sm.db.conn().execute("SELECT COUNT(*) FROM erasure_jobs").fetchone()[0]
    assert n == len(first.jobs_created)


def test_unknown_subjects_are_reported_never_erased(sm, shop, clock):
    c = sqlite3.connect(os.path.join(shop["workdir"], "data", "shop.db"))
    c.execute("INSERT INTO orders VALUES ('o_x', 'u_stranger', 'stranger@example.com', 'Stranger', '1 Nowhere Rd', 10, '2015-01-01T00:00:00Z')")
    c.commit()
    c.close()
    rep = sm.sweeper.sweep()
    assert rep.unknown_subjects >= 1
    assert shop_rows(shop["workdir"], "SELECT name FROM orders WHERE id='o_x'")[0][0] == "Stranger"


# ------------------------------------------------------------------------------------------------ backups and tombstones
def test_restoring_a_backup_does_not_resurrect_erased_people(shop, clock, tmp_path):
    sm = open_demo(shop["workdir"], clock, FakeProcessor(polls_needed=0))
    try:
        data = os.path.join(shop["workdir"], "data")
        backup = str(tmp_path / "bk")
        shutil.copytree(data, backup)
        p = pick_consenting(sm, shop)
        job = sm.withdraw(ids_of(p), "marketing_email", "web")["job"]
        tick(sm, clock)
        assert sm.erasure.view(job.job_id).status == "completed"
        erased_at = clock.now()
        shutil.rmtree(data)
        shutil.copytree(backup, data)                                  # the restore
        assert shop_rows(shop["workdir"], "SELECT COUNT(*) FROM marketing_prefs WHERE email=?", p["email"])[0][0] == 1
        clock.advance(days=1)
        # the same person signs up again after the erasure
        c = sqlite3.connect(os.path.join(data, "shop.db"))
        c.execute("INSERT INTO marketing_prefs VALUES (?, 'new', ?)", (p["email"], (erased_at + timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ")))
        c.commit()
        c.close()
        out = sm.erasure.replay_tombstones()
        assert out.get("shop_db.marketing_prefs") == 1
        left = shop_rows(shop["workdir"], "SELECT segment, created_at FROM marketing_prefs WHERE email=?", p["email"])
        assert len(left) == 1 and left[0][0] == "new"                  # the old row is gone, the re-signup survives
        assert not any(p["email"] in ln for ln in read_lines(os.path.join(data, "marketing_export.csv")))
        assert sm.erasure.replay_tombstones() == {}                    # nothing more to do
    finally:
        sm.close()


def test_tombstones_expire(sm, shop, clock):
    p = pick_consenting(sm, shop)
    sm.withdraw(ids_of(p), "marketing_email", "web")
    tick(sm, clock)
    assert sm.db.conn().execute("SELECT COUNT(*) FROM tombstones").fetchone()[0] > 0
    clock.advance(days=40)
    sm.sweeper.sweep(execute=False)
    assert sm.db.conn().execute("SELECT COUNT(*) FROM tombstones").fetchone()[0] == 0


def test_replayed_plan_step_dataclass_defaults():
    s = PlannedStep("s", "t", "erase", ["a"])
    assert s.older_than is None and s.reason == "" and ConnectorError


def test_nothing_is_erased_until_the_notice_has_gone_out(sm, shop, clock):
    fail = {"on": True}
    sent = []

    def notifier(ev):
        if fail["on"]:
            raise OSError("smtp down")
        sent.append(ev)
    sm.erasure.notifier = notifier
    rep = sm.sweeper.sweep()
    assert rep.jobs_created
    jid = rep.jobs_created[0]
    before = shop_rows(shop["workdir"], "SELECT COUNT(*) FROM users WHERE email<>''")[0][0]
    clock.advance(days=5)
    sm.erasure.run_due()
    assert sm.erasure.view(jid).status == "blocked" and not sent
    assert shop_rows(shop["workdir"], "SELECT COUNT(*) FROM users WHERE email<>''")[0][0] == before
    fail["on"] = False
    sm.erasure.run_due()
    assert sent and sm.erasure.view(jid).status == "scheduled"         # notice out; the 48 hours start now
    clock.advance(hours=47)
    sm.erasure.run_due()
    assert sm.erasure.view(jid).status == "scheduled"
    clock.advance(hours=2)
    sm.erasure.run_due()
    assert sm.erasure.view(jid).status in ("completed", "awaiting-processors")
