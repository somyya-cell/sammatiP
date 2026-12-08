import json
from datetime import timedelta

import pytest

from sammati.breach import BreachError
from sammati.rights import RightsError
from sammati.webhook import sign

EV = {"method": "checkbox", "notice_id": "mk-v1", "language": "en"}


def test_rights_lifecycle_and_deadlines(sm, clock):
    pid = sm.register_person({"email": "r1@example.com"})
    r = sm.rights.submit(pid, "access", {"note": "what do you hold?"})
    assert r.status == "received" and r.statutory_by > r.due_at
    assert sm.rights.get(r.id).kind == "access"
    clock.advance(days=31)
    assert [o["id"] for o in sm.rights.overdue()] == [r.id]
    with pytest.raises(RightsError):
        sm.rights.advance(r.id, "in_progress", "agent")                # identity must be verified first
    sm.rights.advance(r.id, "verified", "agent", "checked the requester")
    sm.rights.advance(r.id, "in_progress", "agent", "working")
    done = sm.rights.close(r.id, "fulfilled", "agent", "sent summary")
    assert done.closed_at and done.outcome == "fulfilled"
    assert not sm.rights.overdue() and r.id not in [x.id for x in sm.rights.open_requests()]
    with pytest.raises(RightsError):
        sm.rights.close(r.id, "fulfilled", "agent")                  # already closed


def test_rights_validation(sm):
    pid = sm.register_person({"email": "r2@example.com"})
    with pytest.raises(RightsError):
        sm.rights.submit(pid, "pizza")
    with pytest.raises(RightsError):
        sm.rights.submit(pid, "access", {"x": "y" * 10000})
    g = sm.rights.submit(pid, "grievance")
    assert g.due_at == g.statutory_by or g.due_at <= g.statutory_by


def test_breach_clock(sm, clock):
    bid = sm.breaches.open("db dump found on a forum", "unauthorised access", affected_estimate=1200)
    s = sm.breaches.status(bid)
    assert s.state in ("open", "board-report-due") and 71 < s.hours_left <= 72
    assert "initial intimation to the Board" in " ".join(s.actions_needed) or s.actions_needed
    clock.advance(hours=73)
    assert sm.breaches.status(bid).state == "board-report-overdue"
    sm.breaches.record_board_intimation(bid, "ref-1")
    sm.breaches.record_detailed_report(bid, "ref-2")
    sm.breaches.record_principal_notices(bid, 1200)
    assert sm.breaches.status(bid).state == "reported"
    assert "DATA PROTECTION BOARD" in sm.breaches.board_report_outline(bid)
    assert sm.breaches.principal_notice(bid, "privacy@example.com", "your email may be exposed", "we rotated keys", "change your password")


def test_breach_validation(sm, clock):
    with pytest.raises(BreachError):
        sm.breaches.open("", "x")
    with pytest.raises(BreachError):
        sm.breaches.open("s", "x", aware_at=clock.now() + timedelta(days=1))
    with pytest.raises(BreachError):
        sm.breaches.open("s" * 5000, "x")
    with pytest.raises(KeyError):
        sm.breaches.status("br_000000000000")


def _post(sm, clock, body: dict, **over):
    raw = json.dumps(body).encode()
    ts = int(clock.now().timestamp())
    headers = {"X-Sammati-Timestamp": str(over.get("ts", ts)), "X-Sammati-Signature": over.get("sig") or sign(sm.webhook._secret, over.get("ts", ts), raw)}
    return sm.webhook.handle(headers, raw)


def event(**kw):
    e = {"event_id": "evt-0001-abcdef", "type": "consent.granted", "purpose": "marketing_email", "purpose_version": 1,
         "principal": {"email": "w1@example.com"}, "consent_manager": "cm-demo", "artefact_id": "a-1", "language": "en"}
    e.update(kw)
    return e


def test_webhook_grant_and_replay_and_withdraw(sm, clock):
    assert _post(sm, clock, event()).status == 200
    pid = sm.identities.resolve_any({"email": "w1@example.com"})
    assert sm.ledger.status(pid, "marketing_email").usable
    dup = _post(sm, clock, event())
    assert dup.status == 200 and "duplicate" in dup.message and not dup.applied
    assert len(sm.ledger.history(pid)) == 1
    w = _post(sm, clock, event(event_id="evt-0002-abcdef", type="consent.withdrawn"))
    assert w.status == 200 and w.applied
    assert sm.ledger.status(pid, "marketing_email").state == "withdrawn"
    assert sm.db.conn().execute("SELECT COUNT(*) FROM erasure_jobs WHERE trigger='withdrawal'").fetchone()[0] == 1


def test_webhook_authentication_and_limits(sm, clock):
    assert _post(sm, clock, event(), sig="v1=" + "0" * 64).status == 401
    assert _post(sm, clock, event(), ts=int(clock.now().timestamp()) - 3600).status == 401
    assert sm.webhook.handle({}, b"{}").status == 401
    assert sm.webhook.handle({"x-sammati-timestamp": "abc"}, b"{}").status == 401
    assert sm.webhook.handle({}, b"x" * 40000).status == 413
    raw = b"not json"
    ts = int(clock.now().timestamp())
    assert sm.webhook.handle({"x-sammati-timestamp": str(ts), "x-sammati-signature": sign(sm.webhook._secret, ts, raw)}, raw).status == 400
    raw = b"[1,2]"
    assert sm.webhook.handle({"x-sammati-timestamp": str(ts), "x-sammati-signature": sign(sm.webhook._secret, ts, raw)}, raw).status == 400


@pytest.mark.parametrize("over,status", [
    ({"type": "consent.exploded"}, 422), ({"purpose": "account"}, 422), ({"purpose": "nope"}, 422), ({"purpose_version": 9}, 409),
    ({"principal": {}}, 400), ({"principal": {"email": 5}}, 400), ({"event_id": "short"}, 400), ({"language": "fr"}, 422),
])
def test_webhook_rejections_leave_no_trace(sm, clock, over, status):
    before = sm.db.conn().execute("SELECT COUNT(*) FROM consent_events").fetchone()[0]
    assert _post(sm, clock, event(**over)).status == status
    assert sm.db.conn().execute("SELECT COUNT(*) FROM consent_events").fetchone()[0] == before
    if status != 400:
        assert sm.db.conn().execute("SELECT COUNT(*) FROM webhook_seen").fetchone()[0] == 0     # a rejected event can be retried once fixed
    assert sm.ledger.verify().ok


def test_webhook_identity_conflict_is_rejected_not_crashed(sm, clock):
    sm.register_person({"email": "a@example.com", "user_id": "u_a"})
    sm.register_person({"email": "b@example.com", "user_id": "u_b"})
    r = _post(sm, clock, event(principal={"email": "a@example.com", "user_id": "u_b"}))
    assert r.status == 422
