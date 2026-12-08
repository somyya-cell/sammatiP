from datetime import timedelta, UTC

import pytest

from sammati.legal import Policy, commencement_status
from sammati.ledger import ConsentError
from sammati.timeutil import iso, parse_iso

OK_EV = {"method": "checkbox", "notice_id": "mk-v1", "language": "en"}


def test_grant_withdraw_status(sm):
    pid = sm.register_person({"email": "x1@example.com"})
    assert sm.ledger.status(pid, "marketing_email").state == "none"
    e = sm.ledger.grant(pid, "marketing_email", "web", OK_EV)
    assert e.action == "grant" and sm.ledger.status(pid, "marketing_email").usable
    again = sm.ledger.grant(pid, "marketing_email", "web", OK_EV)
    assert again.seq == e.seq                                       # idempotent: no second row
    w = sm.ledger.withdraw(pid, "marketing_email", "web")
    assert w is not None and sm.ledger.status(pid, "marketing_email").state == "withdrawn"
    assert sm.ledger.withdraw(pid, "marketing_email", "web") is None  # nothing live to withdraw
    assert [h.action for h in sm.ledger.history(pid, "marketing_email")] == ["grant", "withdraw"]
    assert sm.ledger.verify().ok


@pytest.mark.parametrize("ev,msg", [
    ({}, "method"), ({"method": ""}, "method"), ({"method": "checkbox"}, "notice_id"),
    ({"method": "checkbox", "notice_id": "wrong"}, "notice_id"), ({"method": "checkbox", "notice_id": "mk-v1", "language": "fr"}, "language"),
    ({"method": "x" * 200000, "notice_id": "mk-v1"}, "larger"), ({"method": "c", "notice_id": "mk-v1", "bad": object()}, "serialisable"),
])
def test_evidence_rules(sm, ev, msg):
    pid = sm.register_person({"email": "x2@example.com"})
    with pytest.raises(ConsentError, match=msg):
        sm.ledger.grant(pid, "marketing_email", "web", ev)


def test_cannot_grant_non_consent_purpose_or_bad_channel_or_unknown(sm):
    pid = sm.register_person({"email": "x3@example.com"})
    with pytest.raises(ConsentError, match="not consent"):
        sm.ledger.grant(pid, "account", "web", OK_EV)
    with pytest.raises(ConsentError, match="channel"):
        sm.ledger.grant(pid, "marketing_email", "carrier-pigeon", OK_EV)
    with pytest.raises(ConsentError, match="unknown purpose"):
        sm.ledger.grant(pid, "nope", "web", OK_EV)
    with pytest.raises(ConsentError, match="unknown principal"):
        sm.ledger.grant("p_missing", "marketing_email", "web", OK_EV)


def test_children_need_verified_guardian_and_no_tracking(sm):
    pid = sm.register_person({"email": "kid@example.com"}, "child")
    with pytest.raises(ConsentError, match="not permitted for a child"):
        sm.ledger.grant(pid, "marketing_email", "web", OK_EV)          # children = forbidden by default
    with pytest.raises(ConsentError):
        sm.ledger.grant(pid, "product_analytics", "app", {"method": "toggle", "notice_id": "an-v1"})
    d = sm.gate.check(pid, "account", ["email"], "svc")
    assert not d.allowed and "child" in d.reason


def test_expiry_and_reconsent(sm, clock):
    pid = sm.register_person({"email": "x4@example.com"})
    sm.ledger.grant(pid, "marketing_email", "web", OK_EV, valid_days=10)
    clock.advance(days=9)
    assert sm.ledger.status(pid, "marketing_email").usable
    clock.advance(days=2)
    assert sm.ledger.status(pid, "marketing_email").state == "expired"
    assert not sm.gate.check(pid, "marketing_email", ["email"], "svc").allowed
    sm.ledger.grant(pid, "marketing_email", "web", OK_EV, valid_days=10)   # fresh grant after expiry is recorded, not swallowed
    assert sm.ledger.status(pid, "marketing_email").usable


def test_status_at_a_past_time(sm, clock):
    pid = sm.register_person({"email": "x5@example.com"})
    t0 = clock.now()
    clock.advance(days=1)
    sm.ledger.grant(pid, "marketing_email", "web", OK_EV)
    clock.advance(days=1)
    sm.ledger.withdraw(pid, "marketing_email", "web")
    assert sm.ledger.status(pid, "marketing_email", at=t0).state == "none"
    assert sm.ledger.status(pid, "marketing_email", at=t0 + timedelta(days=1, hours=1)).usable
    assert sm.ledger.status(pid, "marketing_email").state == "withdrawn"


def test_gate_decisions_and_log(sm):
    pid = sm.register_person({"email": "x6@example.com"})
    d = sm.gate.check(pid, "marketing_email", ["email"], "campaigns")
    assert not d.allowed and "none" in d.reason
    sm.ledger.grant(pid, "marketing_email", "web", OK_EV)
    assert sm.gate.check(pid, "marketing_email", ["email"], "campaigns").allowed
    assert "outside this purpose" in sm.gate.check(pid, "marketing_email", ["email", "phone"], "campaigns").reason
    assert "unknown purpose" in sm.gate.check(pid, "zzz", ["email"], "campaigns").reason
    assert "non-empty" in sm.gate.check(pid, "marketing_email", [], "campaigns").reason
    assert "unknown or unlinked" in sm.gate.check("p_nobody", "marketing_email", ["email"], "campaigns").reason
    assert sm.gate.check(pid, "account", ["email"], "support").allowed
    assert len(sm.gate.recent(pid)) == 6 and sm.gate.verify().ok


def test_gate_retention_elapsed_for_non_consent_basis(sm, clock):
    pid = sm.register_person({"email": "x7@example.com"})
    created = clock.now() - timedelta(days=2000)
    d = sm.gate.check(pid, "order_fulfilment", ["email"], "svc", record_created_at=created)
    assert not d.allowed and "retention" in d.reason


def test_access_log_pruning_keeps_chain_valid(sm, clock):
    pid = sm.register_person({"email": "x8@example.com"})
    for _ in range(5):
        sm.gate.check(pid, "account", ["email"], "svc")
    clock.advance(days=300)
    for _ in range(3):
        sm.gate.check(pid, "account", ["email"], "svc")
    clock.advance(days=100)                                       # first batch is now older than 365 days
    assert sm.gate.prune() == 5
    assert sm.gate.verify().ok
    assert sm.gate.prune() == 0


def test_policy_validation():
    assert Policy.from_dict({"grievance_days": 60}).grievance_days == 60
    for bad in ({"nope": 1}, {"grievance_days": -1}, {"grievance_days": "90"}, {"grievance_days": True}, {"grievance_days": 10**6}, {"adult_age": 0}):
        with pytest.raises(ValueError):
            Policy.from_dict(bad)
    assert Policy.from_toml("[policy]\nrights_sla_days = 7\n").rights_sla_days == 7


def test_commencement_status():
    from datetime import date
    early = commencement_status(date(2025, 12, 1))
    late = commencement_status(date(2027, 6, 1))
    assert any("commences" in v for v in early.values()) and all(v == "in force" for v in late.values())


def test_iso_roundtrip():
    from datetime import datetime
    t = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    assert parse_iso(iso(t)) == t
    with pytest.raises(ValueError):
        parse_iso("not a date")
