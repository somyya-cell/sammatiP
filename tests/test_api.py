import http.client
import json
import threading

import pytest

from sammati.api import MAX_BODY, RateLimiter, make_server
from sammati.webhook import sign

from conftest import ids_of


@pytest.fixture
def server(sm):
    srv = make_server(sm, "127.0.0.1", 0, RateLimiter(limit=10_000))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv, sm
    srv.shutdown()
    srv.server_close()
    t.join(timeout=5)


def call(srv, method, path, body=None, token=None, headers=None, raw=None, ctype="application/json"):
    host, port = srv.server_address
    c = http.client.HTTPConnection(host, port, timeout=10)
    h = dict(headers or {})
    if token:
        h["Authorization"] = "Bearer " + token
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    if data is not None:
        h["Content-Type"] = ctype
    try:
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        payload = r.read()
        try:
            return r.status, json.loads(payload) if payload else None
        except ValueError:
            return r.status, payload
    finally:
        c.close()


def test_health_needs_no_token(server):
    srv, _ = server
    assert call(srv, "GET", "/healthz") == (200, {"status": "ok"})


def test_auth_required_and_roles(server):
    srv, sm = server
    assert call(srv, "POST", "/v1/consents/query", {"identifiers": {"email": "a@example.com"}, "purpose": "marketing_email"})[0] == 401
    assert call(srv, "POST", "/v1/consents/query", {"identifiers": {"email": "a@example.com"}, "purpose": "marketing_email"}, token="wrong")[0] == 401
    assert call(srv, "GET", "/v1/ledger/verify", token=sm.token("app"))[0] == 403
    assert call(srv, "POST", "/v1/breaches", {"summary": "x"}, token=sm.token("app"))[0] == 403
    s, body = call(srv, "GET", "/v1/ledger/verify", token=sm.token("admin"))
    assert s == 200 and body["ok"] is True
    assert call(srv, "GET", "/v1/ledger/verify", headers={"Authorization": "Basic abc"})[0] == 401


def test_grant_query_gate_withdraw_flow(server):
    srv, sm = server
    t = sm.token("app")
    ids = {"email": "api1@example.com", "user_id": "u_api1"}
    s, b = call(srv, "POST", "/v1/consents", {"identifiers": ids, "purpose": "marketing_email", "channel": "web", "evidence": {"method": "checkbox", "notice_id": "mk-v1", "language": "en"}}, t)
    assert s == 201 and b["action"] == "grant"
    assert call(srv, "POST", "/v1/consents/query", {"identifiers": ids, "purpose": "marketing_email"}, t)[1]["usable"] is True
    s, b = call(srv, "POST", "/v1/gate/check", {"identifiers": ids, "purpose": "marketing_email", "fields": ["email"], "actor": "campaigns"}, t)
    assert s == 200 and b["allowed"] is True
    s, b = call(srv, "POST", "/v1/gate/check", {"identifiers": ids, "purpose": "marketing_email", "fields": ["email", "phone"], "actor": "campaigns"}, t)
    assert b["allowed"] is False
    s, b = call(srv, "POST", "/v1/consents/withdraw", {"identifiers": ids, "purpose": "marketing_email", "channel": "web"}, t)
    assert s == 200 and b["message"] == "withdrawn" and b["erasure"]["job_id"].startswith("job_")
    assert call(srv, "POST", "/v1/consents/query", {"identifiers": ids, "purpose": "marketing_email"}, t)[1]["state"] == "withdrawn"
    s, b = call(srv, "POST", "/v1/consents/withdraw", {"identifiers": {"email": "never@example.com"}, "purpose": "marketing_email", "channel": "web"}, t)
    assert s == 404


@pytest.mark.parametrize("body", [
    {}, {"identifiers": {}}, {"identifiers": {"email": 5}}, {"identifiers": {"email": "a@example.com"}}, {"identifiers": {"email": "a@example.com"}, "purpose": "marketing_email"},
    {"identifiers": {"email": "a@example.com"}, "purpose": "marketing_email", "channel": "web", "evidence": "yes"},
    {"identifiers": {"email": "a@example.com"}, "purpose": "marketing_email", "channel": "web", "evidence": {}},
    {"identifiers": {"email": "a@example.com"}, "purpose": "marketing_email", "channel": "web", "evidence": {"method": "c", "notice_id": "mk-v1"}, "age_class": "alien"},
    {"identifiers": {"email": "a@example.com"}, "purpose": "marketing_email", "channel": "web", "evidence": {"method": "c", "notice_id": "mk-v1"}, "valid_days": -3},
    {"identifiers": {"email": "a@example.com"}, "purpose": "marketing_email", "channel": "web", "evidence": {"method": "c", "notice_id": "mk-v1"}, "valid_days": True},
    {"identifiers": {"e" + str(i): "v" for i in range(20)}, "purpose": "marketing_email", "channel": "web", "evidence": {"method": "c", "notice_id": "mk-v1"}},
])
def test_bad_grant_bodies_get_4xx_never_5xx(server, body):
    srv, sm = server
    s, b = call(srv, "POST", "/v1/consents", body, sm.token("app"))
    assert 400 <= s < 500 and "error" in b and "Traceback" not in json.dumps(b)


def test_body_size_content_type_and_json_errors(server):
    srv, sm = server
    t = sm.token("app")
    assert call(srv, "POST", "/v1/consents", raw=b"x" * (MAX_BODY + 1), token=t)[0] == 413
    assert call(srv, "POST", "/v1/consents", raw=b"{}", token=t, ctype="text/plain")[0] == 415
    assert call(srv, "POST", "/v1/consents", raw=b"{not json", token=t)[0] == 400
    assert call(srv, "POST", "/v1/consents", raw=b"[1,2,3]", token=t)[0] == 400
    deep = b"[" * 5000 + b"]" * 5000
    assert call(srv, "POST", "/v1/consents", raw=deep, token=t)[0] == 400
    nested = json.dumps({"identifiers": {"email": "a@example.com"}, "x": {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": 1}}}}}}}}}}).encode()
    assert call(srv, "POST", "/v1/consents/query", raw=nested, token=t)[0] == 400


def test_missing_content_length_and_odd_methods(server):
    srv, sm = server
    host, port = srv.server_address
    c = http.client.HTTPConnection(host, port, timeout=5)
    c.putrequest("POST", "/v1/consents")
    c.putheader("Authorization", "Bearer " + sm.token("app"))
    c.putheader("Content-Type", "application/json")
    c.endheaders()
    assert c.getresponse().status == 411
    c.close()
    assert call(srv, "DELETE", "/v1/consents", token=sm.token("app"))[0] == 405
    assert call(srv, "GET", "/nope", token=sm.token("app"))[0] == 404
    assert call(srv, "GET", "/v1/rights/rq_zzzz", token=sm.token("app"))[0] == 404
    assert call(srv, "GET", "/v1/" + "a" * 400, token=sm.token("app"))[0] == 414


def test_rights_endpoints(server):
    srv, sm = server
    t = sm.token("app")
    sm.register_person({"email": "rt@example.com"})
    s, b = call(srv, "POST", "/v1/rights", {"identifiers": {"email": "rt@example.com"}, "kind": "access", "detail": {"note": "hello"}}, t)
    assert s == 201 and b["status"] == "received"
    s, g = call(srv, "GET", "/v1/rights/" + b["id"], token=t)
    assert s == 200 and g["kind"] == "access" and "detail" not in g
    assert call(srv, "POST", "/v1/rights", {"identifiers": {"email": "rt@example.com"}, "kind": "pizza"}, t)[0] == 422
    assert call(srv, "POST", "/v1/rights", {"identifiers": {"email": "nobody@example.com"}, "kind": "access"}, t)[0] == 404


def test_erasure_and_breach_endpoints_need_admin(server, shop):
    srv, sm = server
    a = sm.token("admin")
    p = shop["people"][3]
    s, b = call(srv, "POST", "/v1/erasure", {"identifiers": ids_of(p)}, a)
    assert s == 202 and b["status"] in ("holding", "completed", "awaiting-processors", "incomplete")
    s2, b2 = call(srv, "GET", "/v1/erasure/" + b["job_id"], token=a)
    assert s2 == 200 and "steps" in b2
    assert call(srv, "POST", "/v1/erasure", {"identifiers": {"email": "ghost@example.com"}}, a)[0] == 404
    assert call(srv, "GET", "/v1/erasure/" + b["job_id"], token=sm.token("app"))[0] == 403
    s, br = call(srv, "POST", "/v1/breaches", {"summary": "lost laptop", "nature": "device loss"}, a)
    assert s == 201 and br["hours_left"] > 70
    assert call(srv, "GET", "/v1/breaches/" + br["id"], token=a)[0] == 200
    assert call(srv, "GET", "/v1/breaches/br_000000000000", token=a)[0] == 404
    assert call(srv, "POST", "/v1/breaches", {"summary": ""}, a)[0] in (400, 422)


def test_webhook_over_http(server, clock):
    srv, sm = server
    body = json.dumps({"event_id": "evt-http-0001", "type": "consent.granted", "purpose": "marketing_email", "purpose_version": 1,
                       "principal": {"email": "hook@example.com"}, "language": "en"}).encode()
    ts = int(clock.now().timestamp())
    h = {"X-Sammati-Timestamp": str(ts), "X-Sammati-Signature": sign(sm.webhook._secret, ts, body)}
    assert call(srv, "POST", "/v1/webhooks/consent-manager", raw=body, headers=h)[0] == 200
    assert call(srv, "POST", "/v1/webhooks/consent-manager", raw=body, headers={**h, "X-Sammati-Signature": "v1=" + "0" * 64})[0] == 401
    pid = sm.identities.resolve_any({"email": "hook@example.com"})
    assert sm.ledger.status(pid, "marketing_email").usable


def test_rate_limiter():
    t = {"now": 0.0}
    rl = RateLimiter(limit=3, window=10, now=lambda: t["now"])
    assert [rl.allow("a") for _ in range(4)] == [True, True, True, False]
    assert rl.allow("b")
    t["now"] = 11
    assert rl.allow("a")


def test_server_rate_limits_by_address(sm):
    srv = make_server(sm, "127.0.0.1", 0, RateLimiter(limit=5))
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        codes = [call(srv, "GET", "/healthz")[0] for _ in range(8)]
        assert codes[:5] == [200] * 5 and set(codes[5:]) == {429}
    finally:
        srv.shutdown()
        srv.server_close()


def test_internal_errors_do_not_leak(server, monkeypatch):
    srv, sm = server

    def boom(*a, **k):
        raise RuntimeError("secret internal detail /home/x/keys")
    monkeypatch.setattr(sm.ledger, "status", boom)
    sm.register_person({"email": "x@example.com"})
    s, b = call(srv, "POST", "/v1/consents/query", {"identifiers": {"email": "x@example.com"}, "purpose": "marketing_email"}, sm.token("app"))
    assert s == 500 and b == {"error": "internal error"}


def test_concurrent_requests(server):
    srv, sm = server
    t = sm.token("app")
    errs = []

    def work(i):
        ids = {"email": f"c{i}@example.com", "user_id": f"u_c{i}"}
        for _ in range(5):
            s, _ = call(srv, "POST", "/v1/consents", {"identifiers": ids, "purpose": "marketing_email", "channel": "web", "evidence": {"method": "checkbox", "notice_id": "mk-v1"}}, t)
            s2, _ = call(srv, "POST", "/v1/consents/withdraw", {"identifiers": ids, "purpose": "marketing_email", "channel": "web", "erase": False}, t)
            if s != 201 or s2 != 200:
                errs.append((s, s2))
    th = [threading.Thread(target=work, args=(i,)) for i in range(8)]
    [x.start() for x in th]
    [x.join() for x in th]
    assert not errs
    assert sm.ledger.verify().ok
