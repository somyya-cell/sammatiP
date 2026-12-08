"""Receiving consent events from a Consent Manager.

Consent Managers are a feature of the Act (s.6(7)-(9)); the Rules defer their registration obligations by 12 months from
publication and the technical interface is not, to my knowledge, fixed in a public standard. This webhook is therefore a
reasonable, self-contained design, not an implementation of an official wire format. What it gets right is the part
that does not depend on the format: authenticate the sender, reject replays, apply each event once, and record it in
the same ledger as every other consent.

Signature: header `X-Sammati-Signature: v1=<hex>` where hex = HMAC-SHA-256(secret, timestamp + "." + raw body) and
`X-Sammati-Timestamp` is the sender's Unix time in seconds.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, Mapping, Optional

from .db import Database
from .identity import IdentityConflict, IdentityMap
from .ledger import ConsentError, Ledger
from .legal import Policy
from .registry import Registry
from .timeutil import Clock, iso

MAX_BODY = 32 * 1024
SIGNATURE_HEADER = "x-sammati-signature"
TIMESTAMP_HEADER = "x-sammati-timestamp"


def sign(secret: bytes, timestamp: int, body: bytes) -> str:
    """What a sender computes. Exposed so tests, demos and senders use exactly the same recipe."""
    return "v1=" + hmac.new(secret, str(int(timestamp)).encode() + b"." + body, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class WebhookResult:
    status: int
    message: str
    applied: bool = False


class ConsentManagerWebhook:
    def __init__(self, db: Database, ledger: Ledger, identities: IdentityMap, registry: Registry, clock: Clock, policy: Policy, secret: bytes,
                 on_withdraw: Optional[Callable[[str, str, Dict[str, str]], Any]] = None) -> None:
        if len(secret) < 16:
            raise ValueError("webhook secret too short")
        self.db, self.ledger, self.identities, self.registry, self.clock, self.policy = db, ledger, identities, registry, clock, policy
        self._secret, self.on_withdraw = secret, on_withdraw

    def handle(self, headers: Mapping[str, str], body: bytes) -> WebhookResult:
        h = {k.lower(): v for k, v in headers.items()}
        if len(body) > MAX_BODY:
            return WebhookResult(413, "body too large")
        try:
            ts = int(h.get(TIMESTAMP_HEADER, ""))
        except ValueError:
            return WebhookResult(401, "missing or bad timestamp")
        if abs(self.clock.now().timestamp() - ts) > self.policy.webhook_tolerance_seconds:
            return WebhookResult(401, "timestamp outside the allowed window")
        given = h.get(SIGNATURE_HEADER, "")
        if not hmac.compare_digest(given, sign(self._secret, ts, body)):
            return WebhookResult(401, "bad signature")
        try:
            ev = json.loads(body)
        except (ValueError, RecursionError):
            return WebhookResult(400, "body is not valid JSON")
        if not isinstance(ev, dict):
            return WebhookResult(400, "body must be a JSON object")
        eid, typ, purpose, principal = ev.get("event_id"), ev.get("type"), ev.get("purpose"), ev.get("principal")
        if not (isinstance(eid, str) and 8 <= len(eid) <= 128 and isinstance(purpose, str) and isinstance(principal, dict) and principal
                and all(isinstance(k, str) and isinstance(v, str) for k, v in principal.items())):
            return WebhookResult(400, "event_id (8-128 chars), purpose and principal (an object of identifiers) are required")
        if typ not in ("consent.granted", "consent.withdrawn"):
            return WebhookResult(422, f"unsupported event type {typ!r}")
        p = self.registry.get(purpose)
        if p is None or p.basis != "consent":
            return WebhookResult(422, "unknown purpose, or the purpose does not rely on consent")
        with self.db.tx() as c:
            if c.execute("SELECT 1 FROM webhook_seen WHERE event_id=?", (eid,)).fetchone():
                return WebhookResult(200, "duplicate event ignored")
            c.execute("INSERT INTO webhook_seen (event_id, seen_at) VALUES (?,?)", (eid, iso(self.clock.now())))
            try:
                pid = self.identities.register(principal, age_class=str(ev.get("age_class", "adult")) if ev.get("age_class") in ("adult", "child", "guardian-managed") else "adult")
                if typ == "consent.granted":
                    if ev.get("purpose_version") != p.version:
                        raise _Reject(409, f"purpose_version must be {p.version}")
                    evidence = {"method": "consent_manager", "consent_manager": str(ev.get("consent_manager", ""))[:80], "artefact_id": str(ev.get("artefact_id", ""))[:120],
                                "notice_id": ev.get("notice_id", p.notice_id), "event_id": eid}
                    if isinstance(ev.get("guardian"), dict):
                        evidence["guardian"] = ev["guardian"]
                    if isinstance(ev.get("language"), str):
                        evidence["language"] = ev["language"]
                    self.ledger.grant(pid, purpose, "consent_manager", evidence)
                    return WebhookResult(200, "consent recorded", True)
                done = self.ledger.withdraw(pid, purpose, "consent_manager", {"consent_manager": str(ev.get("consent_manager", ""))[:80], "event_id": eid})
            except _Reject as r:
                c.execute("DELETE FROM webhook_seen WHERE event_id=?", (eid,))
                return WebhookResult(r.status, r.message)
            except (ConsentError, IdentityConflict, ValueError) as e:
                c.execute("DELETE FROM webhook_seen WHERE event_id=?", (eid,))
                return WebhookResult(422, str(e)[:200])
        if done is not None and self.on_withdraw is not None:
            self.on_withdraw(pid, purpose, dict(principal))          # outside the transaction: erasure touches other stores
        return WebhookResult(200, "withdrawal recorded" if done else "no live consent to withdraw", done is not None)


class _Reject(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status, self.message = status, message
