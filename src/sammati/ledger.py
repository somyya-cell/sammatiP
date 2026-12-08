"""The consent ledger: an append-only, hash-chained record of who agreed to what, when, and on what evidence.

State is derived from the ledger, never stored beside it. A withdrawal is as easy to record as a grant, and neither
can be edited afterwards. Rules for children and for persons under guardianship are enforced here, at the point of
recording, not left to the caller.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from .chain import ChainResult, ChainTable
from .db import Database
from .identity import IdentityMap
from .legal import Policy
from .registry import Purpose, Registry
from .timeutil import Clock, iso, parse_iso

COLUMNS = ("ts", "pid", "purpose", "purpose_version", "action", "channel", "evidence", "expires_at")
TABLE = ChainTable("consent_events", COLUMNS)
MAX_EVIDENCE_BYTES = 8192
CHANNELS = ("web", "app", "api", "paper", "voice", "consent_manager", "migration")


class ConsentError(ValueError):
    """The request breaks a rule (unknown purpose, wrong basis, child without guardian). The message says which."""


@dataclass(frozen=True)
class ConsentEvent:
    seq: int
    ts: str
    pid: str
    purpose: str
    purpose_version: int
    action: str
    channel: str
    evidence: Dict[str, Any]
    expires_at: Optional[str]
    hash: str


@dataclass(frozen=True)
class Status:
    purpose: str
    state: str                  # granted | withdrawn | none | expired | needs-reconsent
    version: int = 0
    since: str = ""
    seq: int = 0
    expires_at: Optional[str] = None

    @property
    def usable(self) -> bool:
        return self.state == "granted"


def _row_to_event(r: Any) -> ConsentEvent:
    return ConsentEvent(int(r["seq"]), r["ts"], r["pid"], r["purpose"], int(r["purpose_version"]), r["action"], r["channel"],
                        json.loads(r["evidence"]), r["expires_at"], r["hash"])


class Ledger:
    def __init__(self, db: Database, registry: Registry, identities: IdentityMap, clock: Clock, policy: Policy) -> None:
        self.db, self.registry, self.identities, self.clock, self.policy = db, registry, identities, clock, policy

    # ------------------------------------------------------------------ recording
    def grant(self, pid: str, purpose_id: str, channel: str, evidence: Dict[str, Any], valid_days: Optional[int] = None) -> ConsentEvent:
        purpose = self._purpose(purpose_id)
        if purpose.basis != "consent":
            raise ConsentError(f"purpose '{purpose_id}' relies on '{purpose.basis}', not consent; recording consent for it would be misleading")
        age = self.identities.age_class(pid)
        if age is None:
            raise ConsentError("unknown principal (never registered, or already unlinked)")
        ev = self._check_evidence(purpose, channel, evidence, age)
        now = self.clock.now()
        days = valid_days if valid_days is not None else (self.policy.max_consent_days or None)
        expires = iso(now + timedelta(days=days)) if days else None
        with self.db.tx() as c:
            cur = self._status_conn(c, pid, purpose)
            if cur.state == "granted" and cur.version == purpose.version:
                return self._latest(c, pid, purpose_id)           # idempotent: already granted for this version
            ts = iso(now)
            seq, h = TABLE.append(c, {"ts": ts, "pid": pid, "purpose": purpose_id, "purpose_version": purpose.version, "action": "grant",
                                      "channel": channel, "evidence": json.dumps(ev, sort_keys=True, separators=(",", ":")), "expires_at": expires})
            return ConsentEvent(seq, ts, pid, purpose_id, purpose.version, "grant", channel, ev, expires, h)

    def withdraw(self, pid: str, purpose_id: str, channel: str, evidence: Optional[Dict[str, Any]] = None) -> Optional[ConsentEvent]:
        """Record a withdrawal. Returns None, recording nothing, if there is no live grant to withdraw."""
        purpose = self._purpose(purpose_id)
        if channel not in CHANNELS:
            raise ConsentError(f"channel must be one of {CHANNELS}")
        ev = dict(evidence or {})
        if len(json.dumps(ev)) > MAX_EVIDENCE_BYTES:
            raise ConsentError("evidence is too large")
        with self.db.tx() as c:
            last = c.execute("SELECT action FROM consent_events WHERE pid=? AND purpose=? ORDER BY seq DESC LIMIT 1", (pid, purpose_id)).fetchone()
            if last is None or last["action"] != "grant":
                return None
            ts = iso(self.clock.now())
            seq, h = TABLE.append(c, {"ts": ts, "pid": pid, "purpose": purpose_id, "purpose_version": purpose.version, "action": "withdraw", "channel": channel,
                                      "evidence": json.dumps(ev, sort_keys=True, separators=(",", ":")), "expires_at": None})
            return ConsentEvent(seq, ts, pid, purpose_id, purpose.version, "withdraw", channel, ev, None, h)

    # ------------------------------------------------------------------ reading
    def status(self, pid: str, purpose_id: str, at: Optional[datetime] = None) -> Status:
        purpose = self._purpose(purpose_id)
        return self._status_conn(self.db.conn(), pid, purpose, at)

    def active(self, pid: str) -> List[Status]:
        out = []
        for p in self.registry.purposes.values():
            if p.basis == "consent":
                s = self.status(pid, p.id)
                if s.state != "none":
                    out.append(s)
        return out

    def history(self, pid: str, purpose_id: Optional[str] = None) -> List[ConsentEvent]:
        q, args = "SELECT * FROM consent_events WHERE pid=?", [pid]
        if purpose_id:
            q += " AND purpose=?"
            args.append(purpose_id)
        return [_row_to_event(r) for r in self.db.conn().execute(q + " ORDER BY seq", args)]

    def head(self) -> Dict[str, Any]:
        seq, h = TABLE.head(self.db.conn())
        return {"seq": seq, "hash": h, "as_of": iso(self.clock.now())}

    def verify(self, anchor: Optional[Dict[str, Any]] = None) -> ChainResult:
        a = (int(anchor["seq"]), str(anchor["hash"])) if anchor else None
        return TABLE.verify(self.db.conn(), a)

    # ------------------------------------------------------------------ internals
    def _purpose(self, purpose_id: str) -> Purpose:
        p = self.registry.get(purpose_id)
        if p is None:
            raise ConsentError(f"unknown purpose '{purpose_id}'")
        return p

    def _latest(self, c: Any, pid: str, purpose_id: str) -> ConsentEvent:
        return _row_to_event(c.execute("SELECT * FROM consent_events WHERE pid=? AND purpose=? ORDER BY seq DESC LIMIT 1", (pid, purpose_id)).fetchone())

    def _status_conn(self, c: Any, pid: str, purpose: Purpose, at: Optional[datetime] = None) -> Status:
        if at is None:
            row = c.execute("SELECT * FROM consent_events WHERE pid=? AND purpose=? ORDER BY seq DESC LIMIT 1", (pid, purpose.id)).fetchone()
        else:
            row = c.execute("SELECT * FROM consent_events WHERE pid=? AND purpose=? AND ts<=? ORDER BY seq DESC LIMIT 1", (pid, purpose.id, iso(at))).fetchone()
        if row is None:
            return Status(purpose.id, "none")
        now = at or self.clock.now()
        base = dict(purpose=purpose.id, version=int(row["purpose_version"]), since=row["ts"], seq=int(row["seq"]), expires_at=row["expires_at"])
        if row["action"] == "withdraw":
            return Status(state="withdrawn", **base)
        if row["expires_at"] and parse_iso(row["expires_at"]) <= now:
            return Status(state="expired", **base)
        if at is None and int(row["purpose_version"]) < purpose.version:
            return Status(state="needs-reconsent", **base)
        return Status(state="granted", **base)

    def _check_evidence(self, purpose: Purpose, channel: str, evidence: Dict[str, Any], age: str) -> Dict[str, Any]:
        if channel not in CHANNELS:
            raise ConsentError(f"channel must be one of {CHANNELS}")
        if not isinstance(evidence, dict):
            raise ConsentError("evidence must be an object")
        ev = dict(evidence)
        try:
            blob = json.dumps(ev, sort_keys=True)
        except (TypeError, ValueError):
            raise ConsentError("evidence must be JSON-serialisable") from None
        if len(blob) > MAX_EVIDENCE_BYTES:
            raise ConsentError(f"evidence is larger than {MAX_EVIDENCE_BYTES} bytes")
        if not isinstance(ev.get("method"), str) or not ev["method"].strip():
            raise ConsentError("evidence.method is required: say how the principal agreed (a clear affirmative action, such as 'checkbox' or 'otp')")
        if purpose.notice_id and ev.get("notice_id") != purpose.notice_id:
            raise ConsentError(f"evidence.notice_id must be '{purpose.notice_id}', the notice for this purpose version")
        lang = ev.get("language")
        if lang is not None and lang not in purpose.languages:
            raise ConsentError(f"notice is not available in language '{lang}' for this purpose")
        if age in ("child", "guardian-managed"):
            if purpose.children == "forbidden":
                raise ConsentError(f"purpose '{purpose.id}' is not permitted for a {age} principal")
            if age == "child" and purpose.children != "exempt" and purpose.flags:
                raise ConsentError("tracking, behavioural monitoring and targeted advertising directed at children are prohibited")
            if purpose.children == "verifiable_consent" or age == "guardian-managed":
                g = ev.get("guardian")
                if not (isinstance(g, dict) and g.get("verified") is True and isinstance(g.get("method"), str) and g["method"].strip()
                        and isinstance(g.get("reference"), str) and g["reference"].strip()):
                    raise ConsentError("verifiable consent of the parent or lawful guardian is required: evidence.guardian needs verified=true, method and reference")
            if purpose.children == "exempt":
                ev["child_exemption"] = purpose.child_exemption
        return ev
