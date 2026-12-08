"""Data Principal rights: access, correction, erasure, grievance, nomination.

Each request has a deadline the moment it arrives. Two are tracked: `due_at`, an internal target, and `statutory_by`,
the outer limit Rule 14(3) is reported to set (90 days). Secondary sources differ on whether that limit covers every
right or only grievances; Sammati applies it to all, which is the stricter reading.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Dict, List, Optional

from .chain import canonical
from .db import Database
from .legal import Policy
from .timeutil import Clock, iso

KINDS = ("access", "correction", "erasure", "grievance", "nomination")
STATUSES = ("received", "verified", "in_progress", "closed")
OUTCOMES = ("fulfilled", "partly_fulfilled", "rejected", "withdrawn")
_NEXT = {"received": ("verified", "closed"), "verified": ("in_progress", "closed"), "in_progress": ("closed",), "closed": ()}
MAX_DETAIL_BYTES = 4096


class RightsError(ValueError):
    pass


@dataclass(frozen=True)
class Request:
    id: str
    pid: str
    kind: str
    status: str
    received_at: str
    due_at: str
    statutory_by: str
    closed_at: Optional[str]
    outcome: str
    history: List[Dict[str, Any]]
    detail: Dict[str, Any]


class Rights:
    def __init__(self, db: Database, clock: Clock, policy: Policy) -> None:
        self.db, self.clock, self.policy = db, clock, policy

    def submit(self, pid: str, kind: str, detail: Optional[Dict[str, Any]] = None) -> Request:
        if kind not in KINDS:
            raise RightsError(f"kind must be one of {KINDS}")
        d = dict(detail or {})
        blob = canonical(d)
        if len(blob) > MAX_DETAIL_BYTES:
            raise RightsError(f"detail is larger than {MAX_DETAIL_BYTES} bytes")
        now = self.clock.now()
        sla = self.policy.grievance_days if kind == "grievance" else self.policy.rights_sla_days
        due = now + timedelta(days=min(sla, self.policy.grievance_days))
        statutory = now + timedelta(days=self.policy.grievance_days)
        rid = "rq_" + secrets.token_hex(8)
        hist = [{"at": iso(now), "event": "received", "by": "principal"}]
        with self.db.tx() as c:
            c.execute("INSERT INTO rights_requests (id, pid, kind, status, received_at, due_at, closed_at, detail, history) VALUES (?,?,?,?,?,?,?,?,?)",
                      (rid, pid, kind, "received", iso(now), iso(due), None, json.dumps({"detail": d, "statutory_by": iso(statutory), "outcome": ""}), json.dumps(hist)))
        return self.get(rid)

    def get(self, rid: str) -> Request:
        r = self.db.conn().execute("SELECT * FROM rights_requests WHERE id=?", (rid,)).fetchone()
        if r is None:
            raise KeyError(rid)
        meta = json.loads(r["detail"])
        return Request(r["id"], r["pid"], r["kind"], r["status"], r["received_at"], r["due_at"], meta["statutory_by"], r["closed_at"], meta.get("outcome", ""),
                       json.loads(r["history"]), meta.get("detail", {}))

    def advance(self, rid: str, to: str, actor: str, note: str = "") -> Request:
        if to not in STATUSES or to == "closed":
            raise RightsError("use close() to close a request; otherwise status must be one of verified, in_progress")
        return self._move(rid, to, actor, note)

    def close(self, rid: str, outcome: str, actor: str, note: str = "") -> Request:
        if outcome not in OUTCOMES:
            raise RightsError(f"outcome must be one of {OUTCOMES}")
        return self._move(rid, "closed", actor, note, outcome)

    def _move(self, rid: str, to: str, actor: str, note: str, outcome: str = "") -> Request:
        with self.db.tx() as c:
            r = c.execute("SELECT * FROM rights_requests WHERE id=?", (rid,)).fetchone()
            if r is None:
                raise KeyError(rid)
            if to not in _NEXT[r["status"]]:
                raise RightsError(f"cannot move a request from '{r['status']}' to '{to}'")
            hist = json.loads(r["history"])
            now = iso(self.clock.now())
            hist.append({"at": now, "event": to, "by": str(actor)[:80], "note": str(note)[:300], **({"outcome": outcome} if outcome else {})})
            meta = json.loads(r["detail"])
            if to == "closed":
                # keep proof the request existed and how it was handled, but not what the person wrote
                meta["detail_sha256"] = hashlib.sha256(canonical(meta.get("detail", {}))).hexdigest()
                meta["detail"] = {}
                meta["outcome"] = outcome
            c.execute("UPDATE rights_requests SET status=?, closed_at=?, detail=?, history=? WHERE id=?",
                      (to, now if to == "closed" else None, json.dumps(meta), json.dumps(hist), rid))
        return self.get(rid)

    def open_requests(self) -> List[Request]:
        return [self.get(r["id"]) for r in self.db.conn().execute("SELECT id FROM rights_requests WHERE status<>'closed' ORDER BY due_at")]

    def overdue(self) -> List[Dict[str, Any]]:
        """Open requests past their internal target, flagged 'statutory' if past the outer limit too."""
        now = iso(self.clock.now())
        out = []
        for r in self.open_requests():
            if r.due_at < now:
                out.append({"id": r.id, "kind": r.kind, "status": r.status, "due_at": r.due_at, "statutory_by": r.statutory_by, "past_statutory": r.statutory_by < now})
        return out

    def due_within(self, days: int) -> List[Dict[str, Any]]:
        horizon = iso(self.clock.now() + timedelta(days=days))
        return [{"id": r.id, "kind": r.kind, "due_at": r.due_at} for r in self.open_requests() if r.due_at <= horizon]
