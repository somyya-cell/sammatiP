"""The purpose-bound access gate: ask before you read, and leave a record of the answer.

Application code calls `check()` with who wants which fields for which purpose. The gate answers from the registry
and the consent ledger, and writes the decision to a hash-chained access log (pseudonymous ids only, never identifiers).
It cannot stop code that bypasses it; it makes the compliant path the easy one and makes bypasses visible in review.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, Optional, Sequence

from .chain import ChainResult, ChainTable
from .db import Database
from .identity import IdentityMap
from .ledger import Ledger
from .legal import Policy
from .registry import Registry
from .timeutil import Clock, iso

COLUMNS = ("ts", "pid", "purpose", "actor", "fields", "allowed", "reason")
TABLE = ChainTable("access_log", COLUMNS)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    purpose: str
    pid: str
    basis: str = ""


class Gate:
    def __init__(self, db: Database, registry: Registry, ledger: Ledger, identities: IdentityMap, clock: Clock, policy: Policy) -> None:
        self.db, self.registry, self.ledger, self.identities, self.clock, self.policy = db, registry, ledger, identities, clock, policy

    def check(self, pid: str, purpose_id: str, fields: Sequence[str], actor: str, role: Optional[str] = None,
              record_created_at: Optional[datetime] = None, log: bool = True) -> Decision:
        d = self._decide(pid, purpose_id, fields, role, record_created_at)
        if log:
            self._log(pid, purpose_id, actor, fields, d)
        return d

    def _decide(self, pid: str, purpose_id: str, fields: Sequence[str], role: Optional[str], created: Optional[datetime]) -> Decision:
        def deny(why: str, basis: str = "") -> Decision:
            return Decision(False, why, purpose_id, pid, basis)

        p = self.registry.get(purpose_id)
        if p is None:
            return deny("unknown purpose")
        age = self.identities.age_class(pid)
        if age is None:
            return deny("unknown or unlinked principal", p.basis)
        if not fields or not all(isinstance(f, str) and f for f in fields):
            return deny("fields must be a non-empty list of names", p.basis)
        if p.data_fields:
            extra = sorted(set(fields) - set(p.data_fields))
            if extra:
                return deny(f"field(s) {extra} are outside this purpose (data minimisation)", p.basis)
        if p.allowed_roles and role not in p.allowed_roles:
            return deny(f"role '{role}' is not permitted for this purpose", p.basis)
        if age in ("child", "guardian-managed") and p.children == "forbidden":
            return deny(f"purpose is not permitted for a {age} principal", p.basis)
        if p.basis == "consent":
            st = self.ledger.status(pid, purpose_id)
            if not st.usable:
                return deny(f"consent is {st.state}", p.basis)
            return Decision(True, "consent granted", purpose_id, pid, p.basis)
        if p.retention_days is not None and created is not None and created + timedelta(days=p.retention_days) <= self.clock.now():
            return deny("retention period for this purpose has elapsed; the record should have been erased", p.basis)
        return Decision(True, f"purpose relies on {p.basis}", purpose_id, pid, p.basis)

    def _log(self, pid: str, purpose_id: str, actor: str, fields: Sequence[str], d: Decision) -> None:
        with self.db.tx() as c:
            TABLE.append(c, {"ts": iso(self.clock.now()), "pid": pid, "purpose": purpose_id, "actor": str(actor)[:80],
                             "fields": json.dumps(sorted({str(f)[:60] for f in fields})[:50]), "allowed": int(d.allowed), "reason": d.reason[:200]})

    def verify(self) -> ChainResult:
        c = self.db.conn()
        row = c.execute("SELECT value FROM meta WHERE key='base:access_log'").fetchone()
        base = None
        if row:
            seq, h = str(row["value"]).split(":", 1)
            base = (int(seq), h)
        return TABLE.verify(c, base=base)

    def prune(self) -> int:
        """Delete access-log rows older than the retention policy, from the front only, and remember where the chain now starts."""
        cutoff = iso(self.clock.now() - timedelta(days=self.policy.log_retention_days))
        with self.db.tx() as c:
            last = c.execute("SELECT seq, hash FROM access_log WHERE ts < ? ORDER BY seq DESC LIMIT 1", (cutoff,)).fetchone()
            if not last:
                return 0
            # only a contiguous old prefix may be removed, otherwise the chain would have a hole
            first_new = c.execute("SELECT MIN(seq) AS s FROM access_log WHERE ts >= ?", (cutoff,)).fetchone()["s"]
            upto = int(last["seq"]) if first_new is None or int(first_new) > int(last["seq"]) else int(first_new) - 1
            if upto <= 0:
                return 0
            boundary = c.execute("SELECT seq, hash FROM access_log WHERE seq<=? ORDER BY seq DESC LIMIT 1", (upto,)).fetchone()
            n = c.execute("DELETE FROM access_log WHERE seq<=?", (upto,)).rowcount
            c.execute("INSERT INTO meta (key, value) VALUES ('base:access_log', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (f"{boundary['seq']}:{boundary['hash']}",))
            return n

    def recent(self, pid: str, limit: int = 50) -> list[Dict[str, Any]]:
        rows = self.db.conn().execute("SELECT ts, purpose, actor, fields, allowed, reason FROM access_log WHERE pid=? ORDER BY seq DESC LIMIT ?", (pid, limit))
        return [dict(r) for r in rows]
