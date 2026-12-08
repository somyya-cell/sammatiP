"""Erasure propagation: turn 'this person withdrew consent / asked to be erased / is past retention' into verified deletion
across every store and processor, with legal-retention holds, receipts and a guard against backups bringing data back.

One formula decides everything. For each declared field and a given person, collect the purposes that still justify
keeping it *now*:

  * consent purposes count only while the ledger says granted (and never on an erasure request);
  * legal_obligation purposes always count, for their retention period;
  * legitimate_use purposes count until their retention period ends (and not on an erasure request).

The field is kept for the longest retention among those purposes (indefinitely if one has none), and erased once that
has passed. Withdrawal, erasure requests and retention sweeps differ only in which purposes count.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Callable, Dict, List, Optional, Sequence

from .chain import ChainTable, canonical
from .connectors import Connector, ConnectorError, ProcessorConnector
from .db import Database
from .identity import IdentityMap
from .inventory import Inventory
from .ledger import Ledger
from .legal import Policy
from .registry import Purpose, Registry
from .timeutil import Clock, iso

RECEIPT_COLUMNS = ("ts", "job_id", "store", "target", "action", "rows_affected", "verified", "note")
RECEIPTS = ChainTable("erasure_receipts", RECEIPT_COLUMNS)
TRIGGERS = ("withdrawal", "erasure_request", "retention")
Notifier = Callable[[Dict[str, Any]], None]
Blocker = Callable[[str, Dict[str, str]], Optional[str]]


@dataclass
class PlannedStep:
    store: str
    target: str
    action: str                       # erase | delete | retain | skip | processor
    columns: List[str]
    older_than: Optional[str] = None
    reason: str = ""
    retain_until: Optional[str] = None


@dataclass
class JobView:
    job_id: str
    status: str
    trigger: str
    pid: str
    steps: List[Dict[str, Any]] = field(default_factory=list)
    message: str = ""


def _backoff(attempts: int) -> timedelta:
    return timedelta(minutes=min(2 ** max(attempts, 0), 24 * 60))


class ErasureEngine:
    def __init__(self, db: Database, registry: Registry, inventory: Inventory, identities: IdentityMap, ledger: Ledger,
                 connectors: Dict[str, Connector], clock: Clock, policy: Policy, receipt_key: bytes,
                 notifier: Optional[Notifier] = None, blockers: Sequence[Blocker] = ()) -> None:
        self.db, self.registry, self.inventory, self.identities, self.ledger = db, registry, inventory, identities, ledger
        self.connectors, self.clock, self.policy, self._key = connectors, clock, policy, receipt_key
        self.notifier = notifier or (lambda _e: None)
        self.blockers = list(blockers)

    # ------------------------------------------------------------------------------------------------ planning
    def plan(self, pid: str, identifiers: Dict[str, str], trigger: str, withdrawn: Sequence[str] = ()) -> List[PlannedStep]:
        if trigger not in TRIGGERS:
            raise ValueError(f"trigger must be one of {TRIGGERS}")
        now = self.clock.now()
        live: Dict[str, bool] = {}

        def counts(p: Purpose) -> bool:
            if p.id not in live:
                if p.basis == "consent":
                    live[p.id] = trigger != "erasure_request" and p.id not in withdrawn and self.ledger.status(pid, p.id).usable
                elif p.basis == "legal_obligation":
                    live[p.id] = True
                else:
                    live[p.id] = trigger != "erasure_request"
            return live[p.id]

        steps: List[PlannedStep] = []
        for store in self.inventory.stores.values():
            for target in store.targets:
                conn = self.connectors.get(store.id)
                have_id = conn is not None and (store.kind == "processor" or bool(conn.usable_identifiers(target, identifiers)))
                groups: Dict[Optional[int], List[Any]] = {}
                for f in target.fields:
                    if trigger == "withdrawal" and not (set(f.purposes) & set(withdrawn)):
                        continue                       # a withdrawal only touches fields the withdrawn purpose justified; retention is the sweeper's job
                    holders = [p for p in (self.registry.get(x) for x in f.purposes) if p is not None and counts(p)]
                    rets = [p.retention_days for p in holders]
                    hold: Optional[int] = 0 if not holders else (None if any(r is None for r in rets) else max(r for r in rets if r is not None))
                    groups.setdefault(hold, []).append((f, holders))
                for hold, items in sorted(groups.items(), key=lambda kv: (kv[0] is None, kv[0] or 0)):
                    cols = [f.column for f, _ in items]
                    if hold is None:
                        why = sorted({p.id for _, hs in items for p in hs if p.retention_days is None})
                        if self._holds_rows(conn, store, target, identifiers, cols, have_id, None):
                            steps.append(PlannedStep(store.id, target.name, "retain", cols, reason="still needed for " + ", ".join(why) + " (no end date)"))
                        continue
                    if conn is None:
                        steps.append(PlannedStep(store.id, target.name, "skip", cols, reason="no connector configured for this store"))
                        continue
                    if not have_id and trigger == "retention":
                        continue                       # a retention sweep finds subjects per target; targets it cannot match are swept on their own
                    if not have_id:
                        want = ", ".join(a for a, _ in target.match)
                        steps.append(PlannedStep(store.id, target.name, "skip", cols, reason=f"no identifier supplied that this target can match on ({want})"))
                        continue
                    if hold == 0:
                        whole = target.row_policy == "delete" and {f.column for f in target.fields} == set(cols)
                        steps.append(PlannedStep(store.id, target.name, "processor" if store.kind == "processor" else ("delete" if whole else "erase"), cols,
                                                 reason="no remaining purpose justifies keeping it"))
                        continue
                    why = sorted({p.id for _, hs in items for p in hs})
                    if not target.time_column:
                        steps.append(PlannedStep(store.id, target.name, "retain", cols,
                                                 reason=f"held for {', '.join(why)} for up to {hold} days but the target has no time_column, so age cannot be applied; erase by hand"))
                        continue
                    cutoff = iso(now - timedelta(days=hold))
                    steps.append(PlannedStep(store.id, target.name, "processor" if store.kind == "processor" else "erase", cols, older_than=cutoff,
                                             reason=f"rows older than {hold} days are past retention for {', '.join(why)}"))
                    if self._holds_rows(conn, store, target, identifiers, cols, have_id, cutoff):
                        steps.append(PlannedStep(store.id, target.name, "retain", cols, reason=f"rows newer than that are held for {', '.join(why)} (up to {hold} days)",
                                                 retain_until=f"record time + {hold} days"))
        return steps

    @staticmethod
    def _holds_rows(conn: Any, store: Any, target: Any, identifiers: Dict[str, str], cols: List[str], have_id: bool, cutoff: Optional[str]) -> bool:
        """Is there anything for a 'retain' step to retain? Without this a finished job would say 'held' forever. Processors cannot be counted, so they always say yes."""
        if conn is None or not have_id or store.kind == "processor":
            return True
        try:
            total = conn.count(target, identifiers, cols)
            return total - (conn.count(target, identifiers, cols, cutoff) if cutoff else 0) > 0
        except ConnectorError:
            return True

    # ------------------------------------------------------------------------------------------------ jobs
    def has_work(self, steps: Sequence[PlannedStep], identifiers: Dict[str, str]) -> bool:
        """True if some local erase or delete step would actually change something right now."""
        for s in steps:
            if s.action not in ("erase", "delete"):
                continue
            conn = self.connectors.get(s.store)
            if conn is None or isinstance(conn, ProcessorConnector):
                continue
            target = next(t for t in self.inventory.stores[s.store].targets if t.name == s.target)
            cols = s.columns if s.action == "erase" else [f.column for f in target.fields]
            try:
                if conn.count(target, identifiers, cols, s.older_than) > 0:
                    return True
            except ConnectorError:
                return True                       # cannot tell: let the job run and report
        return False

    def create_job_if_work(self, pid: str, identifiers: Dict[str, str], trigger: str) -> Optional[str]:
        """Like create_job, but returns None, and records nothing, when no local store has anything to erase right now."""
        steps = self.plan(pid, identifiers, trigger)
        if not self.has_work(steps, identifiers):
            return None
        return self._create(pid, identifiers, trigger, (), steps)

    def create_job(self, pid: str, identifiers: Dict[str, str], trigger: str, withdrawn: Sequence[str] = ()) -> str:
        return self._create(pid, identifiers, trigger, withdrawn, self.plan(pid, identifiers, trigger, withdrawn))

    def _create(self, pid: str, identifiers: Dict[str, str], trigger: str, withdrawn: Sequence[str], steps: List[PlannedStep]) -> str:
        now = self.clock.now()
        job_id = "job_" + secrets.token_hex(8)
        tags = self.identities.tags_of(pid)
        not_before = now                                   # a retention job's real start is set once its notice has gone out
        with self.db.tx() as c:
            c.execute("INSERT INTO erasure_jobs (job_id, pid, subject_tags, trigger, status, created_at, not_before, purposes, identifiers) VALUES (?,?,?,?,?,?,?,?,?)",
                      (job_id, pid, json.dumps(tags), trigger, "scheduled" if trigger == "retention" else "planned", iso(now), iso(not_before), json.dumps(list(withdrawn)),
                       json.dumps({k: v for k, v in identifiers.items() if not k.startswith("_")})))
            self._store_steps(c, job_id, steps, 0)
        if trigger == "retention":
            self._send_notice(job_id, pid, identifiers)       # if this fails, run() retries; nothing is erased before a notice has gone out
        return job_id

    def _send_notice(self, job_id: str, pid: str, identifiers: Dict[str, str]) -> bool:
        """The advance notice a retention-driven erasure needs. Records the time only if the notifier did not raise."""
        now = self.clock.now()
        not_before = now + timedelta(hours=self.policy.erasure_notice_hours)
        try:
            self.notifier({"event": "erasure_notice", "job_id": job_id, "pid": pid, "identifiers": dict(identifiers), "erase_not_before": iso(not_before)})
        except Exception:                                       # the notifier is application code: any failure means "not sent"
            return False
        with self.db.tx() as c:
            c.execute("UPDATE erasure_jobs SET notice_sent_at=?, not_before=?, status='scheduled' WHERE job_id=?", (iso(now), iso(not_before), job_id))
        return True

    def _store_steps(self, c: Any, job_id: str, steps: List[PlannedStep], start: int) -> None:
        for i, s in enumerate(steps, start):
            status = "pending" if s.action in ("erase", "delete", "processor") else s.action        # retain and skip are recorded, not executed
            c.execute("INSERT INTO erasure_steps (job_id, idx, store, target, action, fields, status, detail, retain_until, next_attempt_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                      (job_id, i, s.store, s.target, s.action, json.dumps({"columns": s.columns, "older_than": s.older_than}), status, s.reason, s.retain_until, None))

    def run(self, job_id: str) -> JobView:
        c = self.db.conn()
        job = c.execute("SELECT * FROM erasure_jobs WHERE job_id=?", (job_id,)).fetchone()
        if job is None:
            raise KeyError(job_id)
        pid, trigger = job["pid"], job["trigger"]
        if job["status"] in ("completed", "cancelled"):
            return self.view(job_id)
        now = self.clock.now()
        identifiers = json.loads(job["identifiers"])
        if trigger == "retention" and job["notice_sent_at"] is None:
            if not self._send_notice(job_id, pid, identifiers):
                self._set_status(job_id, "blocked", "the erasure notice could not be sent")
                return self.view(job_id, "the erasure notice could not be sent; will retry")
            return self.view(job_id, "notice sent; erasure not before " + iso(now + timedelta(hours=self.policy.erasure_notice_hours)))
        if iso(now) < job["not_before"]:
            return self.view(job_id, "not due until " + job["not_before"])
        if trigger == "erasure_request":
            for b in self.blockers:
                why = b(pid, identifiers)
                if why:
                    self._set_status(job_id, "blocked", why)
                    return self.view(job_id, why)
        if job["status"] == "holding":
            fresh = self.plan(pid, identifiers, trigger, json.loads(job["purposes"]))
            if any(s.action == "retain" for s in fresh) and not self.has_work(fresh, identifiers):
                self._defer(job_id, 24)                                   # nothing has aged out yet: look again tomorrow, write no receipts
                return self.view(job_id, "still held until retention ends")
        if job["status"] in ("scheduled", "holding", "blocked", "incomplete") or (trigger == "retention" and job["status"] == "planned"):
            self._replan(job_id, pid, identifiers, trigger, json.loads(job["purposes"]))
            if trigger == "retention" and not self._has_work(job_id):
                self._set_status(job_id, "cancelled", "nothing is past retention any more (the person may have been active)")
                self._scrub(job_id)
                return self.view(job_id, "cancelled")
        self._set_status(job_id, "running", "")
        for st in self.db.conn().execute("SELECT * FROM erasure_steps WHERE job_id=? AND status IN ('pending','failed','awaiting') ORDER BY idx", (job_id,)).fetchall():
            if st["status"] == "failed" and st["next_attempt_at"] and iso(self.clock.now()) < st["next_attempt_at"]:
                continue
            self._run_step(job_id, st, identifiers)
        return self._finish(job_id, pid, trigger)

    def run_due(self) -> List[JobView]:
        now = iso(self.clock.now())
        ids = [r["job_id"] for r in self.db.conn().execute(
            "SELECT job_id FROM erasure_jobs WHERE status IN ('planned','scheduled','running','partial','awaiting-processors','holding','blocked','incomplete') AND not_before<=? ORDER BY created_at", (now,))]
        return [self.run(j) for j in ids]

    def _defer(self, job_id: str, hours: int) -> None:
        with self.db.tx() as c:
            c.execute("UPDATE erasure_jobs SET not_before=? WHERE job_id=?", (iso(self.clock.now() + timedelta(hours=hours)), job_id))

    def _has_work(self, job_id: str) -> bool:
        return self.db.conn().execute("SELECT 1 FROM erasure_steps WHERE job_id=? AND status='pending'", (job_id,)).fetchone() is not None

    def _replan(self, job_id: str, pid: str, identifiers: Dict[str, str], trigger: str, withdrawn: List[str]) -> None:
        fresh = self.plan(pid, identifiers, trigger, withdrawn)
        with self.db.tx() as c:
            c.execute("DELETE FROM erasure_steps WHERE job_id=? AND status IN ('retain','skip','pending')", (job_id,))
            nxt = c.execute("SELECT COALESCE(MAX(idx), -1) + 1 AS n FROM erasure_steps WHERE job_id=?", (job_id,)).fetchone()["n"]
            # steps already done must not be repeated; drop fresh steps that duplicate a finished one
            done = {(r["store"], r["target"], r["fields"]) for r in c.execute("SELECT store, target, fields FROM erasure_steps WHERE job_id=? AND status IN ('done','awaiting')", (job_id,))}
            todo = [s for s in fresh if (s.store, s.target, json.dumps({"columns": s.columns, "older_than": s.older_than})) not in done or s.action in ("retain", "skip")]
            self._store_steps(c, job_id, todo, nxt)

    def _run_step(self, job_id: str, st: Any, identifiers: Dict[str, str]) -> None:
        idx, store_id = st["idx"], st["store"]
        spec = json.loads(st["fields"])
        store = self.inventory.stores[store_id]
        target = next(t for t in store.targets if t.name == st["target"])
        conn = self.connectors[store_id]
        attempts = int(st["attempts"]) + 1
        try:
            if isinstance(conn, ProcessorConnector):
                self._run_processor(job_id, st, conn, identifiers, spec)
                return
            n = conn.erase(target, identifiers, spec["columns"], spec["older_than"], delete_rows=(st["action"] == "delete"))
            left = conn.count(target, identifiers, spec["columns"] if st["action"] != "delete" else [f.column for f in target.fields], spec["older_than"])
            unresolved = conn.unresolved(target, identifiers)
            ok = left == 0 and unresolved == 0
            note = "verified: nothing left" if ok else (f"{left} row(s) still hold data" if left else "") + (f"; {unresolved} unparseable line(s) may mention this person" if unresolved else "")
            self._receipt(job_id, store_id, target.name, st["action"], n, ok, note.strip("; "))
            self._step(job_id, idx, "done" if ok else "failed", attempts, note, retry=not ok)
        except (ConnectorError, OSError, ValueError) as e:
            self._step(job_id, idx, "failed", attempts, f"{type(e).__name__}: {e}"[:300], retry=True)

    def _run_processor(self, job_id: str, st: Any, conn: ProcessorConnector, identifiers: Dict[str, str], spec: Dict[str, Any]) -> None:
        idx, attempts = st["idx"], int(st["attempts"]) + 1
        ack = st["detail"].split("ack=", 1)[1] if "ack=" in st["detail"] else ""
        if not ack:
            ack = conn.ask(job_id, identifiers, spec["columns"])
            self._step(job_id, idx, "awaiting", attempts, f"asked processor; ack={ack}")
            return
        if conn.done(ack):
            self._receipt(job_id, st["store"], st["target"], "processor", 1, True, f"confirmed by processor (ack {ack}); not independently verifiable")
            self._step(job_id, idx, "done", attempts, f"confirmed by processor; ack={ack}")
        else:
            self._step(job_id, idx, "awaiting", attempts, f"waiting for processor; ack={ack}")

    def _step(self, job_id: str, idx: int, status: str, attempts: int, detail: str, retry: bool = False) -> None:
        nxt = iso(self.clock.now() + _backoff(attempts)) if retry else None
        with self.db.tx() as c:
            c.execute("UPDATE erasure_steps SET status=?, attempts=?, detail=?, next_attempt_at=? WHERE job_id=? AND idx=?", (status, attempts, detail, nxt, job_id, idx))

    def _receipt(self, job_id: str, store: str, target: str, action: str, rows: int, verified: bool, note: str) -> None:
        with self.db.tx() as c:
            RECEIPTS.append(c, {"ts": iso(self.clock.now()), "job_id": job_id, "store": store, "target": target, "action": action,
                                "rows_affected": int(rows), "verified": int(verified), "note": note[:300]})

    def _set_status(self, job_id: str, status: str, message: str) -> None:
        with self.db.tx() as c:
            c.execute("UPDATE erasure_jobs SET status=? WHERE job_id=?", (status, job_id))

    def _scrub(self, job_id: str) -> None:
        with self.db.tx() as c:
            c.execute("UPDATE erasure_jobs SET identifiers='{}' WHERE job_id=?", (job_id,))

    def _finish(self, job_id: str, pid: str, trigger: str) -> JobView:
        rows = self.db.conn().execute("SELECT action, status FROM erasure_steps WHERE job_id=?", (job_id,)).fetchall()
        statuses = [(r["action"], r["status"]) for r in rows]
        if any(s == "failed" for _, s in statuses):
            self._set_status(job_id, "partial", "")
            return self.view(job_id, "some steps failed and will be retried")
        if any(s in ("pending", "awaiting") for _, s in statuses):
            self._set_status(job_id, "awaiting-processors", "")
            return self.view(job_id, "waiting for processors")
        if any(s == "skip" for _, s in statuses):
            self._set_status(job_id, "incomplete", "")
            return self.view(job_id, "some targets could not be matched; supply more identifiers and run again")
        if trigger in ("withdrawal", "erasure_request"):
            self._tombstone(job_id)                      # data is gone from live stores; remember it so a restored backup cannot bring it back
        retained = any(s == "retain" for _, s in statuses)
        if trigger == "erasure_request" and retained:
            self._set_status(job_id, "holding", "")
            self._defer(job_id, 24)
            return self.view(job_id, "erased what the law allows; the rest is held until its retention ends")
        with self.db.tx() as c:
            c.execute("UPDATE erasure_jobs SET status='completed', finished_at=?, identifiers='{}' WHERE job_id=?", (iso(self.clock.now()), job_id))
        if trigger == "erasure_request":
            self.identities.unlink(pid)
        return self.view(job_id)

    def _tombstone(self, job_id: str) -> None:
        tags = json.loads(self.db.conn().execute("SELECT subject_tags FROM erasure_jobs WHERE job_id=?", (job_id,)).fetchone()["subject_tags"])
        now = self.clock.now()
        with self.db.tx() as c:
            for tag in tags:
                c.execute("INSERT OR IGNORE INTO tombstones (lookup_tag, job_id, erased_at, expires_at) VALUES (?,?,?,?)",
                          (tag, job_id, iso(now), iso(now + timedelta(days=self.policy.tombstone_ttl_days))))

    # ------------------------------------------------------------------------------------------------ reading
    def view(self, job_id: str, message: str = "") -> JobView:
        c = self.db.conn()
        job = c.execute("SELECT job_id, status, trigger, pid FROM erasure_jobs WHERE job_id=?", (job_id,)).fetchone()
        steps = [{"idx": r["idx"], "store": r["store"], "target": r["target"], "action": r["action"], "status": r["status"], "columns": json.loads(r["fields"])["columns"],
                  "older_than": json.loads(r["fields"])["older_than"], "detail": r["detail"], "retain_until": r["retain_until"]}
                 for r in c.execute("SELECT * FROM erasure_steps WHERE job_id=? ORDER BY idx", (job_id,))]
        return JobView(job["job_id"], job["status"], job["trigger"], job["pid"], steps, message)

    def certificate(self, job_id: str) -> Dict[str, Any]:
        """A signed statement of what was erased, what was kept and why. Safe to hand to the person: it holds no identifiers."""
        v = self.view(job_id)
        c = self.db.conn()
        job = c.execute("SELECT * FROM erasure_jobs WHERE job_id=?", (job_id,)).fetchone()
        receipts = [dict(r) for r in c.execute("SELECT seq, ts, store, target, action, rows_affected, verified, note, hash FROM erasure_receipts WHERE job_id=? ORDER BY seq", (job_id,))]
        body = {"job_id": job_id, "pid": v.pid, "trigger": v.trigger, "status": v.status, "created_at": job["created_at"], "finished_at": job["finished_at"],
                "retained": [{"store": s["store"], "target": s["target"], "columns": s["columns"], "reason": s["detail"]} for s in v.steps if s["action"] == "retain"],
                "not_erased": [{"store": s["store"], "target": s["target"], "reason": s["detail"]} for s in v.steps if s["action"] == "skip"],
                "receipts": receipts}
        sig = hmac.new(self._key, canonical(body), hashlib.sha256).hexdigest()
        return {"certificate": body, "signature": sig, "algorithm": "HMAC-SHA-256"}

    def verify_certificate(self, cert: Dict[str, Any]) -> bool:
        try:
            expect = hmac.new(self._key, canonical(cert["certificate"]), hashlib.sha256).hexdigest()
            return hmac.compare_digest(expect, str(cert["signature"]))
        except (KeyError, TypeError, ValueError):
            return False

    def verify_receipts(self) -> Any:
        return RECEIPTS.verify(self.db.conn())

    def _safe_tag(self, name: str, value: str) -> str:
        try:
            return self.identities.tag(value, name)
        except (ValueError, TypeError):
            return ""

    # ------------------------------------------------------------------------------------------------ backups
    def replay_tombstones(self) -> Dict[str, int]:
        """After restoring a store from a backup, redo every erasure carried out since the backup was taken.

        Rows are matched by HMAC tag, so the tombstone list holds no readable identifiers. A row is touched only if it is
        older than the moment of that erasure (a person who signed up again afterwards keeps their new data), using each
        original step's cutoff. Tombstones expire after `tombstone_ttl_days`; set that at least as long as backups are kept.
        """
        now = iso(self.clock.now())
        with self.db.tx() as c:
            c.execute("DELETE FROM tombstones WHERE expires_at <= ?", (now,))
            tomb = [(r["lookup_tag"], r["job_id"], r["erased_at"]) for r in c.execute("SELECT lookup_tag, job_id, erased_at FROM tombstones")]
        out: Dict[str, int] = {}
        if not tomb:
            return out
        by_tag: Dict[str, List[Any]] = {}
        for tag, job, at in tomb:
            by_tag.setdefault(tag, []).append((job, at))
        steps: Dict[str, List[Any]] = {}
        for job in {j for _, j, _ in tomb}:
            steps[job] = [dict(r) for r in self.db.conn().execute(
                "SELECT store, target, action, fields FROM erasure_steps WHERE job_id=? AND status='done' AND action IN ('erase','delete')", (job,))]
        for store in self.inventory.stores.values():
            conn = self.connectors.get(store.id)
            if conn is None or store.kind == "processor":
                continue
            for target in store.targets:
                todo: Dict[Any, List[Any]] = {}
                for ref, rtags, tval in conn.tag_rows(target, self._safe_tag):
                    for t in rtags:
                        for job, at in by_tag.get(t, ()):
                            for st in steps.get(job, ()):
                                if st["store"] != store.id or st["target"] != target.name:
                                    continue
                                spec = json.loads(st["fields"])
                                if target.time_column:
                                    cutoff = min(spec["older_than"] or at, at)
                                    if tval is None or tval >= cutoff:
                                        continue            # newer than the erasure, or age unknown: leave it
                                key = (tuple(spec["columns"]), st["action"] == "delete")
                                todo.setdefault(key, []).append(ref)
                n = 0
                for (cols, delete), refs in todo.items():
                    n += conn.erase_refs(target, sorted(set(refs)), list(cols), delete)
                if n:
                    out[f"{store.id}.{target.name}"] = out.get(f"{store.id}.{target.name}", 0) + n
        return out
