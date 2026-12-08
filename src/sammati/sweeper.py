"""The retention sweeper: find people whose data has outlived its purpose and start erasure for them.

Run it from cron or a scheduler. It never deletes anything itself: it creates retention jobs (which give the person
`erasure_notice_hours` of notice, re-check at execution time that the data is still past retention, and leave receipts)
and then lets the erasure engine run whatever is due.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Dict, List

from .connectors import Connector, ConnectorError
from .db import Database
from .erasure import ErasureEngine, JobView
from .gate import Gate
from .identity import IdentityConflict, IdentityMap
from .inventory import Inventory
from .registry import Registry
from .timeutil import Clock, iso


@dataclass
class SweepReport:
    targets_checked: int = 0
    jobs_created: List[str] = field(default_factory=list)
    would_create: int = 0
    unknown_subjects: int = 0
    conflicts: int = 0
    errors: List[str] = field(default_factory=list)
    ran: List[JobView] = field(default_factory=list)
    logs_pruned: int = 0
    tombstones_purged: int = 0


class Sweeper:
    def __init__(self, db: Database, engine: ErasureEngine, identities: IdentityMap, registry: Registry, inventory: Inventory,
                 connectors: Dict[str, Connector], clock: Clock, gate: Gate) -> None:
        self.db, self.engine, self.identities, self.registry, self.inventory = db, engine, identities, registry, inventory
        self.connectors, self.clock, self.gate = connectors, clock, gate

    def sweep(self, execute: bool = True, per_target_limit: int = 500, dry_run: bool = False) -> SweepReport:
        """Find people whose data has outlived its purpose and plan erasure for them. `dry_run` only counts; it creates nothing and prunes nothing."""
        rep = SweepReport()
        now = self.clock.now()
        for store in self.inventory.stores.values():
            conn = self.connectors.get(store.id)
            if conn is None or store.kind == "processor":
                continue
            for target in store.targets:
                if not target.time_column:
                    continue
                groups: Dict[int, List[str]] = {}          # retention horizon in days -> columns that expire then
                for f in target.fields:
                    rets = [p.retention_days for pid_ in f.purposes if (p := self.registry.get(pid_)) is not None and p.retention_days is not None]
                    if rets:
                        groups.setdefault(max(rets), []).append(f.column)
                if not groups:
                    continue
                rep.targets_checked += 1
                for days, cols in sorted(groups.items()):
                    cutoff = iso(now - timedelta(days=days))
                    try:
                        subjects = conn.past(target, cutoff, cols, per_target_limit)
                    except ConnectorError as e:
                        rep.errors.append(f"{store.id}.{target.name}: {e}")
                        continue
                    for ids in subjects:
                        try:
                            pid = self.identities.resolve_any(ids)
                        except IdentityConflict:
                            rep.conflicts += 1
                            continue
                        if pid is None:
                            rep.unknown_subjects += 1       # never guess: no consent history means a human decides
                            continue
                        open_job = self.db.conn().execute(
                            "SELECT 1 FROM erasure_jobs WHERE pid=? AND trigger='retention' AND status NOT IN ('completed','cancelled')", (pid,)).fetchone()
                        if open_job:
                            continue
                        if dry_run:
                            if self.engine.has_work(self.engine.plan(pid, ids, "retention"), ids):
                                rep.would_create += 1
                            continue
                        jid = self.engine.create_job_if_work(pid, ids, "retention")
                        if jid:
                            rep.jobs_created.append(jid)
        if dry_run:
            return rep
        if execute:
            rep.ran = self.engine.run_due()
        rep.logs_pruned = self.gate.prune()
        with self.db.tx() as c:
            rep.tombstones_purged = c.execute("DELETE FROM tombstones WHERE expires_at <= ?", (iso(now),)).rowcount
            c.execute("DELETE FROM webhook_seen WHERE seen_at <= ?", (iso(now - timedelta(days=1)),))
        return rep
