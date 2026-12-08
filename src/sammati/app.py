"""The facade: open a work directory and get every component wired together.

    sm = Sammati.open("workdir")
    pid = sm.register_person({"email": "asha@example.com", "user_id": "u_1"})
    sm.grant({"email": "asha@example.com"}, "marketing_email", "web", {"method": "checkbox", "notice_id": "mk-v1"})
    sm.withdraw({"email": "asha@example.com", "user_id": "u_1"}, "marketing_email", "web")   # records it and erases what that purpose alone justified

Work directory layout (created by `sammati init`):

    sammati.toml    paths, policy overrides, identity settings
    registry.toml   purposes
    inventory.toml  stores, targets, fields
    keys/           master.key, receipt.key, webhook.secret, api_app.token, api_admin.token   (mode 0600)
    state/          sammati.db (ledger, identities, jobs, receipts, rights, breaches)
"""
from __future__ import annotations

import json
import os
import secrets
import tomllib
from typing import Any, Dict, List, Mapping, Optional, Sequence

from .breach import BreachRegister
from .connectors import Connector, ProcessorConnector, make_connector
from .db import Database
from .erasure import Blocker, ErasureEngine, JobView, Notifier
from .gate import Gate
from .identity import IdentityMap, load_or_create_key
from .inventory import Inventory, resolve_location
from .ledger import ConsentEvent, Ledger
from .legal import Policy
from .registry import Registry
from .rights import Rights
from .sweeper import Sweeper
from .timeutil import Clock, iso
from .webhook import ConsentManagerWebhook

CONFIG_TEMPLATE = """# Sammati work directory configuration.
[paths]
registry  = "registry.toml"
inventory = "inventory.toml"
state     = "state/sammati.db"
keys      = "keys"
outbox    = "state/outbox.jsonl"

[identity]
# The identifier that names a person in the consent ledger. Other identifiers are linked to it as aliases.
primary = "email"

[api]
bind = "127.0.0.1"
port = 8480

# [policy]    # override any default in sammati.legal.Policy, for example:
# rights_sla_days = 15
"""


class FileOutbox:
    """Writes notices (erasure notices, breach notices) as JSON lines for your mailer or SMS sender to pick up and delete.

    The lines contain the identifiers needed to reach the person. Treat the file as personal data: mode 0600, short life.
    """

    def __init__(self, path: str) -> None:
        self.path = path

    def __call__(self, event: Dict[str, Any]) -> None:
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, sort_keys=True) + "\n")


def init_workdir(path: str, registry_toml: str, inventory_toml: str, config_toml: Optional[str] = None) -> None:
    """Create a work directory with fresh keys. Refuses to touch an existing sammati.toml."""
    os.makedirs(path, exist_ok=True)
    cfg = os.path.join(path, "sammati.toml")
    if os.path.exists(cfg):
        raise FileExistsError(f"{cfg} already exists; refusing to overwrite")
    for name, text in (("registry.toml", registry_toml), ("inventory.toml", inventory_toml), ("sammati.toml", config_toml or CONFIG_TEMPLATE)):
        with open(os.path.join(path, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    keys = os.path.join(path, "keys")
    os.makedirs(keys, mode=0o700, exist_ok=True)
    for k in ("master.key", "receipt.key", "webhook.secret"):
        load_or_create_key(os.path.join(keys, k))
    for k in ("api_app.token", "api_admin.token"):
        p = os.path.join(keys, k)
        if not os.path.exists(p):
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(secrets.token_urlsafe(32))
    os.makedirs(os.path.join(path, "state"), exist_ok=True)


class Sammati:
    def __init__(self, workdir: str, clock: Optional[Clock] = None, notifier: Optional[Notifier] = None, blockers: Sequence[Blocker] = (),
                 processors: Optional[Mapping[str, ProcessorConnector]] = None) -> None:
        self.workdir = os.path.realpath(workdir)
        cfg_path = os.path.join(self.workdir, "sammati.toml")
        if not os.path.exists(cfg_path):
            raise FileNotFoundError(f"{cfg_path} not found; run `sammati init` first")
        with open(cfg_path, "rb") as fh:
            self.config: Dict[str, Any] = tomllib.load(fh)
        paths = {"registry": "registry.toml", "inventory": "inventory.toml", "state": "state/sammati.db", "keys": "keys", "outbox": "state/outbox.jsonl", **self.config.get("paths", {})}
        self.policy = Policy.from_dict(self.config.get("policy", {}))
        self.primary = str(self.config.get("identity", {}).get("primary", "email"))
        self.clock = clock or Clock()
        with open(resolve_location(self.workdir, paths["registry"]), encoding="utf-8") as fh:
            self.registry = Registry.from_toml(fh.read())
        with open(resolve_location(self.workdir, paths["inventory"]), encoding="utf-8") as fh:
            self.inventory = Inventory.from_toml(fh.read(), self.registry)
        errs = self.registry.errors + self.inventory.errors
        if errs:
            raise ValueError("configuration has errors:\n" + "\n".join(f"  {i.where}: {i.message}" for i in errs))
        keys = resolve_location(self.workdir, paths["keys"])
        self.db = Database(resolve_location(self.workdir, paths["state"]))
        self.identities = IdentityMap(self.db, load_or_create_key(os.path.join(keys, "master.key")), self.clock)
        self.ledger = Ledger(self.db, self.registry, self.identities, self.clock, self.policy)
        self.gate = Gate(self.db, self.registry, self.ledger, self.identities, self.clock, self.policy)
        self.rights = Rights(self.db, self.clock, self.policy)
        self.breaches = BreachRegister(self.db, self.clock, self.policy)
        self.connectors: Dict[str, Connector] = {}
        for sid, store in self.inventory.stores.items():
            if store.kind == "processor":
                if processors and sid in processors:
                    self.connectors[sid] = processors[sid]
            else:
                self.connectors[sid] = make_connector(store, resolve_location(self.workdir, store.location))
        self.outbox = FileOutbox(resolve_location(self.workdir, paths["outbox"]))
        self.erasure = ErasureEngine(self.db, self.registry, self.inventory, self.identities, self.ledger, self.connectors, self.clock, self.policy,
                                     load_or_create_key(os.path.join(keys, "receipt.key")), notifier or self.outbox, blockers)
        self.sweeper = Sweeper(self.db, self.erasure, self.identities, self.registry, self.inventory, self.connectors, self.clock, self.gate)
        self.webhook = ConsentManagerWebhook(self.db, self.ledger, self.identities, self.registry, self.clock, self.policy,
                                             load_or_create_key(os.path.join(keys, "webhook.secret")), on_withdraw=self._webhook_withdrawal)
        self._keys_dir = keys

    @classmethod
    def open(cls, workdir: str, **kw: Any) -> Sammati:
        return cls(workdir, **kw)

    def token(self, role: str) -> str:
        with open(os.path.join(self._keys_dir, f"api_{role}.token"), encoding="utf-8") as fh:
            return fh.read().strip()

    # ------------------------------------------------------------------------------------------------ people and consent
    def _ids(self, identifiers: Mapping[str, str]) -> Dict[str, str]:
        return {k: v for k, v in identifiers.items() if isinstance(v, str) and v.strip()}

    def register_person(self, identifiers: Mapping[str, str], age_class: str = "adult") -> str:
        return self.identities.register(self._ids(identifiers), age_class)

    def grant(self, identifiers: Mapping[str, str], purpose: str, channel: str, evidence: Dict[str, Any], age_class: str = "adult",
              valid_days: Optional[int] = None) -> ConsentEvent:
        pid = self.register_person(identifiers, age_class)
        return self.ledger.grant(pid, purpose, channel, evidence, valid_days)

    def withdraw(self, identifiers: Mapping[str, str], purpose: str, channel: str, erase: bool = True) -> Dict[str, Any]:
        pid = self.identities.resolve_any(self._ids(identifiers))
        if pid is None:
            return {"event": None, "job": None, "message": "unknown person"}
        ev = self.ledger.withdraw(pid, purpose, channel)
        job = None
        if ev is not None and erase:
            jid = self.erasure.create_job(pid, self._ids(identifiers), "withdrawal", withdrawn=[purpose])
            job = self.erasure.run(jid)
        return {"event": ev, "job": job, "message": "withdrawn" if ev else "no live consent to withdraw"}

    def _webhook_withdrawal(self, pid: str, purpose: str, identifiers: Dict[str, str]) -> None:
        jid = self.erasure.create_job(pid, identifiers, "withdrawal", withdrawn=[purpose])
        self.erasure.run(jid)

    def erase_person(self, identifiers: Mapping[str, str], run: bool = True) -> JobView:
        """Handle an erasure request (Act s.12(3)): erase everything except what a legal obligation requires us to keep."""
        ids = self._ids(identifiers)
        pid = self.identities.resolve_any(ids)
        if pid is None:
            raise KeyError("unknown person: nothing to erase, or already erased and unlinked")
        jid = self.erasure.create_job(pid, ids, "erasure_request")
        return self.erasure.run(jid) if run else self.erasure.view(jid)

    def access_report(self, identifiers: Mapping[str, str]) -> Dict[str, Any]:
        """A summary for a Data Principal's right to information (Act s.11): what we hold, why, who else sees it. No raw values."""
        ids = self._ids(identifiers)
        pid = self.identities.resolve_any(ids)
        if pid is None:
            raise KeyError("unknown person")
        consents = [{"purpose": s.purpose, "state": s.state, "since": s.since, "version": s.version} for s in self.ledger.active(pid)]
        holds: List[Dict[str, Any]] = []
        processors = set()
        for store in self.inventory.stores.values():
            conn = self.connectors.get(store.id)
            if conn is None or store.kind == "processor":
                if store.kind == "processor":
                    processors.add(store.id)
                continue
            for t in store.targets:
                n = conn.count(t, ids, [f.column for f in t.fields])
                if n:
                    holds.append({"store": store.id, "target": t.name, "rows": n, "fields": [{"column": f.column, "category": f.category, "purposes": list(f.purposes)} for f in t.fields]})
            processors.update(store.processors)
        purposes = [{"id": p.id, "title": p.title, "description": p.description, "basis": p.basis, "retention_days": p.retention_days}
                    for p in self.registry.purposes.values() if any(p.id in f.purposes for _, _, f in self.inventory.fields_for_purpose(p.id))]
        return {"generated_at": iso(self.clock.now()), "pid": pid, "consents": consents, "data_held": holds, "purposes": purposes, "shared_with_processors": sorted(processors),
                "recent_access": self.gate.recent(pid, 20), "open_rights_requests": [r.id for r in self.rights.open_requests() if r.pid == pid]}

    def close(self) -> None:
        self.db.close()


__all__ = ["Sammati", "init_workdir", "FileOutbox", "CONFIG_TEMPLATE"]
