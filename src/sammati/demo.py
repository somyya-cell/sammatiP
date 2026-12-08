"""A synthetic online shop, used by the demo command, the tests and the evaluation.

Everything here is invented: names come from short lists, emails use the reserved example.com domain, and phone, Aadhaar
and PAN-shaped values are generated from a seeded random generator (Aadhaar-shaped values carry a valid Verhoeff check
digit, because the point is to test detection). A generated number can coincide with a real one by chance; no real
person's data is used anywhere.

The purposes and retention periods below are illustrative. Which ones apply to a real business, and for how long, is a
question for that business and its advisers.
"""
from __future__ import annotations

import json
import os
import random
import sqlite3
from datetime import timedelta, UTC
from typing import Any, Dict, List, Sequence, Tuple

from .app import Sammati, init_workdir
from .detectors import verhoeff_check_digit
from .timeutil import Clock, iso

REGISTRY_TOML = '''
[[purpose]]
id = "account"
version = 1
title = "Run your account"
description = "We keep your name, email and phone so you can sign in, and so we can reach you about your account."
basis = "legitimate_use"
basis_ref = "s7(a): data you gave us voluntarily for this purpose"
data_fields = ["email", "name", "phone"]
retention_days = 1095

[[purpose]]
id = "order_fulfilment"
version = 1
title = "Deliver your orders"
description = "We use your name, address, phone and email to pack, ship and deliver the orders you place, and to handle returns."
basis = "legitimate_use"
basis_ref = "s7(a): data you gave us voluntarily for this purpose"
data_fields = ["name", "shipping_address", "phone", "email"]
retention_days = 365

[[purpose]]
id = "tax_records"
version = 1
title = "Keep invoices for tax"
description = "We keep invoice details (name, email, amount) for the period the law requires us to keep accounts."
basis = "legal_obligation"
basis_ref = "ILLUSTRATIVE: accounting and tax record-keeping law; confirm the provision and the period with your advisers"
data_fields = ["name", "email", "amount"]
retention_days = 2920

[[purpose]]
id = "marketing_email"
version = 1
title = "Offers by email"
description = "We email you offers on products similar to ones you bought, until you stop them. You can stop at any time from any email."
basis = "consent"
data_fields = ["email", "name", "segment"]
notice_id = "mk-v1"
languages = ["en", "hi"]

[[purpose]]
id = "product_analytics"
version = 1
title = "Improve the app"
description = "We record which screens you open, tied to a device id, to find and fix confusing screens. We do not use this for advertising."
basis = "consent"
data_fields = ["user_id", "device_id", "page"]
flags = ["tracking"]
notice_id = "an-v1"
retention_days = 395
'''

INVENTORY_TOML = '''
[[store]]
id = "shop_db"
kind = "sqlite"
location = "data/shop.db"
owner = "platform team"
description = "Primary transactional database"

  [[store.target]]
  name = "users"
  match = { email = "email", user_id = "id" }
  time_column = "last_active_at"
    [[store.target.field]]
    column = "email"
    purposes = ["account", "marketing_email"]
    category = "contact"
    [[store.target.field]]
    column = "name"
    purposes = ["account"]
    category = "identity"
    [[store.target.field]]
    column = "phone"
    purposes = ["account"]
    category = "contact"

  [[store.target]]
  name = "orders"
  match = { email = "email", user_id = "user_id" }
  time_column = "created_at"
    [[store.target.field]]
    column = "email"
    purposes = ["order_fulfilment", "tax_records"]
    category = "contact"
    [[store.target.field]]
    column = "name"
    purposes = ["order_fulfilment", "tax_records"]
    category = "identity"
    [[store.target.field]]
    column = "shipping_address"
    purposes = ["order_fulfilment"]
    category = "location"
    [[store.target.field]]
    column = "amount"
    purposes = ["tax_records"]
    category = "financial"

  [[store.target]]
  name = "marketing_prefs"
  match = { email = "email" }
  time_column = "created_at"
  row_policy = "delete"
    [[store.target.field]]
    column = "email"
    purposes = ["marketing_email"]
    category = "contact"
    [[store.target.field]]
    column = "segment"
    purposes = ["marketing_email"]
    category = "preference"

[[store]]
id = "analytics"
kind = "jsonl"
location = "data/analytics.jsonl"
owner = "growth team"

  [[store.target]]
  name = "events"
  match = { user_id = "user_id" }
  time_column = "ts"
  row_policy = "delete"
    [[store.target.field]]
    column = "user_id"
    purposes = ["product_analytics"]
    category = "identifier"
    [[store.target.field]]
    column = "device_id"
    purposes = ["product_analytics"]
    category = "identifier"
    [[store.target.field]]
    column = "page"
    purposes = ["product_analytics"]
    category = "behaviour"

[[store]]
id = "mail_export"
kind = "csv"
location = "data/marketing_export.csv"
owner = "marketing team"

  [[store.target]]
  name = "audience"
  match = { email = "email" }
  time_column = "added_at"
  row_policy = "delete"
    [[store.target.field]]
    column = "email"
    purposes = ["marketing_email"]
    category = "contact"
    [[store.target.field]]
    column = "name"
    purposes = ["marketing_email"]
    category = "identity"

[[store]]
id = "mailer_saas"
kind = "processor"
owner = "marketing team"
processors = ["MailerSaaS Pvt Ltd (fictional)"]

  [[store.target]]
  name = "audience"
    [[store.target.field]]
    column = "email"
    purposes = ["marketing_email"]
    category = "contact"
'''

FIRST = ["Asha", "Ravi", "Meera", "Karan", "Divya", "Imran", "Neha", "Arjun", "Sana", "Vikram", "Lata", "Rohan", "Pooja", "Farhan", "Tara", "Nikhil"]
LAST = ["Iyer", "Sharma", "Nair", "Khan", "Das", "Patel", "Reddy", "Singh", "Menon", "Gupta", "Bose", "Joshi"]
STREETS = ["MG Road", "Park Street", "Brigade Lane", "Lake View", "Temple Road", "Station Road", "Market Cross"]
CITIES = ["Pune", "Kochi", "Jaipur", "Indore", "Patna", "Mysuru"]


def synthetic_aadhaar(rng: random.Random) -> str:
    body = str(rng.randint(2, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(10))
    return body + str(verhoeff_check_digit(body))


def synthetic_pan(rng: random.Random) -> str:
    up = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return "".join(rng.choice(up) for _ in range(3)) + "P" + rng.choice(up) + "".join(str(rng.randint(0, 9)) for _ in range(4)) + rng.choice(up)


def synthetic_phone(rng: random.Random) -> str:
    return "+91 " + str(rng.randint(6, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(9))


def build_demo(workdir: str, clock: Clock, users: int = 40, seed: int = 7) -> Dict[str, Any]:
    """Create a work directory, a shop database with synthetic customers, consents, analytics, an audience file and some shadow data."""
    rng = random.Random(seed)
    init_workdir(workdir, REGISTRY_TOML, INVENTORY_TOML)
    data = os.path.join(workdir, "data")
    os.makedirs(data, exist_ok=True)
    now = clock.now()
    people: List[Dict[str, str]] = []
    db = sqlite3.connect(os.path.join(data, "shop.db"))
    db.executescript("""
        CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT, name TEXT, phone TEXT, created_at TEXT, last_active_at TEXT);
        CREATE TABLE orders (id TEXT PRIMARY KEY, user_id TEXT, email TEXT, name TEXT, shipping_address TEXT, amount REAL, created_at TEXT);
        CREATE TABLE marketing_prefs (email TEXT, segment TEXT, created_at TEXT);
    """)
    analytics: List[str] = []
    audience = ["email,name,added_at"]
    for i in range(users):
        first, last = rng.choice(FIRST), rng.choice(LAST)
        uid, email, name = f"u_{i:04d}", f"{first}.{last}.{i}@example.com".lower(), f"{first} {last}"
        phone = synthetic_phone(rng)
        joined = now - timedelta(days=rng.randint(30, 3650))
        active = now - timedelta(days=rng.randint(0, 1500))
        db.execute("INSERT INTO users VALUES (?,?,?,?,?,?)", (uid, email, name, phone, iso(joined), iso(max(active, joined))))
        for k in range(rng.randint(0, 3)):
            when = joined + timedelta(days=rng.randint(0, max(1, (now - joined).days)))
            addr = f"{rng.randint(1, 99)}, {rng.choice(STREETS)}, {rng.choice(CITIES)}"
            db.execute("INSERT INTO orders VALUES (?,?,?,?,?,?,?)", (f"o_{i:04d}_{k}", uid, email, name, addr, round(rng.uniform(199, 9999), 2), iso(when)))
        people.append({"email": email, "user_id": uid, "name": name})
    db.commit()
    sm = Sammati.open(workdir, clock=clock)
    child_idx = users - 1
    for i, p in enumerate(people):
        ids = {"email": p["email"], "user_id": p["user_id"]}
        age = "child" if i == child_idx else "adult"
        sm.register_person(ids, age)
        if i != child_idx and rng.random() < 0.6:
            sm.grant(ids, "marketing_email", "web", {"method": "checkbox", "notice_id": "mk-v1", "language": "en"})
            audience.append(f"{p['email']},{p['name']},{iso(now - timedelta(days=rng.randint(1, 400)))}")
            db.execute("INSERT INTO marketing_prefs VALUES (?,?,?)", (p["email"], rng.choice(["new", "loyal", "lapsed"]), iso(now - timedelta(days=rng.randint(1, 400)))))
        if i != child_idx and rng.random() < 0.5:
            sm.grant(ids, "product_analytics", "app", {"method": "toggle", "notice_id": "an-v1", "language": "en"})
            for _ in range(rng.randint(2, 6)):
                event = {"user_id": p["user_id"], "device_id": f"d_{rng.randint(0, 65535):04x}", "page": rng.choice(["home", "cart", "checkout", "search", "help"]),
                         "ts": iso(now - timedelta(days=rng.randint(0, 600)))}
                analytics.append(json.dumps(event, separators=(",", ":")))
    db.commit()
    db.close()
    with open(os.path.join(data, "analytics.jsonl"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(analytics) + "\n")
    with open(os.path.join(data, "marketing_export.csv"), "w", encoding="utf-8", newline="") as fh:
        fh.write("\n".join(audience) + "\n")
    # Shadow data nobody declared: a debug log and a forgotten export.
    shadow = os.path.join(workdir, "shadow")
    os.makedirs(shadow, exist_ok=True)
    victim = people[1]
    with open(os.path.join(shadow, "app-debug.log"), "w", encoding="utf-8") as fh:
        fh.write(f"{iso(now)} INFO order placed by {victim['email']} phone {synthetic_phone(rng)}\n")
        fh.write(f"{iso(now)} DEBUG kyc payload aadhaar={synthetic_aadhaar(rng)} pan={synthetic_pan(rng)}\n")
        fh.write(f"{iso(now)} DEBUG refund to upi {victim['name'].split()[0].lower()}@okaxis for order o_0001_0\n")
        fh.write(f"{iso(now)} INFO health check ok request_id 8f3a1c20 latency_ms 12\n")
    with open(os.path.join(shadow, "old_customers.csv"), "w", encoding="utf-8", newline="") as fh:
        fh.write("customer,contact,tax_id,note\n")
        for p in people[:6]:
            fh.write(f"{p['name']},{synthetic_phone(rng)},{synthetic_pan(rng)},vip customer\n")
    sm.close()
    return {"workdir": workdir, "people": people, "child": people[child_idx], "users": users}


def _pid(sm: Sammati, ids: Dict[str, str]) -> str:
    pid = sm.identities.resolve_any(ids)
    if pid is None:
        raise LookupError("demo person is not registered")
    return pid


def ids_of(p: Dict[str, str]) -> Dict[str, str]:
    return {"email": p["email"], "user_id": p["user_id"]}


def pair(people: List[Dict[str, str]], i: int) -> Tuple[Dict[str, str], Dict[str, str]]:
    p = people[i]
    return {"email": p["email"], "user_id": p["user_id"]}, p


class FakeProcessor:
    """A stand-in for a third-party processor (the mailer). Confirms erasure after `polls_needed` status checks; can be told to fail."""

    def __init__(self, polls_needed: int = 1, fail_requests: int = 0) -> None:
        self.polls_needed, self.fail_requests = polls_needed, fail_requests
        self.requests: List[Dict[str, Any]] = []
        self._polls: Dict[str, int] = {}

    def request(self, job_id: str, identifiers: Dict[str, str], columns: Sequence[str]) -> str:
        if self.fail_requests > 0:
            self.fail_requests -= 1
            raise OSError("processor unreachable")
        ack = f"ack_{len(self.requests) + 1}"
        self.requests.append({"job": job_id, "identifiers": dict(identifiers), "columns": list(columns), "ack": ack})
        return ack

    def confirm(self, ack: str) -> bool:
        self._polls[ack] = self._polls.get(ack, 0) + 1
        return self._polls[ack] > self.polls_needed

    def connector(self, store: Any) -> Any:
        from .connectors import ProcessorConnector
        return ProcessorConnector(store, self.request, self.confirm)


def open_demo(workdir: str, clock: Clock, processor: FakeProcessor | None = None) -> Sammati:
    """Open a demo work directory with the fake processor wired in as the mailer."""
    proc = processor or FakeProcessor()
    sm = Sammati.open(workdir, clock=clock)
    sm.connectors["mailer_saas"] = proc.connector(sm.inventory.stores["mailer_saas"])
    return sm


# ------------------------------------------------------------------------------------------------ guided walkthrough
def _say(title: str) -> None:
    print(f"\n== {title}")


def run_walkthrough(workdir: str | None = None) -> int:
    """The `sammati demo` command: every step uses the synthetic shop and a fixed clock, so the output is repeatable."""
    import json
    import shutil
    import tempfile
    from datetime import datetime

    from .discover import discover
    from .report import posture
    from .timeutil import FixedClock

    clock = FixedClock(datetime(2026, 12, 7, 9, 0, tzinfo=UTC))
    tmp = None
    if workdir is None:
        tmp = tempfile.mkdtemp(prefix="sammati-demo-")
        workdir = os.path.join(tmp, "shop")
    info = build_demo(workdir, clock, users=40)
    proc = FakeProcessor(polls_needed=1)
    sm = open_demo(workdir, clock, proc)
    people = info["people"]
    print("Sammati demo: a synthetic shop, 40 invented customers, a fixed date of 2026-12-07. Nothing here is real data.")
    try:
        _say("1. Find personal data nobody declared")
        rep = discover(workdir, sm.inventory, sm.workdir)
        for f in rep.shadow:
            print(f"  SHADOW {f.kind:<7} {f.store} :: {f.location}  {f.count}x  e.g. {', '.join(f.samples[:2])}")
        print(f"  {len(rep.shadow)} undeclared finding(s); {sum(1 for f in rep.findings if f.declared)} declared")

        _say("2. A customer withdraws marketing consent")
        who = next(p for p in people if sm.ledger.status(_pid(sm, {"email": p["email"]}), "marketing_email").usable)
        ids = {"email": who["email"], "user_id": who["user_id"]}
        pid = _pid(sm, ids)
        r = sm.withdraw(ids, "marketing_email", "web")
        job = r["job"]
        print(f"  status {job.status}")
        for s in job.steps:
            print(f"    {s['store'] + '.' + s['target']:<26} {s['action']:<9} {s['status']:<9} {s['detail'][:60]}")
        clock.advance(minutes=5)
        sm.erasure.run_due()
        clock.advance(minutes=30)
        sm.erasure.run_due()
        job = sm.erasure.view(job.job_id)
        print(f"  after the processor confirmed: {job.status}")
        cert = sm.erasure.certificate(job.job_id)
        print(f"  signed certificate verifies: {sm.erasure.verify_certificate(cert)}; it names no identifiers: {who['email'] not in json.dumps(cert)}")
        print(f"  gate now says: {sm.gate.check(pid, 'marketing_email', ['email'], 'campaign-job').reason}")

        _say("3. Another customer asks to be erased")
        victim = next(p for p in people if p is not who and sm.erasure.has_work(
            sm.erasure.plan(_pid(sm, {"email": p["email"]}), ids_of(p), "erasure_request"), ids_of(p)))
        vids = {"email": victim["email"], "user_id": victim["user_id"]}
        job = sm.erase_person(vids)
        print(f"  status {job.status}")
        for s in job.steps:
            if s["action"] in ("retain", "skip"):
                print(f"    kept: {s['store']}.{s['target']} {','.join(s['columns'])} - {s['detail']}")
        for _ in range(3):
            clock.advance(minutes=30)
            sm.erasure.run_due()
        job = sm.erasure.view(job.job_id)
        print(f"  after the processor confirmed: {job.status}; the person is unlinked from the ledger: {sm.identities.resolve_any(vids) is None}")

        _say("4. Tampering is detectable")
        copy = os.path.join(sm.workdir, "state", "tampered.db")
        sm.db.conn().execute("PRAGMA wal_checkpoint(TRUNCATE)")
        shutil.copy(sm.db.path, copy)
        raw = sqlite3.connect(copy)
        raw.row_factory = sqlite3.Row
        for (name,) in raw.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall():
            raw.execute(f"DROP TRIGGER {name}")                       # what an attacker with file access would do first
        raw.execute("UPDATE consent_events SET action='grant' WHERE seq=(SELECT MAX(seq) FROM consent_events WHERE action='withdraw')")
        raw.commit()
        from .ledger import TABLE as LEDGER_TABLE
        res = LEDGER_TABLE.verify(raw)
        print(f"  edited a withdrawal into a grant on a copy: verify says ok={res.ok}, first bad row {res.first_bad_seq}")
        raw.close()
        os.remove(copy)
        print(f"  the real ledger: ok={sm.ledger.verify().ok}")

        _say("5. Posture")
        p = posture(sm)
        print(f"  people {p['people']}, chains ok {all(v['ok'] for v in p['chains'].values())}, tombstones {p['tombstones']}, overall ok {p['ok']}")
        print("\nNot legal advice. Retention periods, purposes and the processor here are illustrative.")
        return 0
    finally:
        sm.close()
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
