"""Synthetic evaluation: how well discovery finds identifiers, and whether erasure and tamper-evidence hold their promises.

Everything is generated: no real person's data, and the numbers describe these generated corpora, nothing else. Detector
rules were adjusted after looking at errors on `dev`. `holdout` uses different wording, formats and UPI handles, but it was
written by the same author in the same sitting, and a few of its errors were seen while choosing rules, so it is a second
synthetic corpus and not a blind test. The decoys are chosen to hurt: random 12-digit ids (about 1 in 10 passes the Verhoeff check
and is indistinguishable from an Aadhaar number by structure alone), look-alike PANs, timestamps and order ids.
"""
from __future__ import annotations

import json
import math
import os
import random
import shutil
import sqlite3
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime, UTC
from typing import Any, Dict, List, Sequence, Tuple

from .detectors import KINDS, UPI_HANDLES, find_all, verhoeff_check_digit, verhoeff_valid
from .timeutil import FixedClock

Sample = Tuple[str, List[Tuple[str, str]]]          # (line of text, [(kind, exact matched text)])


def wilson(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, (c - m) / d), min(1.0, (c + m) / d))


# ------------------------------------------------------------------------------------------------ corpus generation
def _digits(r: random.Random, n: int) -> str:
    return "".join(str(r.randint(0, 9)) for _ in range(n))


def _aadhaar(r: random.Random) -> str:
    body = str(r.randint(2, 9)) + _digits(r, 10)
    return body + str(verhoeff_check_digit(body))


def _bad_12(r: random.Random) -> str:
    while True:
        v = str(r.randint(2, 9)) + _digits(r, 11)
        if not verhoeff_valid(v):
            return v


def _good_12_unrelated(r: random.Random) -> str:
    return _aadhaar(r)           # a valid-checksum 12-digit id: structurally identical to an Aadhaar number


def _pan(r: random.Random) -> str:
    up = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return "".join(r.choice(up) for _ in range(3)) + r.choice("PCHFAT") + r.choice(up) + _digits(r, 4) + r.choice(up)


def _bad_pan(r: random.Random) -> str:
    up = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return "".join(r.choice(up) for _ in range(3)) + r.choice("DEIKMNOQRSUVWXYZ") + r.choice(up) + _digits(r, 4) + r.choice(up)


def _phone_digits(r: random.Random) -> str:
    return str(r.randint(6, 9)) + _digits(r, 9)


def _name(r: random.Random) -> str:
    return r.choice(["asha", "ravi", "meera", "karan", "divya", "imran", "neha", "arjun", "sana", "vikram"]) + r.choice(["", ".", "_"]) + r.choice(["iyer", "nair", "khan", "das", "patel", "reddy", "bose"]) + str(r.randint(1, 99))


def _gen(r: random.Random, split: str, n: int) -> List[Sample]:
    dev = split == "dev"
    out: List[Sample] = []
    handles = UPI_HANDLES[:12] if dev else UPI_HANDLES[8:] + ("ikwik", "axl", "abfspay")
    for _ in range(n):
        a = _aadhaar(r)
        fmt = r.choice(["spaced", "dashed", "plain"] if dev else ["spaced", "plain", "plain", "dashed"])
        shown = {"spaced": f"{a[:4]} {a[4:8]} {a[8:]}", "dashed": f"{a[:4]}-{a[4:8]}-{a[8:]}", "plain": a}[fmt]
        tpl = r.choice(["aadhaar: {v}", "kyc ok uid={v}", '{{"aadhaar":"{v}"}}', "customer id proof {v} verified"] if dev else
                       ["Aadhaar number {v} submitted", "doc=AADHAAR value={v}", "ekyc payload {v} accepted", "{v} (uidai)"])
        out.append((tpl.format(v=shown), [("aadhaar", shown)]))
        p = _pan(r)
        tpl = r.choice(["PAN {v}", "pan_no={v}", "tax id: {v}", "invoice holder {v}"] if dev else ["Permanent Account Number {v}", "{v} filed", "gst-kyc pan:{v}", "customer ({v})"])
        out.append((tpl.format(v=p), [("pan", p)]))
        u = f"{_name(r)}@{r.choice(handles)}"
        tpl = r.choice(["pay to {v}", "vpa={v}", "refund {v} done", "upi id {v}"] if dev else ["collect request sent to {v}", "payee: {v}", "{v} approved", "settled via {v} today"])
        out.append((tpl.format(v=u), [("upi", u)]))
        ph = _phone_digits(r)
        form = r.choice(["+91 {a} {b}", "+91-{a}{b}", "0{a}{b}", "{a}{b}"] if dev else ["+91{a}{b}", "+91 {a}{b}", "0091 {a} {b}", "{a} {b}"])
        shown = form.format(a=ph[:5], b=ph[5:])
        tpl = r.choice(["phone: {v}", "call {v}", "mobile={v}", "ph {v}"] if dev else ["contact number {v}", "whatsapp {v}", "reach me on {v}", "tel {v} (alt)"])
        out.append((tpl.format(v=shown), [("phone", shown)]))
        e = f"{_name(r)}@{r.choice(['example.com', 'mail.example.org', 'corp.example.in', 'example.co.in'])}"
        tpl = r.choice(["email {v}", "from: {v}", "contact={v}", "sent to {v} ok"] if dev else ["Reply-To: {v}", "cc {v}, ops", "user <{v}> signed in", "unsubscribe {v}"])
        out.append((tpl.format(v=e), [("email", e)]))
    # decoys: every one of these should produce no hit
    for _ in range(n * 2):
        c = r.randint(0, 11)
        if c == 0:
            line = (f"order {_bad_12(r)} shipped" if dev else f"txn ref {_bad_12(r)} settled")
        elif c == 1:
            line = f"ts={r.randint(10**12, 10**13 - 1)} event=click" if dev else f"epoch_ms {r.randint(10**12, 10**13 - 1)}"
        elif c == 2:
            line = f"order id {_phone_digits(r)} created" if dev else f"invoice no {_phone_digits(r)}"
        elif c == 3:
            line = f"sku {_bad_pan(r)} restocked" if dev else f"part code {_bad_pan(r)}"
        elif c == 4:
            line = f"trace {_hex(r, 8)}-{_hex(r, 4)}-{_hex(r, 4)}-{_hex(r, 4)}-{_hex(r, 12)}" if dev else f"sha256 {_hex(r, 64)}"
        elif c == 5:
            line = f"client {r.randint(1, 255)}.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)} connected" if dev else f"upstream 10.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)}:8080"
        elif c == 6:
            line = "@property\n    def name(self):" if dev else "@app.route('/health')"
        elif c == 7:
            line = f"user@localhost {r.randint(1, 99)}" if dev else f"deploy@build-{r.randint(1, 99)} finished"
        elif c == 8:
            line = f"card {_digits(r, 4)} {_digits(r, 4)} {_digits(r, 4)} {_digits(r, 4)}" if dev else f"pincode {r.randint(110001, 855117)} zone"
        elif c == 9:
            line = f"build v{r.randint(1, 9)}.{r.randint(0, 20)}.{r.randint(0, 99)} ok" if dev else f"{r.randint(2020, 2026)}-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}T10:00:00Z tick"
        elif c == 10:
            line = f"price {r.randint(100, 99999)} paid" if dev else f"qty {r.randint(1, 9999)} units"
        else:
            line = f"ref {_good_12_unrelated(r)} cleared" if dev else r.choice([f"settlement no {_good_12_unrelated(r)} posted", f"id {_good_12_unrelated(r)} released",
                                                                               f"UTR {_good_12_unrelated(r)} credited", f"batch {_good_12_unrelated(r)} done"])   # the hard decoy: a valid-checksum 12-digit id
        out.append((line, []))
    r.shuffle(out)
    return out


def _hex(r: random.Random, n: int) -> str:
    return "".join(r.choice("0123456789abcdef") for _ in range(n))


@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    def row(self) -> Dict[str, Any]:
        p_n, r_n = self.tp + self.fp, self.tp + self.fn
        pl, ph = wilson(self.tp, p_n)
        rl, rh = wilson(self.tp, r_n)
        return {"tp": self.tp, "fp": self.fp, "fn": self.fn, "precision": round(self.tp / p_n, 3) if p_n else None, "precision_ci95": [round(pl, 3), round(ph, 3)],
                "recall": round(self.tp / r_n, 3) if r_n else None, "recall_ci95": [round(rl, 3), round(rh, 3)]}


def eval_discovery(split: str, n: int = 150, seed: int = 0, high_only: bool = False) -> Dict[str, Any]:
    r = random.Random({"dev": 1101, "holdout": 90210}[split] + seed)
    per: Dict[str, Counts] = {k: Counts() for k in KINDS}
    total = Counts()
    misses: List[str] = []
    fps: List[str] = []
    for text, truth in _gen(r, split, n):
        hits = [(h.kind, h.text) for h in find_all(text) if (not high_only or h.confidence == "high")]
        want = [(k, v) for k, v in truth]
        for k, v in hits:
            if (k, v) in want:
                per[k].tp += 1
                total.tp += 1
            else:
                per[k].fp += 1
                total.fp += 1
                if len(fps) < 8:
                    fps.append(f"{k}: {text!r}")
        for k, v in want:
            if (k, v) not in hits:
                per[k].fn += 1
                total.fn += 1
                if len(misses) < 8:
                    misses.append(f"{k}: {text!r}")
    return {"split": split, "samples": n * 5, "decoys": n * 2, "high_confidence_only": high_only, "overall": total.row(), "by_kind": {k: v.row() for k, v in per.items()},
            "example_misses": misses, "example_false_positives": fps}


# ------------------------------------------------------------------------------------------------ erasure invariants
def eval_erasure(scenarios: int = 40, seed: int = 5) -> Dict[str, Any]:
    """Random shops, random consent histories, random triggers. After each run check what must be true."""
    from .demo import _pid, build_demo, open_demo
    r = random.Random(seed)
    results: Dict[str, Any] = {"scenarios": 0, "failures": [], "checks": {"person_data_gone_except_retained": 0, "others_untouched": 0, "legal_retention_kept": 0,
                                                          "certificate_verifies": 0, "receipts_chain_ok": 0, "no_identifier_in_certificate": 0}}
    for i in range(scenarios):
        tmp = tempfile.mkdtemp(prefix="sammati-eval-")
        clock = FixedClock(datetime(2026, 12, 7, 9, 0, tzinfo=UTC))
        try:
            wd = os.path.join(tmp, "shop")
            info = build_demo(wd, clock, users=r.randint(8, 25), seed=r.randint(0, 10**6))
            sm = open_demo(wd, clock)
            people = info["people"]
            pick = r.choice(people[:-1])
            ids = {"email": pick["email"], "user_id": pick["user_id"]}
            others = {p["user_id"] for p in people if p is not pick}
            before = _snapshot(wd, others)
            trig = r.choice(["withdrawal", "erasure_request"])
            if trig == "withdrawal":
                purpose = r.choice(["marketing_email", "product_analytics"])
                pid = _pid(sm, ids)
                if not sm.ledger.status(pid, purpose).usable:
                    sm.grant(ids, purpose, "web", {"method": "checkbox", "notice_id": "mk-v1" if purpose == "marketing_email" else "an-v1", "language": "en"})
                out = sm.withdraw(ids, purpose, "web")
                jid = out["job"].job_id
            else:
                jid = sm.erase_person(ids).job_id
            for _ in range(6):
                clock.advance(minutes=45)
                sm.erasure.run_due()
            results["scenarios"] += 1
            ok = _check_one(sm, wd, pick, ids, others, before, jid, trig, results)
            if ok:
                pass
            sm.close()
        except Exception as e:                                           # a crash is a failed scenario, reported with its type
            results["failures"].append(f"scenario {i}: crashed with {type(e).__name__}: {str(e)[:120]}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    results["ok"] = not results["failures"]
    return results


def _snapshot(wd: str, user_ids: set) -> Dict[str, Any]:
    c = sqlite3.connect(os.path.join(wd, "data", "shop.db"))
    try:
        users = c.execute("SELECT id, email, name, phone FROM users ORDER BY id").fetchall()
        orders = c.execute("SELECT id, user_id, email, name, shipping_address, amount FROM orders ORDER BY id").fetchall()
    finally:
        c.close()
    with open(os.path.join(wd, "data", "analytics.jsonl"), encoding="utf-8") as fh:
        ana = [json.loads(x) for x in fh if x.strip()]
    return {"users": [u for u in users if u[0] in user_ids], "orders": [o for o in orders if o[1] in user_ids], "analytics": [a for a in ana if a["user_id"] in user_ids]}


def _check_one(sm: Any, wd: str, pick: Dict[str, str], ids: Dict[str, str], others: set, before: Dict[str, Any], jid: str, trig: str, res: Dict[str, Any]) -> bool:
    good = True

    def fail(msg: str) -> None:
        nonlocal good
        good = False
        res["failures"].append(f"{trig} for {pick['user_id']}: {msg}")

    after = _snapshot(wd, others)
    if after != before:
        fail("rows belonging to other people changed")
    else:
        res["checks"]["others_untouched"] += 1
    view = sm.erasure.view(jid)
    c = sqlite3.connect(os.path.join(wd, "data", "shop.db"))
    try:
        u = c.execute("SELECT email, name, phone FROM users WHERE id=?", (pick["user_id"],)).fetchone()
        o = c.execute("SELECT email, name, shipping_address, amount, created_at FROM orders WHERE user_id=?", (pick["user_id"],)).fetchall()
        mp = c.execute("SELECT COUNT(*) FROM marketing_prefs WHERE email=?", (pick["email"],)).fetchone()[0]
    finally:
        c.close()
    with open(os.path.join(wd, "data", "analytics.jsonl"), encoding="utf-8") as fh:
        ana_left = [x for x in fh if pick["user_id"] in x]
    retained_cols = {(s["store"], s["target"], col) for s in view.steps if s["action"] == "retain" for col in s["columns"]}
    leaked = []
    if trig == "erasure_request":
        if u and any(u) and ("shop_db", "users", "email") not in retained_cols:
            leaked.append("users")
        for row in o:
            if row[2] and ("shop_db", "orders", "shipping_address") not in retained_cols:
                leaked.append("orders.shipping_address")
        if mp:
            leaked.append("marketing_prefs")
        if ana_left:
            leaked.append("analytics")
        if o and all(row[0] for row in o) and ("shop_db", "orders", "email") not in retained_cols and any(row[0] for row in o):
            leaked.append("orders.email")
    else:
        if mp and any(s["action"] == "delete" and s["store"] == "shop_db" and s["target"] == "marketing_prefs" for s in view.steps):
            leaked.append("marketing_prefs")
    if leaked:
        fail("data left behind that nothing justified keeping: " + ", ".join(sorted(set(leaked))))
    else:
        res["checks"]["person_data_gone_except_retained"] += 1
    if trig == "erasure_request":
        # legal-obligation fields must still be there for orders newer than the retention period
        if o:
            kept = [row for row in o if row[0] or row[1]]
            if any(s["action"] == "retain" and s["target"] == "orders" for s in view.steps) and not kept:
                fail("tax-record fields were erased though the legal retention had not ended")
            else:
                res["checks"]["legal_retention_kept"] += 1
        else:
            res["checks"]["legal_retention_kept"] += 1
    else:
        res["checks"]["legal_retention_kept"] += 1
    cert = sm.erasure.certificate(jid)
    if sm.erasure.verify_certificate(cert):
        res["checks"]["certificate_verifies"] += 1
    else:
        fail("certificate signature does not verify")
    blob = json.dumps(cert)
    if pick["email"] in blob or pick["user_id"] in blob:
        fail("certificate contains an identifier")
    else:
        res["checks"]["no_identifier_in_certificate"] += 1
    if sm.erasure.verify_receipts().ok:
        res["checks"]["receipts_chain_ok"] += 1
    else:
        fail("receipt chain does not verify")
    return good


# ------------------------------------------------------------------------------------------------ tamper evidence
def eval_tamper() -> Dict[str, Any]:
    """Edit a copy of the database the way an attacker with file access would (triggers dropped first) and see what verification says."""
    from .demo import build_demo, open_demo
    from .ledger import TABLE
    tmp = tempfile.mkdtemp(prefix="sammati-tamper-")
    clock = FixedClock(datetime(2026, 12, 7, 9, 0, tzinfo=UTC))
    try:
        wd = os.path.join(tmp, "shop")
        build_demo(wd, clock, users=20)
        sm = open_demo(wd, clock)
        head = sm.ledger.head()
        anchor = (int(head["seq"]), str(head["hash"]))
        sm.db.conn().execute("PRAGMA wal_checkpoint(TRUNCATE)")
        src = sm.db.path
        rows = sm.db.conn().execute("SELECT COUNT(*) FROM consent_events").fetchone()[0]
        cases: Dict[str, Any] = {}

        def attempt(name: str, mutate: Any) -> None:
            cp = os.path.join(tmp, name + ".db")
            shutil.copy(src, cp)
            c = sqlite3.connect(cp)
            c.row_factory = sqlite3.Row
            for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall():
                c.execute(f"DROP TRIGGER {t}")
            mutate(c)
            c.commit()
            plain = TABLE.verify(c)
            anchored = TABLE.verify(c, anchor=anchor)
            c.close()
            cases[name] = {"detected_without_anchor": not plain.ok, "detected_with_anchor": not anchored.ok}

        attempt("edit_a_field", lambda c: c.execute("UPDATE consent_events SET action=CASE action WHEN 'grant' THEN 'withdraw' ELSE 'grant' END WHERE seq=5"))
        attempt("edit_evidence", lambda c: c.execute("UPDATE consent_events SET evidence='{}' WHERE seq=7"))
        attempt("delete_middle_row", lambda c: c.execute("DELETE FROM consent_events WHERE seq=9"))
        attempt("delete_last_row", lambda c: c.execute("DELETE FROM consent_events WHERE seq=(SELECT MAX(seq) FROM consent_events)"))
        attempt("delete_first_row", lambda c: c.execute("DELETE FROM consent_events WHERE seq=(SELECT MIN(seq) FROM consent_events)"))

        def swap(c: sqlite3.Connection) -> None:
            c.execute("UPDATE consent_events SET seq=-1 WHERE seq=3")
            c.execute("UPDATE consent_events SET seq=3 WHERE seq=4")
            c.execute("UPDATE consent_events SET seq=4 WHERE seq=-1")
        attempt("swap_two_rows", swap)

        def rewrite_all(c: sqlite3.Connection) -> None:
            """The strongest attacker: edits a row and recomputes every later hash. Only an anchor kept elsewhere can expose this."""
            from .chain import GENESIS, link
            c.execute("UPDATE consent_events SET action=CASE action WHEN 'grant' THEN 'withdraw' ELSE 'grant' END WHERE seq=5")
            prev = GENESIS
            for r in c.execute("SELECT * FROM consent_events ORDER BY seq").fetchall():
                vals = {k: r[k] for k in TABLE.columns}
                h = link(prev, vals)
                c.execute("UPDATE consent_events SET prev_hash=?, hash=? WHERE seq=?", (prev, h, r["seq"]))
                prev = h
        attempt("rewrite_whole_chain", rewrite_all)
        sm.close()
        return {"ledger_rows": rows, "cases": cases,
                "note": "Without an anchor kept outside the database, deleting the newest rows or rewriting the whole chain cannot be detected; with one, both are."}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------------------------------------ concurrency
def eval_concurrency(threads: int = 8, per_thread: int = 25) -> Dict[str, Any]:
    from .demo import _pid, build_demo, open_demo
    tmp = tempfile.mkdtemp(prefix="sammati-conc-")
    clock = FixedClock(datetime(2026, 12, 7, 9, 0, tzinfo=UTC))
    try:
        wd = os.path.join(tmp, "shop")
        info = build_demo(wd, clock, users=threads * 2)
        sm = open_demo(wd, clock)
        people = info["people"][: threads]
        errs: List[str] = []

        def work(p: Dict[str, str]) -> None:
            ids = {"email": p["email"], "user_id": p["user_id"]}
            try:
                for _ in range(per_thread):
                    sm.grant(ids, "product_analytics", "app", {"method": "toggle", "notice_id": "an-v1", "language": "en"})
                    pid = _pid(sm, ids)
                    sm.ledger.withdraw(pid, "product_analytics", "app")
                    sm.gate.check(pid, "product_analytics", ["page"], "svc")
            except Exception as e:
                errs.append(f"{type(e).__name__}: {str(e)[:100]}")

        ts = [threading.Thread(target=work, args=(p,)) for p in people]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        res = {"threads": threads, "operations": threads * per_thread * 3, "errors": errs, "ledger_ok": sm.ledger.verify().ok, "access_log_ok": sm.gate.verify().ok}
        sm.close()
        res["ok"] = not errs and res["ledger_ok"] and res["access_log_ok"]
        return res
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------------------------------------ entry point
def run_eval(split: str = "all", as_json: bool = False) -> int:
    out: Dict[str, Any] = {"note": "All data is synthetic. Rules were adjusted after looking at `dev` errors; `holdout` has different wording and formats but is not a blind test."}
    splits = ["dev", "holdout"] if split == "all" else [split]
    out["discovery"] = {s: {"all_hits": eval_discovery(s), "high_confidence_only": eval_discovery(s, high_only=True)} for s in splits}
    out["erasure"] = eval_erasure()
    out["tamper"] = eval_tamper()
    out["concurrency"] = eval_concurrency()
    if as_json:
        print(json.dumps(out, indent=2, sort_keys=True))
    else:
        print(out["note"])
        for s, d in out["discovery"].items():
            for label, m in d.items():
                o = m["overall"]
                print(f"discovery {s:<8} {label:<22} precision {o['precision']} {o['precision_ci95']}  recall {o['recall']} {o['recall_ci95']}   (tp {o['tp']}, fp {o['fp']}, fn {o['fn']})")
            for k, v in d["all_hits"]["by_kind"].items():
                print(f"    {k:<8} precision {v['precision']}  recall {v['recall']}")
        e = out["erasure"]
        print(f"erasure: {e['scenarios']} random scenarios, {len(e['failures'])} failure(s); checks passed: {e['checks']}")
        for f in e["failures"][:5]:
            print("   FAIL", f)
        print("tamper evidence (detected without / with an external anchor):")
        for k, v in out["tamper"]["cases"].items():
            print(f"    {k:<20} {v['detected_without_anchor']!s:<6} / {v['detected_with_anchor']}")
        c = out["concurrency"]
        print(f"concurrency: {c['threads']} threads, {c['operations']} operations, errors {len(c['errors'])}, ledger ok {c['ledger_ok']}, access log ok {c['access_log_ok']}")
    return 0 if (out["erasure"]["ok"] and out["concurrency"]["ok"] and all(v["detected_with_anchor"] for v in out["tamper"]["cases"].values())) else 1


__all__: Sequence[str] = ["run_eval", "eval_discovery", "eval_erasure", "eval_tamper", "eval_concurrency", "wilson"]
