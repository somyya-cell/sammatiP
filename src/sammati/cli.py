"""Command line. Exit codes: 0 fine, 1 something needs attention (a chain fails to verify, lint errors, shadow data with
--fail-on-shadow, overdue items with --fail-on-overdue), 2 bad usage or configuration."""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
from datetime import datetime, UTC
from typing import Any, Dict, Optional, Sequence

from . import __version__
from .app import CONFIG_TEMPLATE, Sammati, init_workdir
from .discover import discover
from .inventory import check as check_inventory
from .legal import AS_OF, DISCLAIMER, SOURCES, commencement_status
from .registry import lint
from .report import posture, render
from .timeutil import parse_iso

STARTER_REGISTRY = '''# Purposes: one entry per reason you use personal data. Keep each specific; do not bundle.
[[purpose]]
id = "newsletter"
version = 1
title = "Our newsletter"
description = "We email you our monthly newsletter about new features. You can unsubscribe at any time from any email."
basis = "consent"
data_fields = ["email"]
notice_id = "nl-v1"
languages = ["en"]
'''

STARTER_INVENTORY = '''# Inventory: where each purpose's data lives. `match` maps an identifier name to a column; `time_column` dates each row.
# kinds: sqlite, jsonl, csv, processor.   row_policy: "redact" blanks the columns, "delete" removes the row.
[[store]]
id = "app_db"
kind = "sqlite"
location = "data/app.db"
owner = "platform team"

  [[store.target]]
  name = "subscribers"
  match = { email = "email" }
  time_column = "created_at"
  row_policy = "delete"
    [[store.target.field]]
    column = "email"
    purposes = ["newsletter"]
    category = "contact"
'''


def _ids(pairs: Optional[Sequence[str]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for p in pairs or []:
        k, sep, v = p.partition("=")
        if not sep or not k or not v:
            raise SystemExit(f"error: --id expects name=value, got {p!r}")
        out[k] = v
    if not out:
        raise SystemExit("error: at least one --id name=value is required")
    return out


def _open(a: argparse.Namespace) -> Sammati:
    try:
        return Sammati.open(a.workdir)
    except (FileNotFoundError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(2)


def _emit(obj: Any, as_json: bool, text: str = "") -> None:
    print(json.dumps(obj, indent=2, sort_keys=True, default=str) if as_json or not text else text.rstrip())


def _job_text(job: Any) -> str:
    lines = [f"job {job.job_id}: {job.status}" + (f" ({job.message})" if job.message else "")]
    for s in job.steps:
        lines.append(f"  {s['store']}.{s['target']:<16} {s['action']:<9} {s['status']:<9} {','.join(s['columns'])}  {s['detail'][:90]}")
    return "\n".join(lines)


# ------------------------------------------------------------------------------------------------ commands
def cmd_init(a: argparse.Namespace) -> int:
    try:
        init_workdir(a.workdir, STARTER_REGISTRY, STARTER_INVENTORY, CONFIG_TEMPLATE)
    except FileExistsError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"created {a.workdir}\n  edit registry.toml and inventory.toml, then run: sammati check {a.workdir}\n  keys/ holds secrets (mode 0600): keep it out of version control and out of backups you do not control")
    return 0


def cmd_check(a: argparse.Namespace) -> int:
    from .inventory import Inventory
    from .registry import Registry
    try:
        with open(os.path.join(a.workdir, "registry.toml"), encoding="utf-8") as fh:
            reg = Registry.from_toml(fh.read())
        with open(os.path.join(a.workdir, "inventory.toml"), encoding="utf-8") as fh:
            inv = Inventory.from_toml(fh.read(), reg)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    issues = list(reg.issues) + list(inv.issues) + [i for p in reg.purposes.values() for i in lint(p, f"purpose {p.id}")] + check_inventory(inv, reg)
    seen, uniq = set(), []
    for i in issues:
        if (i.level, i.where, i.message) not in seen:
            seen.add((i.level, i.where, i.message))
            uniq.append(i)
    for i in uniq:
        print(f"[{i.level}] {i.where}: {i.message}")
    print(f"{len(reg.purposes)} purposes, {len(inv.stores)} stores, {sum(1 for i in uniq if i.level == 'error')} errors, {sum(1 for i in uniq if i.level == 'warning')} warnings")
    return 1 if any(i.level == "error" for i in uniq) else 0


def cmd_consent(a: argparse.Namespace) -> int:
    sm = _open(a)
    try:
        ids = _ids(a.id)
        if a.action == "grant":
            ev = {}
            for kv in a.evidence or []:
                k, _, v = kv.partition("=")
                ev[k] = v
            e = sm.grant(ids, a.purpose, a.channel, ev, a.age_class, a.valid_days)
            _emit({"seq": e.seq, "ts": e.ts, "purpose": e.purpose, "hash": e.hash}, a.json, f"granted {e.purpose} (seq {e.seq})")
        elif a.action == "withdraw":
            r = sm.withdraw(ids, a.purpose, a.channel, erase=not a.no_erase)
            text = r["message"] + ("\n" + _job_text(r["job"]) if r["job"] else "")
            _emit({"message": r["message"], "job": r["job"].job_id if r["job"] else None, "status": r["job"].status if r["job"] else None}, a.json, text)
        else:
            pid = sm.identities.resolve_any(ids)
            s = sm.ledger.status(pid, a.purpose) if pid else None
            _emit({"purpose": a.purpose, "state": s.state if s else "none", "usable": bool(s and s.usable)}, a.json, f"{a.purpose}: {s.state if s else 'none'}")
        return 0
    except (ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    finally:
        sm.close()


def cmd_ledger(a: argparse.Namespace) -> int:
    sm = _open(a)
    try:
        if a.action == "head":
            _emit(sm.ledger.head(), True)
            return 0
        res = {"consent_ledger": sm.ledger.verify(), "access_log": sm.gate.verify(), "erasure_receipts": sm.erasure.verify_receipts()}
        for k, v in res.items():
            print(f"{k}: {'ok' if v.ok else 'BROKEN at seq ' + str(v.first_bad_seq) + ': ' + v.message} ({v.rows} rows)")
        return 0 if all(v.ok for v in res.values()) else 1
    finally:
        sm.close()


def cmd_discover(a: argparse.Namespace) -> int:
    inv = None
    base = None
    sm = None
    if a.workdir:
        sm = _open(a)
        inv, base = sm.inventory, sm.workdir
    try:
        rep = discover(a.path, inv, base)
    finally:
        if sm:
            sm.close()
    if a.json:
        _emit({"root": rep.root, "files_scanned": rep.files_scanned, "skipped": rep.files_skipped, "errors": rep.errors, "findings": [f.as_dict() for f in rep.findings]}, True)
    else:
        print(f"scanned {rep.files_scanned} file(s) under {rep.root}; skipped {sum(rep.files_skipped.values())}" + (f" ({rep.files_skipped})" if rep.files_skipped else ""))
        for f in rep.findings:
            tag = {True: "declared", False: "SHADOW", None: ""}[f.declared]
            print(f"  {tag:<8} {f.kind:<8} {f.confidence:<6} {f.store} :: {f.location}  {f.count}/{f.sampled} ({f.shape})  e.g. {', '.join(f.samples)}")
        for e in rep.errors:
            print(f"  error: {e}")
        print(f"{len(rep.shadow)} undeclared finding(s)" if inv else f"{len(rep.findings)} finding(s); pass --workdir to compare with the inventory")
    return 1 if (a.fail_on_shadow and rep.shadow) else 0


def cmd_erase(a: argparse.Namespace) -> int:
    sm = _open(a)
    try:
        job = sm.erase_person(_ids(a.id), run=not a.plan_only)
        _emit({"job": job.job_id, "status": job.status}, a.json, _job_text(job))
        if job.status in ("completed", "holding") and not a.plan_only:
            print(json.dumps(sm.erasure.certificate(job.job_id), indent=2, sort_keys=True)) if a.certificate else None
        return 0 if job.status not in ("blocked", "incomplete", "partial") else 1
    except KeyError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    finally:
        sm.close()


def cmd_jobs(a: argparse.Namespace) -> int:
    sm = _open(a)
    try:
        if a.run_due:
            ran = sm.erasure.run_due()
            print(f"ran {len(ran)} job(s)")
        for r in sm.db.conn().execute("SELECT job_id, trigger, status, created_at, not_before FROM erasure_jobs ORDER BY created_at DESC LIMIT ?", (a.limit,)):
            print(f"{r['job_id']}  {r['trigger']:<14} {r['status']:<20} created {r['created_at']}  not before {r['not_before']}")
        if a.show:
            print(_job_text(sm.erasure.view(a.show)))
            if a.certificate:
                print(json.dumps(sm.erasure.certificate(a.show), indent=2, sort_keys=True))
        return 0
    finally:
        sm.close()


def cmd_sweep(a: argparse.Namespace) -> int:
    sm = _open(a)
    try:
        r = sm.sweeper.sweep(execute=not a.no_run, dry_run=a.dry_run)
        out = {"targets_checked": r.targets_checked, "jobs_created": len(r.jobs_created), "would_create": r.would_create, "unknown_subjects": r.unknown_subjects,
               "conflicts": r.conflicts, "jobs_run": len(r.ran), "logs_pruned": r.logs_pruned, "tombstones_purged": r.tombstones_purged, "errors": r.errors}
        _emit(out, True)
        return 1 if r.errors else 0
    finally:
        sm.close()


def cmd_rights(a: argparse.Namespace) -> int:
    sm = _open(a)
    try:
        rows = sm.rights.overdue() if a.action == "overdue" else [{"id": r.id, "kind": r.kind, "status": r.status, "due_at": r.due_at, "statutory_by": r.statutory_by} for r in sm.rights.open_requests()]
        for r in rows:
            print(json.dumps(r, sort_keys=True))
        print(f"{len(rows)} request(s)")
        return 1 if (a.action == "overdue" and rows and a.fail_on_overdue) else 0
    finally:
        sm.close()


def cmd_breach(a: argparse.Namespace) -> int:
    sm = _open(a)
    try:
        if a.action == "new":
            aware = parse_iso(a.aware_at) if a.aware_at else None
            bid = sm.breaches.open(a.summary, a.nature or "", aware, a.affected, a.systems or "")
            print(f"opened {bid}")
            print(json.dumps(_breach(sm, bid), indent=2))
        elif a.action == "status":
            ids = [a.id] if a.id else [b.id for b in sm.breaches.list_all()]
            for bid in ids:
                print(json.dumps(_breach(sm, bid), indent=2))
        elif a.action == "outline":
            print(sm.breaches.board_report_outline(a.id))
        return 0
    except (ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    finally:
        sm.close()


def _breach(sm: Sammati, bid: str) -> Dict[str, Any]:
    from dataclasses import asdict
    return asdict(sm.breaches.status(bid))


def cmd_report(a: argparse.Namespace) -> int:
    sm = _open(a)
    try:
        p = posture(sm)
        print(json.dumps(p, indent=2, sort_keys=True, default=str) if a.json else render(p), end="")
        return 0 if p["ok"] else 1
    finally:
        sm.close()


def cmd_replay(a: argparse.Namespace) -> int:
    sm = _open(a)
    try:
        r = sm.erasure.replay_tombstones()
        print(json.dumps(r, sort_keys=True))
        return 0
    finally:
        sm.close()


def cmd_legal(a: argparse.Namespace) -> int:
    print(DISCLAIMER + f"\nReference data as of {AS_OF}.\n")
    for k, v in commencement_status(datetime.now(UTC).date()).items():
        print(f"  {k}: {v}")
    print("\nWhat the engine assumes (secondary sources; check the Gazette text):")
    for v in SOURCES.values():
        print(f"  - {v}")
    return 0


def cmd_serve(a: argparse.Namespace) -> int:
    from .api import serve
    sm = _open(a)
    host = a.host or str(sm.config.get("api", {}).get("bind", "127.0.0.1"))
    port = a.port or int(sm.config.get("api", {}).get("port", 8480))
    if host not in ("127.0.0.1", "::1", "localhost"):
        print(f"warning: binding to {host}. The server speaks plain HTTP; put TLS and a firewall in front of it.", file=sys.stderr)
    print(f"serving on http://{host}:{port}  (tokens are in {os.path.join(sm.workdir, 'keys')})", flush=True)

    def _stop(signum: int, frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _stop)                     # a clean shutdown closes the database instead of dying mid-request
    try:
        serve(sm, host, port)
    except KeyboardInterrupt:
        pass
    finally:
        sm.close()
    return 0


def cmd_demo(a: argparse.Namespace) -> int:
    from .demo import run_walkthrough
    return run_walkthrough(a.dir)


def cmd_eval(a: argparse.Namespace) -> int:
    from .evalset import run_eval
    return run_eval(a.split, a.json)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sammati", description="Consent ledger, data inventory and erasure engine for the DPDP Act. Technical measures, not legal advice.")
    p.add_argument("--version", action="version", version=f"sammati {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name: str, fn: Any, help_text: str, workdir: bool = True) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help_text)
        if workdir:
            sp.add_argument("workdir", help="work directory created by `sammati init`")
        sp.set_defaults(fn=fn)
        return sp

    add("init", cmd_init, "create a work directory with keys and starter files")
    add("check", cmd_check, "lint the purpose registry and inventory")

    sp = sub.add_parser("consent", help="grant, withdraw or look up consent")
    sp.add_argument("action", choices=["grant", "withdraw", "status"])
    sp.add_argument("workdir")
    sp.add_argument("--id", action="append", help="identifier as name=value (repeatable)")
    sp.add_argument("--purpose", required=True)
    sp.add_argument("--channel", default="api")
    sp.add_argument("--evidence", action="append", help="evidence as key=value (repeatable): method, notice_id, language")
    sp.add_argument("--age-class", default="adult", choices=["adult", "child", "guardian-managed"])
    sp.add_argument("--valid-days", type=int)
    sp.add_argument("--no-erase", action="store_true", help="record the withdrawal but do not run erasure")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_consent)

    sp = sub.add_parser("ledger", help="verify the hash chains or print the head")
    sp.add_argument("action", choices=["verify", "head"])
    sp.add_argument("workdir")
    sp.set_defaults(fn=cmd_ledger)

    sp = add("discover", cmd_discover, "find personal identifiers in files and databases and compare with the inventory", workdir=False)
    sp.add_argument("path")
    sp.add_argument("--workdir")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--fail-on-shadow", action="store_true")

    sp = add("erase", cmd_erase, "handle an erasure request for one person")
    sp.add_argument("--id", action="append")
    sp.add_argument("--plan-only", action="store_true")
    sp.add_argument("--certificate", action="store_true")
    sp.add_argument("--json", action="store_true")

    sp = add("jobs", cmd_jobs, "list erasure jobs, run the due ones, show one")
    sp.add_argument("--run-due", action="store_true")
    sp.add_argument("--show")
    sp.add_argument("--certificate", action="store_true")
    sp.add_argument("--limit", type=int, default=20)

    sp = add("sweep", cmd_sweep, "plan retention-driven erasure")
    sp.add_argument("--dry-run", action="store_true")
    sp.add_argument("--no-run", action="store_true")

    sp = sub.add_parser("rights", help="Data Principal requests")
    sp.add_argument("action", choices=["list", "overdue"])
    sp.add_argument("workdir")
    sp.add_argument("--fail-on-overdue", action="store_true")
    sp.set_defaults(fn=cmd_rights)

    sp = sub.add_parser("breach", help="breach register and deadlines")
    sp.add_argument("action", choices=["new", "status", "outline"])
    sp.add_argument("workdir")
    sp.add_argument("--id")
    sp.add_argument("--summary")
    sp.add_argument("--nature")
    sp.add_argument("--systems")
    sp.add_argument("--affected", type=int, default=0)
    sp.add_argument("--aware-at", help="ISO time, e.g. 2026-12-07T09:00:00Z")
    sp.set_defaults(fn=cmd_breach)

    sp = add("report", cmd_report, "posture report")
    sp.add_argument("--json", action="store_true")
    add("replay-tombstones", cmd_replay, "after restoring a backup, re-apply recorded erasures")
    add("legal", cmd_legal, "what the engine assumes about the Act and Rules", workdir=False)
    sp = add("serve", cmd_serve, "run the JSON API")
    sp.add_argument("--host")
    sp.add_argument("--port", type=int)
    sp = add("demo", cmd_demo, "walk through the synthetic shop: consent, withdrawal, erasure, discovery", workdir=False)
    sp.add_argument("--dir")
    sp = add("eval", cmd_eval, "run the synthetic evaluation", workdir=False)
    sp.add_argument("--split", choices=["dev", "holdout", "all"], default="all")
    sp.add_argument("--json", action="store_true")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.fn(args))
    except SystemExit as e:
        if isinstance(e.code, str):
            print(e.code, file=sys.stderr)
            return 2
        return int(e.code or 0)
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
