"""A one-page picture of where a work directory stands: configuration problems, consent counts, erasure backlog,
rights and breach deadlines, and whether the tamper-evident chains still verify. Read-only."""
from __future__ import annotations

from datetime import date, timedelta
from typing import Any, Dict, List

from .app import Sammati
from .inventory import check as check_inventory
from .legal import AS_OF, DISCLAIMER, commencement_status
from .registry import lint
from .timeutil import iso


def posture(sm: Sammati) -> Dict[str, Any]:
    c = sm.db.conn()
    now = sm.clock.now()
    issues = [i for p in sm.registry.purposes.values() for i in lint(p, f"purpose {p.id}")] + check_inventory(sm.inventory, sm.registry)
    consent: Dict[str, Dict[str, int]] = {}
    for r in c.execute("SELECT purpose, action, COUNT(*) n FROM consent_events e WHERE seq=(SELECT MAX(seq) FROM consent_events WHERE pid=e.pid AND purpose=e.purpose) GROUP BY purpose, action"):
        consent.setdefault(r["purpose"], {})[r["action"]] = r["n"]
    jobs: Dict[str, Dict[str, int]] = {}
    for r in c.execute("SELECT trigger, status, COUNT(*) n FROM erasure_jobs GROUP BY trigger, status"):
        jobs.setdefault(r["trigger"], {})[r["status"]] = r["n"]
    stuck = [dict(r) for r in c.execute(
        "SELECT job_id, trigger, status, created_at FROM erasure_jobs WHERE status IN ('incomplete','blocked','partial') OR (status IN ('awaiting-processors','planned','scheduled') AND created_at < ?) ORDER BY created_at LIMIT 50",
        (iso(now - timedelta(days=3)),))]
    chains = {"consent_ledger": sm.ledger.verify(), "access_log": sm.gate.verify(), "erasure_receipts": sm.erasure.verify_receipts()}
    return {
        "generated_at": iso(now), "legal_as_of": AS_OF, "disclaimer": DISCLAIMER,
        "commencement": commencement_status(date(now.year, now.month, now.day)),
        "people": c.execute("SELECT COUNT(*) FROM identities").fetchone()[0],
        "config_issues": [{"level": i.level, "where": i.where, "message": i.message} for i in issues],
        "consent_by_purpose": consent,
        "erasure_jobs": jobs, "erasure_attention": stuck,
        "rights": {"open": len(sm.rights.open_requests()), "overdue": sm.rights.overdue(), "due_within_7_days": sm.rights.due_within(7)},
        "breaches": [{"id": b.id, "state": b.state, "hours_left": round(b.hours_left, 1), "actions_needed": b.actions_needed} for b in sm.breaches.list_all()],
        "tombstones": c.execute("SELECT COUNT(*) FROM tombstones").fetchone()[0],
        "chains": {k: {"ok": v.ok, "rows": v.rows, "message": v.message} for k, v in chains.items()},
        "ok": all(v.ok for v in chains.values()) and not any(i.level == "error" for i in issues),
    }


def render(p: Dict[str, Any]) -> str:
    out: List[str] = [f"Sammati posture at {p['generated_at']}  (legal reference data as of {p['legal_as_of']})", "", p["disclaimer"], ""]
    out.append("Commencement")
    for k, v in p["commencement"].items():
        out.append(f"  {k}: {v}")
    out += ["", f"People in the ledger: {p['people']}", "", "Configuration"]
    if not p["config_issues"]:
        out.append("  no issues")
    for i in p["config_issues"]:
        out.append(f"  [{i['level']}] {i['where']}: {i['message']}")
    out += ["", "Consent (last recorded action per person and purpose; expiry not applied)"]
    for purpose, d in sorted(p["consent_by_purpose"].items()):
        out.append(f"  {purpose}: " + ", ".join(f"{k} {v}" for k, v in sorted(d.items())))
    if not p["consent_by_purpose"]:
        out.append("  none recorded")
    out += ["", "Erasure jobs"]
    for trig, d in sorted(p["erasure_jobs"].items()):
        out.append(f"  {trig}: " + ", ".join(f"{k} {v}" for k, v in sorted(d.items())))
    if not p["erasure_jobs"]:
        out.append("  none")
    for j in p["erasure_attention"]:
        out.append(f"  needs attention: {j['job_id']} {j['trigger']} {j['status']} since {j['created_at']}")
    r = p["rights"]
    out += ["", f"Rights requests: {r['open']} open, {len(r['overdue'])} past the internal target, {len(r['due_within_7_days'])} due within 7 days"]
    out += ["", "Breaches"]
    for b in p["breaches"]:
        out.append(f"  {b['id']}: {b['state']}, {b['hours_left']} h left on the Board clock; still to do: {', '.join(b['actions_needed']) or 'nothing'}")
    if not p["breaches"]:
        out.append("  none recorded")
    out += ["", f"Tombstones held against backup restores: {p['tombstones']}", "", "Tamper-evidence"]
    for k, v in p["chains"].items():
        out.append(f"  {k}: {'ok' if v['ok'] else 'BROKEN'} ({v['rows']} rows) {'' if v['ok'] else v['message']}".rstrip())
    return "\n".join(out) + "\n"
