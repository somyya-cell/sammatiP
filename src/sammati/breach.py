"""The breach register: a clock that starts when you become aware, and the records that show what you did before it ran out.

Rule 7 (as reported by secondary sources; check the Gazette text) requires: telling each affected Data Principal without
delay, telling the Board without delay, and giving the Board a detailed report within 72 hours of becoming aware, or a
longer time the Board allows on written request. This module keeps the dates and the evidence. It does not decide
whether an incident is a 'personal data breach'; a person does.
"""
from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from .db import Database
from .legal import Policy
from .timeutil import Clock, iso, parse_iso

MAX_TEXT = 4000


class BreachError(ValueError):
    pass


@dataclass(frozen=True)
class BreachStatus:
    id: str
    state: str                  # open | board-report-due | board-report-overdue | reported
    aware_at: str
    board_report_due: str
    hours_left: float
    initial_board_intimation: Optional[str]
    detailed_report: Optional[str]
    principals_notified: int
    actions_needed: List[str]


class BreachRegister:
    def __init__(self, db: Database, clock: Clock, policy: Policy) -> None:
        self.db, self.clock, self.policy = db, clock, policy

    def open(self, summary: str, nature: str, aware_at: Optional[datetime] = None, affected_estimate: int = 0, systems: str = "", pids: Optional[List[str]] = None) -> str:
        for name, val in (("summary", summary), ("nature", nature), ("systems", systems)):
            if len(val) > MAX_TEXT:
                raise BreachError(f"{name} is longer than {MAX_TEXT} characters")
        if not summary.strip():
            raise BreachError("summary is required")
        now = self.clock.now()
        aware = aware_at or now
        if aware > now:
            raise BreachError("aware_at cannot be in the future")
        bid = "br_" + secrets.token_hex(6)
        rec: Dict[str, Any] = {"id": bid, "recorded_at": iso(now), "aware_at": iso(aware), "summary": summary, "nature": nature, "systems": systems,
               "affected_estimate": int(affected_estimate), "affected_pids": list(pids or []), "events": [], "initial_board": None, "detailed_report": None,
               "principals_notified": 0, "extended_until": None}
        rec["events"].append({"at": iso(now), "event": "opened"})
        with self.db.tx() as c:
            c.execute("INSERT INTO breaches (id, record) VALUES (?,?)", (bid, json.dumps(rec)))
        return bid

    def _load(self, c: Any, bid: str) -> Dict[str, Any]:
        r = c.execute("SELECT record FROM breaches WHERE id=?", (bid,)).fetchone()
        if r is None:
            raise KeyError(bid)
        return json.loads(r["record"])

    def _save(self, c: Any, rec: Dict[str, Any]) -> None:
        c.execute("UPDATE breaches SET record=? WHERE id=?", (json.dumps(rec), rec["id"]))

    def _mutate(self, bid: str, event: str, fn: Any) -> None:
        with self.db.tx() as c:
            rec = self._load(c, bid)
            fn(rec)
            rec["events"].append({"at": iso(self.clock.now()), "event": event})
            self._save(c, rec)

    def record_board_intimation(self, bid: str, reference: str = "") -> None:
        self._mutate(bid, "initial intimation to the Board", lambda r: r.__setitem__("initial_board", {"at": iso(self.clock.now()), "reference": reference[:200]}))

    def record_detailed_report(self, bid: str, reference: str = "") -> None:
        self._mutate(bid, "detailed report to the Board", lambda r: r.__setitem__("detailed_report", {"at": iso(self.clock.now()), "reference": reference[:200]}))

    def record_principal_notices(self, bid: str, count: int) -> None:
        if count < 0:
            raise BreachError("count cannot be negative")
        self._mutate(bid, f"{count} principal notice(s) sent", lambda r: r.__setitem__("principals_notified", r["principals_notified"] + count))

    def record_extension(self, bid: str, until: datetime, reference: str = "") -> None:
        """The Board allowed a longer period for the detailed report, on your written request."""
        def f(r: Dict[str, Any]) -> None:
            if until <= parse_iso(r["aware_at"]):
                raise BreachError("extension must end after the awareness time")
            r["extended_until"] = iso(until)
            r["extension_reference"] = reference[:200]
        self._mutate(bid, "Board extension recorded", f)

    def status(self, bid: str) -> BreachStatus:
        rec = self._load(self.db.conn(), bid)
        aware = parse_iso(rec["aware_at"])
        due = parse_iso(rec["extended_until"]) if rec["extended_until"] else aware + timedelta(hours=self.policy.breach_board_hours)
        left = (due - self.clock.now()).total_seconds() / 3600
        needs: List[str] = []
        if rec["initial_board"] is None:
            needs.append("send the initial intimation to the Board without delay")
        if rec["principals_notified"] == 0:
            needs.append("notify each affected Data Principal without delay")
        if rec["detailed_report"] is None:
            needs.append(f"file the detailed report to the Board by {iso(due)}")
        if rec["detailed_report"] is not None:
            state = "reported"
        elif left < 0:
            state = "board-report-overdue"
        elif left < 24:
            state = "board-report-due"
        else:
            state = "open"
        return BreachStatus(bid, state, rec["aware_at"], iso(due), round(left, 2), (rec["initial_board"] or {}).get("at"), (rec["detailed_report"] or {}).get("at"),
                            int(rec["principals_notified"]), needs)

    def list_all(self) -> List[BreachStatus]:
        return [self.status(r["id"]) for r in self.db.conn().execute("SELECT id FROM breaches ORDER BY id")]

    def record(self, bid: str) -> Dict[str, Any]:
        return self._load(self.db.conn(), bid)

    # ------------------------------------------------------------------------------------------ drafts
    def principal_notice(self, bid: str, contact: str, consequences: str, measures: str, safety_steps: str) -> str:
        r = self.record(bid)
        return (f"Subject: Notice about an incident affecting your personal data\n\n"
                f"What happened: {r['summary']}\nNature: {r['nature']}\nWhen we became aware: {r['aware_at']}\n\n"
                f"What this may mean for you: {consequences}\n\nWhat we have done: {measures}\n\n"
                f"What you can do: {safety_steps}\n\nWho to contact: {contact}\n")

    def board_report_outline(self, bid: str) -> str:
        r = self.record(bid)
        st = self.status(bid)
        return ("DETAILED REPORT TO THE DATA PROTECTION BOARD OF INDIA (draft outline)\n"
                f"Reference: {bid}   Aware at: {r['aware_at']}   Report due: {st.board_report_due}\n\n"
                "1. Nature, extent, timing and location of the breach\n   " + r["nature"] + "\n"
                "2. Events and circumstances that led to it\n   [fill in]\n"
                "3. Findings about who caused it, if known\n   [fill in]\n"
                "4. Measures taken or proposed to mitigate the risk\n   [fill in]\n"
                "5. Remedial measures to prevent recurrence\n   [fill in]\n"
                f"6. Intimations given to affected Data Principals\n   {r['principals_notified']} sent\n"
                "\nCheck this outline against the text of Rule 7 before filing. It is a starting point, not legal advice.\n")
