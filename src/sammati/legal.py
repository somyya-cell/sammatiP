"""Legal reference data and default policy.

This is not legal advice. The values below summarise public secondary sources as of AS_OF and must be checked against
the official Gazette text of the Digital Personal Data Protection Act, 2023 and the DPDP Rules, 2025 before anyone
relies on them. Every number that a team could reasonably want to change is a field of `Policy`, loadable from TOML.
"""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, fields
from datetime import date
from typing import Any, Dict

AS_OF = "2026-12"
DISCLAIMER = ("Sammati implements technical measures for the DPDP Act, 2023 and DPDP Rules, 2025. It is not legal advice and "
              "does not make an organisation compliant. Have counsel confirm the obligations that apply to you.")

# Commencement as reported for the Rules notified on 13 November 2025.
RULES_NOTIFIED = date(2025, 11, 13)
COMMENCEMENT = {
    "board and definitions (Rules 1, 2, 17-21)": date(2025, 11, 13),
    "consent managers (Rule 4)": date(2026, 11, 13),
    "core obligations (Rules 3, 5-16, 22, 23)": date(2027, 5, 13),
}

SOURCES = {
    "act": "Digital Personal Data Protection Act, 2023 (Act 22 of 2023)",
    "rules": "Digital Personal Data Protection Rules, 2025 (notified 13 November 2025)",
    "s6": "Act s.6: consent must be free, specific, informed, unconditional and unambiguous; withdrawal as easy as giving; consent managers",
    "s8": "Act s.8: duties of the Data Fiduciary, including accuracy, safeguards, breach intimation (s.8(6)) and erasure when consent is withdrawn or the purpose is served (s.8(7))",
    "s9": "Act s.9: verifiable consent of a parent or lawful guardian for a child (under 18); no tracking, behavioural monitoring or targeted advertising directed at children",
    "s11-14": "Act ss.11-14: rights to information, correction and erasure, grievance redressal, nomination",
    "r6": "Rule 6: reasonable security safeguards, including logs",
    "r7": "Rule 7: breach intimation to each affected Data Principal without delay, and to the Board without delay with a detailed report within 72 hours (extendable by the Board)",
    "r8": "Rule 8 and Third Schedule: for specified large e-commerce, online gaming and social-media classes, erase after three years of inactivity with at least 48 hours' prior notice; Rule 8(3): retain specified personal data, traffic data and logs for at least one year",
    "r10-12": "Rules 10-12 and Fourth Schedule: verifiable consent for children and persons with disabilities, with class- and purpose-based exemptions",
    "r14": "Rule 14: means of exercising rights, and grievance redressal within a period not exceeding 90 days",
}


@dataclass
class Policy:
    """Durations the engine enforces. Defaults follow the sources above; change them in `sammati.toml` under [policy]."""
    grievance_days: int = 90              # Rule 14(3)
    rights_sla_days: int = 30             # internal target for access/correction/erasure requests; not a statutory figure
    breach_board_hours: int = 72          # Rule 7: detailed report to the Board
    erasure_notice_hours: int = 48        # Rule 8(2): notice before retention-driven erasure
    log_retention_days: int = 365         # Rule 8(3) / Seventh Schedule: minimum retention of specified logs
    inactivity_years: int = 3             # Third Schedule classes only
    adult_age: int = 18                   # s.2(f): a child is under 18
    tombstone_ttl_days: int = 35          # design choice: how long erased-subject markers survive to defeat backup restores
    webhook_tolerance_seconds: int = 300  # replay window for consent-manager webhooks
    max_consent_days: int = 0             # 0 = consent does not expire on its own; set a number to force periodic renewal

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> Policy:
        known = {f.name: f for f in fields(cls)}
        bad = set(d) - set(known)
        if bad:
            raise ValueError(f"unknown policy key(s): {sorted(bad)}")
        out = cls()
        for k, v in d.items():
            if isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > 36500:
                raise ValueError(f"policy.{k} must be a whole number between 0 and 36500, got {v!r}")
            setattr(out, k, v)
        if out.adult_age < 1:
            raise ValueError("policy.adult_age must be at least 1")
        return out

    @classmethod
    def from_toml(cls, text: str) -> Policy:
        return cls.from_dict(tomllib.loads(text).get("policy", {}))


def commencement_status(today: date) -> Dict[str, str]:
    return {name: ("in force" if today >= d else f"commences {d.isoformat()}") for name, d in COMMENCEMENT.items()}
