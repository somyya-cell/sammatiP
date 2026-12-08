"""The purpose registry: every reason the organisation processes personal data, written down once.

Consent under the Act must be specific to a purpose and the notice must be clear, so the registry is where purposes
are defined, versioned and linted. A change that widens a purpose must bump `version`: consent given for version 1
does not cover version 2.
"""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

BASES = ("consent", "legitimate_use", "legal_obligation")
CHILD_RULES = ("forbidden", "verifiable_consent", "exempt")
RISK_FLAGS = ("tracking", "behavioural_monitoring", "targeted_advertising")
_ID = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_VAGUE = ("and other purposes", "any purpose", "such other", "including but not limited", "as we see fit", "any other use", "for various purposes",
          "from time to time for other")


@dataclass(frozen=True)
class Purpose:
    id: str
    version: int
    title: str
    description: str
    basis: str = "consent"
    basis_ref: str = ""                    # for legitimate_use / legal_obligation: the clause or law relied on (free text, you supply it)
    data_fields: Tuple[str, ...] = ()
    retention_days: Optional[int] = None
    children: str = "forbidden"
    child_exemption: str = ""              # for children = "exempt": the Fourth Schedule entry relied on (free text)
    flags: Tuple[str, ...] = ()
    processors: Tuple[str, ...] = ()
    notice_id: str = ""
    languages: Tuple[str, ...] = ("en",)
    allowed_roles: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Issue:
    level: str          # error | warning
    where: str
    message: str


@dataclass
class Registry:
    purposes: Dict[str, Purpose] = field(default_factory=dict)
    issues: List[Issue] = field(default_factory=list)

    def get(self, purpose_id: str) -> Optional[Purpose]:
        return self.purposes.get(purpose_id)

    @property
    def errors(self) -> List[Issue]:
        return [i for i in self.issues if i.level == "error"]

    @classmethod
    def from_toml(cls, text: str) -> Registry:
        doc = tomllib.loads(text)
        unknown = set(doc) - {"purpose"}
        if unknown:
            raise ValueError(f"unknown top-level key(s) in registry: {sorted(unknown)}")
        reg = cls()
        for i, raw in enumerate(doc.get("purpose", []), 1):
            where = f"purpose #{i}" + (f" ({raw.get('id')})" if isinstance(raw, dict) and raw.get("id") else "")
            known = {f for f in Purpose.__dataclass_fields__}
            bad = set(raw) - known
            if bad:
                reg.issues.append(Issue("error", where, f"unknown key(s): {sorted(bad)}"))
                continue
            try:
                p = Purpose(
                    id=str(raw.get("id", "")), version=int(raw.get("version", 1)), title=str(raw.get("title", "")),
                    description=str(raw.get("description", "")), basis=str(raw.get("basis", "consent")), basis_ref=str(raw.get("basis_ref", "")),
                    data_fields=tuple(str(x) for x in raw.get("data_fields", [])),
                    retention_days=(int(raw["retention_days"]) if "retention_days" in raw else None),
                    children=str(raw.get("children", "forbidden")), child_exemption=str(raw.get("child_exemption", "")),
                    flags=tuple(str(x) for x in raw.get("flags", [])), processors=tuple(str(x) for x in raw.get("processors", [])),
                    notice_id=str(raw.get("notice_id", "")), languages=tuple(str(x) for x in raw.get("languages", ["en"])),
                    allowed_roles=tuple(str(x) for x in raw.get("allowed_roles", [])),
                )
            except (TypeError, ValueError) as e:
                reg.issues.append(Issue("error", where, f"bad value: {e}"))
                continue
            if p.id in reg.purposes:
                reg.issues.append(Issue("error", where, "duplicate purpose id"))
                continue
            reg.purposes[p.id] = p
            reg.issues.extend(lint(p, where))
        return reg


def lint(p: Purpose, where: str) -> List[Issue]:
    out: List[Issue] = []

    def err(m: str) -> None:
        out.append(Issue("error", where, m))

    def warn(m: str) -> None:
        out.append(Issue("warning", where, m))

    if not _ID.match(p.id):
        err("id must be lower-case letters, digits and underscores, starting with a letter (2-41 characters)")
    if p.version < 1:
        err("version must be 1 or more")
    if p.basis not in BASES:
        err(f"basis must be one of {BASES}")
    if p.children not in CHILD_RULES:
        err(f"children must be one of {CHILD_RULES}")
    bad_flags = [f for f in p.flags if f not in RISK_FLAGS]
    if bad_flags:
        err(f"unknown flag(s) {bad_flags}; known: {RISK_FLAGS}")
    if not p.title.strip():
        err("title is required")
    if not p.description.strip():
        err("description is required: the notice must say what the data is used for")
    if p.basis == "consent" and not p.data_fields:
        err("a consent purpose must list the data_fields it covers, so consent is limited to what is necessary")
    if p.basis != "consent" and not p.basis_ref.strip():
        err(f"basis '{p.basis}' needs basis_ref: name the provision or law you rely on")
    if p.basis != "consent" and p.retention_days is None:
        err("purposes without consent need retention_days, since nothing else ends them")
    if p.retention_days is not None and p.retention_days < 0:
        err("retention_days cannot be negative")
    if p.children == "exempt" and not p.child_exemption.strip():
        err("children = 'exempt' needs child_exemption: name the Fourth Schedule entry you rely on")
    if p.children == "verifiable_consent" and p.basis != "consent":
        err("children = 'verifiable_consent' needs basis = 'consent': a child's data is processed on a parent's or guardian's verifiable consent")
    if p.children == "verifiable_consent" and p.flags:
        err(f"flags {list(p.flags)} (tracking, behavioural monitoring, targeted advertising) are prohibited for children; use children = 'forbidden' or 'exempt'")
    # Lint for the 'specific' and 'clear' requirements. These are heuristics for a human reviewer, not a legal test.
    d = p.description.lower()
    if p.description.strip() and len(p.description.strip()) < 40:
        warn("description is very short; a data principal should be able to tell what happens to their data")
    for phrase in _VAGUE:
        if phrase in d:
            warn(f"description contains the open-ended phrase '{phrase}', which undermines a 'specific' purpose")
    if len(p.data_fields) > 12:
        warn(f"{len(p.data_fields)} data fields under one purpose; check this is not several purposes bundled together")
    if p.basis == "consent" and not p.notice_id:
        warn("no notice_id: record which notice text the principal saw, or consent evidence is weak")
    if len(p.title) > 120:
        warn("title is longer than 120 characters")
    return out
