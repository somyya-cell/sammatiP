"""The data inventory: which stores hold personal data, in which fields, for which purposes.

It is the map every other part of Sammati reads: erasure plans come from it, retention sweeps come from it, discovery
compares what it finds against it.
"""
from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .registry import Issue, Registry

KINDS = ("sqlite", "jsonl", "csv", "processor")
ROW_POLICIES = ("redact", "delete")


@dataclass(frozen=True)
class FieldDecl:
    column: str
    purposes: Tuple[str, ...]
    category: str = "general"
    logical: str = ""                  # the name used in purpose.data_fields; defaults to the column name
    sensitive: bool = False

    @property
    def logical_name(self) -> str:
        return self.logical or self.column


@dataclass(frozen=True)
class Target:
    name: str                          # table name, or a label for a file
    match: Tuple[Tuple[str, str], ...]  # (identifier name, column) pairs used to find a person's rows
    fields: Tuple[FieldDecl, ...]
    time_column: str = ""              # ISO timestamp column used by retention sweeps
    row_policy: str = "redact"         # redact: blank the personal columns; delete: remove the row once nothing personal remains


@dataclass(frozen=True)
class Store:
    id: str
    kind: str
    location: str
    targets: Tuple[Target, ...]
    description: str = ""
    owner: str = ""
    processors: Tuple[str, ...] = ()


@dataclass
class Inventory:
    stores: Dict[str, Store] = field(default_factory=dict)
    issues: List[Issue] = field(default_factory=list)

    @property
    def errors(self) -> List[Issue]:
        return [i for i in self.issues if i.level == "error"]

    def fields_for_purpose(self, purpose_id: str) -> List[Tuple[Store, Target, FieldDecl]]:
        return [(s, t, f) for s in self.stores.values() for t in s.targets for f in t.fields if purpose_id in f.purposes]

    @classmethod
    def from_toml(cls, text: str, registry: Optional[Registry] = None) -> Inventory:
        doc = tomllib.loads(text)
        unknown = set(doc) - {"store"}
        if unknown:
            raise ValueError(f"unknown top-level key(s) in inventory: {sorted(unknown)}")
        inv = cls()
        for i, raw in enumerate(doc.get("store", []), 1):
            where = f"store #{i}" + (f" ({raw.get('id')})" if raw.get("id") else "")
            bad = set(raw) - {"id", "kind", "location", "description", "owner", "processors", "target"}
            if bad:
                inv.issues.append(Issue("error", where, f"unknown key(s): {sorted(bad)}"))
                continue
            targets = []
            for j, t in enumerate(raw.get("target", []), 1):
                twhere = f"{where} target #{j}" + (f" ({t.get('name')})" if t.get("name") else "")
                badt = set(t) - {"name", "match", "time_column", "row_policy", "field"}
                if badt:
                    inv.issues.append(Issue("error", twhere, f"unknown key(s): {sorted(badt)}"))
                    continue
                fds = []
                for k, f in enumerate(t.get("field", []), 1):
                    badf = set(f) - {"column", "purposes", "category", "logical", "sensitive"}
                    if badf:
                        inv.issues.append(Issue("error", f"{twhere} field #{k}", f"unknown key(s): {sorted(badf)}"))
                        continue
                    fds.append(FieldDecl(str(f.get("column", "")), tuple(str(p) for p in f.get("purposes", [])), str(f.get("category", "general")),
                                         str(f.get("logical", "")), bool(f.get("sensitive", False))))
                match = tuple(sorted((str(a), str(b)) for a, b in dict(t.get("match", {})).items()))
                targets.append(Target(str(t.get("name", "")), match, tuple(fds), str(t.get("time_column", "")), str(t.get("row_policy", "redact"))))
            sid = str(raw.get("id", ""))
            if sid in inv.stores:
                inv.issues.append(Issue("error", where, "duplicate store id"))
                continue
            inv.stores[sid] = Store(sid, str(raw.get("kind", "")), str(raw.get("location", "")), tuple(targets), str(raw.get("description", "")),
                                    str(raw.get("owner", "")), tuple(str(p) for p in raw.get("processors", [])))
        inv.issues.extend(check(inv, registry))
        return inv


_SQL_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def check(inv: Inventory, registry: Optional[Registry]) -> List[Issue]:
    out: List[Issue] = []
    for s in inv.stores.values():
        w = f"store {s.id}"
        if not s.id or not s.id.replace("_", "").replace("-", "").isalnum():
            out.append(Issue("error", w, "id must be letters, digits, '-' and '_'"))
        if s.kind not in KINDS:
            out.append(Issue("error", w, f"kind must be one of {KINDS}"))
        if not s.location and s.kind != "processor":
            out.append(Issue("error", w, "location is required"))
        if not s.owner:
            out.append(Issue("warning", w, "no owner: someone must be accountable for this store"))
        if not s.targets:
            out.append(Issue("error", w, "no targets declared"))
        for t in s.targets:
            tw = f"{w} target {t.name}"
            if not t.name:
                out.append(Issue("error", tw, "name is required"))
            if s.kind == "sqlite":
                names = [("target name", t.name)] + [("column", f.column) for f in t.fields] + [("match column", c) for _, c in t.match] + ([("time_column", t.time_column)] if t.time_column else [])
                for what, n in names:
                    if n and not _SQL_IDENT.match(n):
                        out.append(Issue("error", tw, f"{what} {n!r} is not a plain SQL identifier (letters, digits, underscore; at most 64 characters)"))
            if t.row_policy not in ROW_POLICIES:
                out.append(Issue("error", tw, f"row_policy must be one of {ROW_POLICIES}"))
            if not t.match and s.kind != "processor":
                out.append(Issue("error", tw, "match is empty: without it a person's rows cannot be found, so they cannot be erased"))
            if not t.fields:
                out.append(Issue("warning", tw, "no fields declared"))
            seen = set()
            for f in t.fields:
                fw = f"{tw} field {f.column}"
                if not f.column:
                    out.append(Issue("error", fw, "column is required"))
                if f.column in seen:
                    out.append(Issue("error", fw, "declared twice"))
                seen.add(f.column)
                if not f.purposes:
                    out.append(Issue("error", fw, "no purpose: personal data without a purpose should not be held"))
                if registry is not None:
                    for pid in f.purposes:
                        p = registry.get(pid)
                        if p is None:
                            out.append(Issue("error", fw, f"purpose '{pid}' is not in the registry"))
                        elif p.data_fields and f.logical_name not in p.data_fields:
                            out.append(Issue("warning", fw, f"'{f.logical_name}' is not listed in purpose '{pid}' data_fields (data minimisation)"))
    return out


def resolve_location(base_dir: str, location: str) -> str:
    """Resolve a store location against the work directory and refuse anything that escapes it."""
    full = os.path.realpath(os.path.join(base_dir, location))
    root = os.path.realpath(base_dir)
    if full != root and not full.startswith(root + os.sep):
        raise ValueError(f"store location {location!r} escapes the work directory")
    return full
