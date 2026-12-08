"""Shadow-data discovery: find personal identifiers in places the inventory does not mention.

The inventory says where personal data is supposed to be. Discovery looks at what is actually there (SQLite columns,
CSV and JSONL fields, logs and text files) and reports identifiers that no inventory entry declares: the debug log that
captured a phone number, the export someone left in a shared folder, the free-text `notes` column holding PAN numbers.

Read-only and bounded: SQLite is opened read-only, symlinks are not followed, files and rows are capped, and findings
carry counts and masked samples, never raw values. Run it on synthetic or consented data when testing.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
import statistics
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from .detectors import KINDS, find_all, mask
from .inventory import Inventory

MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_ROWS_PER_COLUMN = 5000
MAX_FILES = 5000
TEXT_SUFFIXES = {".log", ".txt", ".md", ".json", ".jsonl", ".ndjson", ".csv", ".tsv", ".sql", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".env", ".out", ".dump"}
SQLITE_SUFFIXES = {".db", ".sqlite", ".sqlite3"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


@dataclass
class Finding:
    store: str                  # path relative to the scan root
    location: str               # table.column, a JSON key path, or file:line
    kind: str
    count: int                  # values (structured) or occurrences (text) that matched
    sampled: int                # values or lines examined
    confidence: str             # high | medium
    shape: str                  # column | embedded | text
    samples: List[str] = field(default_factory=list)       # masked
    declared: Optional[bool] = None
    note: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class DiscoveryReport:
    root: str
    files_scanned: int = 0
    files_skipped: Dict[str, int] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def shadow(self) -> List[Finding]:
        return [f for f in self.findings if f.declared is False]

    def skip(self, why: str) -> None:
        self.files_skipped[why] = self.files_skipped.get(why, 0) + 1


def _aggregate(store: str, location: str, values: Sequence[str], hint: str, kinds: Sequence[str]) -> List[Finding]:
    """Decide, for one column's sampled values, which identifier kinds it holds."""
    vals = [v for v in values if v and v.strip()]
    if not vals:
        return []
    lens = [len(v) for v in vals]
    long_text = statistics.median(lens) > 30
    per_kind: Dict[str, List[Any]] = {}
    for v in vals:
        for h in find_all(v, hint, kinds):
            whole = len(h.text.strip()) >= len(v.strip()) - 2                 # the value is essentially just this identifier
            per_kind.setdefault(h.kind, []).append((h, whole, v))
    out = []
    for kind, items in per_kind.items():
        n_whole = sum(1 for _, w, _ in items if w)
        values_hit = len({id(v) for _, _, v in items})
        hint_match = bool(re.search(_HINTS.get(kind, "$^"), hint, re.I))
        if long_text:
            ok, shape = True, "embedded"                                       # any validated identifier inside free text is a finding
        else:
            ratio = n_whole / len(vals)
            ok, shape = (ratio >= 0.5 or (hint_match and n_whole >= 1)), "column"
            if kind == "email":
                ok = ratio >= 0.2 or hint_match or n_whole >= 1
        if not ok:
            continue
        conf = "high" if any(h.confidence == "high" for h, _, _ in items) else "medium"
        samples = [mask(kind, h.text) for h, _, _ in items[:3]]
        out.append(Finding(store, location, kind, values_hit, len(vals), conf, shape, samples))
    return out


_HINTS = {"aadhaar": r"aadhaar|aadhar|uid", "pan": r"\bpan\b|permanent", "upi": r"upi|vpa|payment", "phone": r"phone|mobile|msisdn|contact|cell|tel", "email": r"e-?mail|mail"}


def scan_sqlite(path: str, label: str, kinds: Sequence[str] = KINDS) -> List[Finding]:
    uri = "file:" + path.replace("?", "%3f").replace("#", "%23") + "?mode=ro"
    c = sqlite3.connect(uri, uri=True, timeout=10)
    c.row_factory = sqlite3.Row
    out: List[Finding] = []
    try:
        tables = [r["name"] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for t in tables:
            if not _IDENT.match(t):
                continue
            cols = [r["name"] for r in c.execute(f"PRAGMA table_info({t})") if _IDENT.match(r["name"])]
            for col in cols:
                try:
                    vals = [str(r[0]) for r in c.execute(f"SELECT {col} FROM {t} WHERE {col} IS NOT NULL LIMIT {MAX_ROWS_PER_COLUMN}") if isinstance(r[0], (str, int))]
                except sqlite3.Error:
                    continue
                out.extend(_aggregate(label, f"{t}.{col}", vals, col, kinds))
    finally:
        c.close()
    return out


def scan_csv(path: str, label: str, kinds: Sequence[str] = KINDS) -> List[Finding]:
    with open(path, encoding="utf-8", errors="replace", newline="") as fh:
        text = fh.read(MAX_FILE_BYTES)
    dialect = csv.excel_tab if (text[:2000].count("\t") > text[:2000].count(",")) else csv.excel
    rdr = csv.reader(io.StringIO(text), dialect)
    try:
        header = next(rdr)
    except StopIteration:
        return []
    cols: Dict[str, List[str]] = {h: [] for h in header}
    for n, rec in enumerate(rdr):
        if n >= MAX_ROWS_PER_COLUMN:
            break
        for i, h in enumerate(header):
            if i < len(rec):
                cols[h].append(rec[i])
    out: List[Finding] = []
    for h, vals in cols.items():
        out.extend(_aggregate(label, h, vals, h, kinds))
    return out


def _flatten(obj: Any, prefix: str = "", depth: int = 0) -> Iterator[Tuple[str, str]]:
    if depth > 5:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _flatten(v, f"{prefix}.{k}" if prefix else str(k), depth + 1)
    elif isinstance(obj, list):
        for v in obj[:50]:
            yield from _flatten(v, prefix + "[]", depth + 1)
    elif isinstance(obj, (str, int)) and not isinstance(obj, bool):
        yield prefix, str(obj)


def scan_jsonl(path: str, label: str, kinds: Sequence[str] = KINDS) -> List[Finding]:
    cols: Dict[str, List[str]] = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh):
            if n >= MAX_ROWS_PER_COLUMN:
                break
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):
                continue
            for k, v in _flatten(obj):
                if len(cols.setdefault(k, [])) < MAX_ROWS_PER_COLUMN:
                    cols[k].append(v)
    out: List[Finding] = []
    for k, vals in cols.items():
        out.extend(_aggregate(label, k, vals, k.split(".")[-1], kinds))
    return out


def scan_text(path: str, label: str, kinds: Sequence[str] = KINDS) -> List[Finding]:
    """Free text: logs, notes, dumps. Every validated identifier counts; the first few line numbers are reported."""
    agg: Dict[str, Dict[str, Any]] = {}
    lines = 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for ln, line in enumerate(fh, 1):
            lines += 1
            if len(line) > 20000:
                line = line[:20000]
            for h in find_all(line, "", kinds):
                a = agg.setdefault(h.kind, {"n": 0, "conf": "medium", "samples": [], "lines": []})
                a["n"] += 1
                if h.confidence == "high":
                    a["conf"] = "high"
                if len(a["samples"]) < 3:
                    a["samples"].append(mask(h.kind, h.text))
                    a["lines"].append(ln)
    return [Finding(label, f"lines {a['lines'][0]}..", kind, a["n"], lines, a["conf"], "text", a["samples"], note=f"first seen on line(s) {a['lines']}") for kind, a in agg.items()]


def scan_path(path: str, root: str, kinds: Sequence[str] = KINDS) -> List[Finding]:
    rel = os.path.relpath(path, root)
    suf = os.path.splitext(path)[1].lower()
    if suf in SQLITE_SUFFIXES:
        return scan_sqlite(path, rel, kinds)
    if suf in (".csv", ".tsv"):
        return scan_csv(path, rel, kinds)
    if suf in (".jsonl", ".ndjson"):
        return scan_jsonl(path, rel, kinds)
    return scan_text(path, rel, kinds)


def discover(root: str, inventory: Optional[Inventory] = None, base_dir: Optional[str] = None, kinds: Sequence[str] = KINDS) -> DiscoveryReport:
    """Scan a file or directory tree. With an inventory, mark each finding as declared or shadow."""
    root = os.path.abspath(root)
    rep = DiscoveryReport(root)
    files: List[str] = []
    if os.path.isfile(root):
        files, rootdir = [root], os.path.dirname(root)
    else:
        rootdir = root
        for dp, dns, fns in os.walk(root, followlinks=False):
            dns[:] = sorted(d for d in dns if d not in SKIP_DIRS and not os.path.islink(os.path.join(dp, d)))
            for fn in sorted(fns):
                files.append(os.path.join(dp, fn))
    for p in files:
        if rep.files_scanned >= MAX_FILES:
            rep.skip("file cap reached")
            break
        if os.path.islink(p):
            rep.skip("symlink")
            continue
        try:
            size = os.path.getsize(p)
        except OSError:
            rep.skip("unreadable")
            continue
        suf = os.path.splitext(p)[1].lower()
        if size > MAX_FILE_BYTES:
            rep.skip("too large")
            continue
        if suf not in TEXT_SUFFIXES and suf not in SQLITE_SUFFIXES and not _looks_text(p):
            rep.skip("binary or unknown type")
            continue
        try:
            rep.findings.extend(scan_path(p, rootdir, kinds))
            rep.files_scanned += 1
        except (OSError, sqlite3.Error, csv.Error, ValueError) as e:
            rep.errors.append(f"{os.path.relpath(p, rootdir)}: {type(e).__name__}: {str(e)[:120]}")
    if inventory is not None:
        mark_declared(rep, inventory, base_dir or rootdir, rootdir)
    rep.findings.sort(key=lambda f: (f.declared is not False, f.confidence != "high", f.store, f.location, f.kind))
    return rep


def _looks_text(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            chunk = fh.read(2048)
    except OSError:
        return False
    return b"\x00" not in chunk


def mark_declared(rep: DiscoveryReport, inv: Inventory, base_dir: str, rootdir: str) -> None:
    declared: Dict[str, set] = {}
    for s in inv.stores.values():
        if s.kind not in ("sqlite", "jsonl", "csv"):
            continue
        full = os.path.realpath(os.path.join(base_dir, s.location))
        rel = os.path.relpath(full, rootdir)
        for t in s.targets:
            names = {f.column for f in t.fields} | {col for _, col in t.match}
            for n in names:
                declared.setdefault(rel, set()).add(f"{t.name}.{n}" if s.kind == "sqlite" else n)
    for f in rep.findings:
        locs = declared.get(f.store, set())
        f.declared = f.location in locs and f.shape != "text"
        if f.declared is False and f.store in declared:
            f.note = (f.note + " column is in a declared store but not declared as personal data").strip()
