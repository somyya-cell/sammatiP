"""Store connectors: find, count, redact and delete one person's rows in a SQLite table, a JSONL file or a CSV file.

Every connector answers the same questions so the erasure engine does not care where data lives:

  count(...)       how many rows still hold data in these columns for this person (used to verify erasure)
  erase(...)       redact the columns (or delete the rows) and return how many rows changed
  tag_rows(...)    HMAC tags of the identifiers in every row, so a restored backup can be re-cleaned without keeping identifiers

Identifiers are bound as parameters; table and column names are validated against the real schema and a strict pattern.
File connectors rewrite atomically (write, fsync, rename) under an advisory lock; an application that appends to the same
file without taking the lock can lose that append, which docs/LIMITATIONS.md states plainly.
"""
from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import re
import sqlite3
import tempfile
import threading
from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from .inventory import Store, Target

try:                                    # POSIX advisory locks; on other platforms fall back to a process-wide lock
    import fcntl
except ImportError:                     # pragma: no cover
    fcntl = None                        # type: ignore[assignment]

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_PROCESS_LOCK = threading.RLock()
MAX_FILE_BYTES = 512 * 1024 * 1024


class ConnectorError(RuntimeError):
    pass


def _check_ident(name: str) -> str:
    if not _IDENT.match(name):
        raise ConnectorError(f"unsafe identifier {name!r}")
    return name


def _blank(v: Any) -> bool:
    return v is None or (isinstance(v, str) and v == "")


class Connector(ABC):
    def __init__(self, store: Store, location: str) -> None:
        self.store, self.location = store, location

    def usable_identifiers(self, target: Target, identifiers: Dict[str, str]) -> List[Tuple[str, str]]:
        """(column, value) pairs for the identifiers this target can be matched on and that the caller supplied."""
        out = []
        for ident, col in target.match:
            v = identifiers.get(ident)
            if v is not None and str(v) != "":
                out.append((col, str(v)))
        return out

    @abstractmethod
    def count(self, target: Target, identifiers: Dict[str, str], columns: Sequence[str], older_than: Optional[str] = None) -> int: ...

    @abstractmethod
    def erase(self, target: Target, identifiers: Dict[str, str], columns: Sequence[str], older_than: Optional[str] = None, delete_rows: bool = False) -> int: ...

    @abstractmethod
    def tag_rows(self, target: Target, tagger: Callable[[str, str], str]) -> Iterator[Tuple[Any, List[str], Optional[str]]]: ...

    @abstractmethod
    def erase_refs(self, target: Target, refs: Sequence[Any], columns: Sequence[str], delete_rows: bool) -> int: ...

    @abstractmethod
    def past(self, target: Target, older_than: str, columns: Optional[Sequence[str]] = None, limit: int = 1000) -> List[Dict[str, str]]:
        """Distinct identifier sets (identifier name -> value) of rows whose time_column is before `older_than` and that still hold a value
        in at least one of `columns` (all declared columns if None). Rows that were already erased are not returned."""

    def unresolved(self, target: Target, identifiers: Dict[str, str]) -> int:
        """Rows that might hold this person's data but cannot be parsed, so erasure cannot be proved. Zero for structured stores."""
        return 0


# ---------------------------------------------------------------------------------------------------------- SQLite
class SQLiteConnector(Connector):
    def _conn(self) -> sqlite3.Connection:
        if not os.path.exists(self.location):
            raise ConnectorError(f"store file not found: {os.path.basename(self.location)}")
        c = sqlite3.connect(self.location, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        return c

    def _columns(self, c: sqlite3.Connection, table: str) -> Dict[str, sqlite3.Row]:
        rows = c.execute(f"PRAGMA table_info({_check_ident(table)})").fetchall()
        if not rows:
            raise ConnectorError(f"table '{table}' does not exist")
        return {r["name"]: r for r in rows}

    def _where(self, cols: Dict[str, Any], target: Target, identifiers: Dict[str, str], older_than: Optional[str]) -> Tuple[str, List[Any]]:
        pairs = self.usable_identifiers(target, identifiers)
        if not pairs:
            return "", []
        for col, _ in pairs:
            if col not in cols:
                raise ConnectorError(f"match column '{col}' is not in table '{target.name}'")
        clause = "(" + " OR ".join(f"{_check_ident(col)} = ? COLLATE NOCASE" for col, _ in pairs) + ")"
        args: List[Any] = [v for _, v in pairs]
        if older_than is not None:
            if not target.time_column or target.time_column not in cols:
                raise ConnectorError(f"time_column '{target.time_column}' is not in table '{target.name}'")
            clause += f" AND {_check_ident(target.time_column)} < ?"
            args.append(older_than)
        return clause, args

    def count(self, target: Target, identifiers: Dict[str, str], columns: Sequence[str], older_than: Optional[str] = None) -> int:
        c = self._conn()
        try:
            cols = self._columns(c, target.name)
            where, args = self._where(cols, target, identifiers, older_than)
            if not where:
                return 0
            nonblank = _nonblank_sql(cols, columns)
            if not nonblank:
                return 0
            return int(c.execute(f"SELECT COUNT(*) FROM {target.name} WHERE {where} AND ({nonblank})", args).fetchone()[0])
        finally:
            c.close()

    def erase(self, target: Target, identifiers: Dict[str, str], columns: Sequence[str], older_than: Optional[str] = None, delete_rows: bool = False) -> int:
        c = self._conn()
        try:
            cols = self._columns(c, target.name)
            where, args = self._where(cols, target, identifiers, older_than)
            if not where:
                return 0
            c.execute("BEGIN IMMEDIATE")
            try:
                if delete_rows:
                    n = c.execute(f"DELETE FROM {target.name} WHERE {where}", args).rowcount
                else:
                    sets, vals = [], []
                    for col in columns:
                        if col not in cols:
                            continue
                        info = cols[col]
                        sets.append(f"{_check_ident(col)} = ?")
                        vals.append(_blank_for(info) if info["notnull"] else None)
                    if not sets:
                        c.execute("ROLLBACK")
                        return 0
                    nonblank = " OR ".join(f"({col} IS NOT NULL AND {col} <> '')" for col in columns if col in cols)
                    n = c.execute(f"UPDATE {target.name} SET {', '.join(sets)} WHERE {where} AND ({nonblank})", vals + args).rowcount
                c.execute("COMMIT")
                return int(n)
            except BaseException:
                c.execute("ROLLBACK")
                raise
        finally:
            c.close()

    def tag_rows(self, target: Target, tagger: Callable[[str, str], str]) -> Iterator[Tuple[Any, List[str], Optional[str]]]:
        c = self._conn()
        try:
            cols = self._columns(c, target.name)
            pairs = [(i, col) for i, col in target.match if col in cols]
            if not pairs:
                return
            tcol = target.time_column if target.time_column in cols else ""
            extra = f", {_check_ident(tcol)} AS _t" if tcol else ""
            for r in c.execute(f"SELECT rowid AS _rid, {', '.join(_check_ident(col) for _, col in pairs)}{extra} FROM {target.name}"):
                tags = [tagger(i, str(r[col])) for i, col in pairs if not _blank(r[col])]
                if tags:
                    yield r["_rid"], tags, (str(r["_t"]) if tcol and r["_t"] is not None else None)
        finally:
            c.close()

    def past(self, target: Target, older_than: str, columns: Optional[Sequence[str]] = None, limit: int = 1000) -> List[Dict[str, str]]:
        if not target.time_column:
            return []
        c = self._conn()
        try:
            cols = self._columns(c, target.name)
            if target.time_column not in cols:
                raise ConnectorError(f"time_column '{target.time_column}' is not in table '{target.name}'")
            pairs = [(i, col) for i, col in target.match if col in cols]
            if not pairs:
                return []
            sel = ", ".join(_check_ident(col) for _, col in pairs)
            nonblank = _nonblank_sql(cols, list(columns) if columns is not None else [f.column for f in target.fields])
            if not nonblank:
                return []
            out, seen = [], set()
            for r in c.execute(f"SELECT DISTINCT {sel} FROM {target.name} WHERE {_check_ident(target.time_column)} < ? AND ({nonblank}) LIMIT ?", (older_than, int(limit))):
                d = {i: str(r[col]) for i, col in pairs if not _blank(r[col])}
                key = tuple(sorted(d.items()))
                if d and key not in seen:
                    seen.add(key)
                    out.append(d)
            return out
        finally:
            c.close()

    def erase_refs(self, target: Target, refs: Sequence[Any], columns: Sequence[str], delete_rows: bool) -> int:
        if not refs:
            return 0
        c = self._conn()
        try:
            cols = self._columns(c, target.name)
            c.execute("BEGIN IMMEDIATE")
            try:
                total = 0
                for i in range(0, len(refs), 500):
                    chunk = list(refs[i:i + 500])
                    ph = ",".join("?" * len(chunk))
                    if delete_rows:
                        total += c.execute(f"DELETE FROM {target.name} WHERE rowid IN ({ph})", chunk).rowcount
                    else:
                        sets = [f"{_check_ident(col)} = ?" for col in columns if col in cols]
                        vals = [(_blank_for(cols[col]) if cols[col]["notnull"] else None) for col in columns if col in cols]
                        if sets:
                            total += c.execute(f"UPDATE {target.name} SET {', '.join(sets)} WHERE rowid IN ({ph})", vals + chunk).rowcount
                c.execute("COMMIT")
                return total
            except BaseException:
                c.execute("ROLLBACK")
                raise
        finally:
            c.close()


def _is_numeric(info: sqlite3.Row) -> bool:
    t = (info["type"] or "").upper()
    return any(k in t for k in ("INT", "REAL", "FLOA", "DOUB", "NUM"))


def _nonblank_sql(cols: Dict[str, sqlite3.Row], columns: Sequence[str]) -> str:
    """SQL for 'this row still holds a value in one of these columns'. A NOT NULL numeric column is blanked to 0, so 0 counts as blank there."""
    parts = []
    for col in columns:
        info = cols.get(col)
        if info is None:
            continue
        name = _check_ident(col)
        if info["notnull"] and _is_numeric(info):
            parts.append(f"({name} <> 0)")
        else:
            parts.append(f"({name} IS NOT NULL AND {name} <> '')")
    return " OR ".join(parts)


def _blank_for(info: sqlite3.Row) -> Any:
    t = (info["type"] or "").upper()
    return 0 if any(k in t for k in ("INT", "REAL", "FLOA", "DOUB", "NUM")) else ""


# ------------------------------------------------------------------------------------------------- file locking
@contextlib.contextmanager
def _locked(path: str) -> Iterator[None]:
    with _PROCESS_LOCK:
        if fcntl is None:                # pragma: no cover
            yield
            return
        fd = os.open(path + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def _atomic_write(path: str, data: bytes) -> None:
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=".sammati-", dir=d)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        with contextlib.suppress(OSError):
            os.chmod(tmp, os.stat(path).st_mode & 0o777)
        os.replace(tmp, path)
        if os.name != "nt":
            dfd = os.open(d, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


class _Snapshot:
    """An immutable view of a parsed file. Readers must not modify `rows`."""

    def __init__(self, sig: Tuple[int, int, int], rows: List[Optional[Dict[str, Any]]]) -> None:
        self.sig, self.rows = sig, rows
        self._idx: Dict[str, Dict[str, List[int]]] = {}

    def index(self, col: str) -> Dict[str, List[int]]:
        got = self._idx.get(col)
        if got is None:
            got = {}
            for i, r in enumerate(self.rows):
                if r is not None and not _blank(r.get(col)):
                    got.setdefault(str(r.get(col)).casefold(), []).append(i)
            self._idx[col] = got
        return got


class _RowFile(Connector):
    """Shared logic for line-oriented files. Subclasses parse into a list of (dict | None, raw) rows and serialise back."""

    @abstractmethod
    def _load(self) -> Tuple[List[Optional[Dict[str, Any]]], List[str], Any]: ...

    @abstractmethod
    def _dump(self, rows: List[Optional[Dict[str, Any]]], raws: List[str], meta: Any) -> bytes: ...

    def _read_checked(self) -> None:
        if not os.path.exists(self.location):
            raise ConnectorError(f"store file not found: {os.path.basename(self.location)}")
        if os.path.getsize(self.location) > MAX_FILE_BYTES:
            raise ConnectorError("store file is larger than the connector limit")

    def _snapshot(self) -> _Snapshot:
        """Parsed rows plus lazy per-column indexes, reused while the file is unchanged (same inode, size and mtime).

        Read-only operations use this so that a sweep over thousands of people parses the file once, not once per person. Writers never use
        it: erase() and erase_refs() always re-read under the lock. A change made in the same clock tick with the same size would go unseen
        by a reader, which at worst makes a count one step stale; the erase that follows re-reads, and verification re-counts afterwards.
        """
        with _locked(self.location):
            self._read_checked()
            st = os.stat(self.location)
            sig = (st.st_ino, st.st_size, st.st_mtime_ns)
            cached = getattr(self, "_snap", None)
            if cached is not None and cached.sig == sig:
                return cached
            rows, _raws, _ = self._load()
            snap = _Snapshot(sig, rows)
            self._snap = snap
            return snap

    @staticmethod
    def _matches(row: Dict[str, Any], pairs: List[Tuple[str, str]]) -> bool:
        return any(not _blank(row.get(col)) and str(row.get(col)).casefold() == v.casefold() for col, v in pairs)

    @staticmethod
    def _old_enough(row: Dict[str, Any], tcol: str, older_than: Optional[str]) -> bool:
        if older_than is None:
            return True
        v = row.get(tcol)
        return isinstance(v, str) and v < older_than       # a missing or odd timestamp means age unknown: keep the row

    def count(self, target: Target, identifiers: Dict[str, str], columns: Sequence[str], older_than: Optional[str] = None) -> int:
        pairs = self.usable_identifiers(target, identifiers)
        if not pairs:
            return 0
        snap = self._snapshot()
        hit: set = set()
        for col, v in pairs:
            hit.update(snap.index(col).get(v.casefold(), ()))
        n = 0
        for i in hit:
            r = snap.rows[i]
            if r is not None and self._old_enough(r, target.time_column, older_than) and any(not _blank(r.get(col)) for col in columns):
                n += 1
        return n

    def erase(self, target: Target, identifiers: Dict[str, str], columns: Sequence[str], older_than: Optional[str] = None, delete_rows: bool = False) -> int:
        pairs = self.usable_identifiers(target, identifiers)
        if not pairs:
            return 0
        with _locked(self.location):
            self._read_checked()
            rows, raws, meta = self._load()
            n = 0
            keep_rows: List[Optional[Dict[str, Any]]] = []
            keep_raws: List[str] = []
            for r, raw in zip(rows, raws, strict=True):
                if r is not None and self._matches(r, pairs) and self._old_enough(r, target.time_column, older_than):
                    if delete_rows:
                        n += 1
                        continue
                    if any(not _blank(r.get(col)) for col in columns):
                        for col in columns:
                            if col in r:
                                r[col] = None
                        n += 1
                keep_rows.append(r)
                keep_raws.append(raw)
            if n:
                _atomic_write(self.location, self._dump(keep_rows, keep_raws, meta))
            return n

    def past(self, target: Target, older_than: str, columns: Optional[Sequence[str]] = None, limit: int = 1000) -> List[Dict[str, str]]:
        if not target.time_column:
            return []
        check = list(columns) if columns is not None else [f.column for f in target.fields]
        rows = self._snapshot().rows
        out, seen = [], set()
        for r in rows:
            if r is None or not self._old_enough(r, target.time_column, older_than) or not any(not _blank(r.get(col)) for col in check):
                continue
            d = {i: str(r[col]) for i, col in target.match if not _blank(r.get(col))}
            key = tuple(sorted(d.items()))
            if d and key not in seen:
                seen.add(key)
                out.append(d)
                if len(out) >= limit:
                    break
        return out

    def tag_rows(self, target: Target, tagger: Callable[[str, str], str]) -> Iterator[Tuple[Any, List[str], Optional[str]]]:
        rows = self._snapshot().rows
        for n, r in enumerate(rows):
            if r is None:
                continue
            tags = [tagger(i, str(r[col])) for i, col in target.match if not _blank(r.get(col))]
            if tags:
                tv = r.get(target.time_column) if target.time_column else None
                yield n, tags, (tv if isinstance(tv, str) else None)

    def erase_refs(self, target: Target, refs: Sequence[Any], columns: Sequence[str], delete_rows: bool) -> int:
        want = set(refs)
        if not want:
            return 0
        with _locked(self.location):
            self._read_checked()
            rows, raws, meta = self._load()
            n = 0
            out_rows: List[Optional[Dict[str, Any]]] = []
            out_raws: List[str] = []
            for i, (r, raw) in enumerate(zip(rows, raws, strict=True)):
                if i in want and r is not None:
                    n += 1
                    if delete_rows:
                        continue
                    for col in columns:
                        if col in r:
                            r[col] = None
                out_rows.append(r)
                out_raws.append(raw)
            if n:
                _atomic_write(self.location, self._dump(out_rows, out_raws, meta))
            return n


class JsonlConnector(_RowFile):
    def _load(self) -> Tuple[List[Optional[Dict[str, Any]]], List[str], Any]:
        with open(self.location, encoding="utf-8", errors="surrogateescape", newline="") as fh:
            lines = fh.read().split("\n")
        trailing = lines and lines[-1] == ""
        if trailing:
            lines.pop()
        rows: List[Optional[Dict[str, Any]]] = []
        for ln in lines:
            try:
                obj = json.loads(ln) if ln.strip() else None
            except (ValueError, RecursionError):
                obj = None
            rows.append(obj if isinstance(obj, dict) else None)
        return rows, lines, trailing

    def _dump(self, rows: List[Optional[Dict[str, Any]]], raws: List[str], meta: Any) -> bytes:
        out = []
        for r, raw in zip(rows, raws, strict=True):
            if r is None:
                out.append(raw)
                continue
            try:
                same = json.loads(raw) == r
            except (ValueError, RecursionError):
                same = False
            out.append(raw if same else json.dumps(r, ensure_ascii=False, separators=(",", ":")))   # untouched lines stay byte-identical
        text = "\n".join(out) + ("\n" if meta and out else "")
        return text.encode("utf-8", errors="surrogateescape")

    def unresolved(self, target: Target, identifiers: Dict[str, str]) -> int:
        pairs = self.usable_identifiers(target, identifiers)
        if not pairs:
            return 0
        with _locked(self.location):
            self._read_checked()
            rows, raws, _ = self._load()
        return sum(1 for r, raw in zip(rows, raws, strict=True) if r is None and raw.strip() and any(v.casefold() in raw.casefold() for _, v in pairs))


class CsvConnector(_RowFile):
    def _load(self) -> Tuple[List[Optional[Dict[str, Any]]], List[str], Any]:
        with open(self.location, encoding="utf-8", errors="surrogateescape", newline="") as fh:
            text = fh.read()
        rdr = csv.reader(io.StringIO(text))
        try:
            header = next(rdr)
        except StopIteration:
            return [], [], []
        rows: List[Optional[Dict[str, Any]]] = []
        raws: List[str] = []
        for rec in rdr:
            raws.append(",".join(rec))
            rows.append({h: (rec[i] if i < len(rec) else "") for i, h in enumerate(header)} if rec else None)
        return rows, raws, header

    def _dump(self, rows: List[Optional[Dict[str, Any]]], raws: List[str], meta: Any) -> bytes:
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(meta)
        for r in rows:
            if r is not None:
                w.writerow(["" if r.get(h) is None else r.get(h) for h in meta])
        return buf.getvalue().encode("utf-8", errors="surrogateescape")


# -------------------------------------------------------------------------------------------------- processors
class ProcessorConnector(Connector):
    """A third party that holds data on our behalf and must be told to erase it (Act s.8(7)).

    `request(job_id, identifiers, columns)` asks the processor and returns an acknowledgement id; `confirm(ack)` returns
    True once the processor says it is done. Erasure cannot be proved from outside, so the receipt says
    'confirmed by processor', not 'verified'. The engine stores the ack id with the step, so a restart loses nothing.
    """

    def __init__(self, store: Store, request: Callable[[str, Dict[str, str], Sequence[str]], str], confirm: Callable[[str], bool]) -> None:
        super().__init__(store, "")
        self._request, self._confirm = request, confirm

    def ask(self, job_id: str, identifiers: Dict[str, str], columns: Sequence[str]) -> str:
        return str(self._request(job_id, dict(identifiers), list(columns)))

    def done(self, ack: str) -> bool:
        return bool(self._confirm(ack))

    def count(self, target: Target, identifiers: Dict[str, str], columns: Sequence[str], older_than: Optional[str] = None) -> int:
        return 0

    def erase(self, target: Target, identifiers: Dict[str, str], columns: Sequence[str], older_than: Optional[str] = None, delete_rows: bool = False) -> int:
        raise ConnectorError("use ask() and done() for processors")

    def past(self, target: Target, older_than: str, columns: Optional[Sequence[str]] = None, limit: int = 1000) -> List[Dict[str, str]]:
        return []

    def tag_rows(self, target: Target, tagger: Callable[[str, str], str]) -> Iterator[Tuple[Any, List[str], Optional[str]]]:
        return iter(())

    def erase_refs(self, target: Target, refs: Sequence[Any], columns: Sequence[str], delete_rows: bool) -> int:
        return 0


def make_connector(store: Store, location: str) -> Connector:
    if store.kind == "sqlite":
        return SQLiteConnector(store, location)
    if store.kind == "jsonl":
        return JsonlConnector(store, location)
    if store.kind == "csv":
        return CsvConnector(store, location)
    raise ConnectorError(f"store '{store.id}' of kind '{store.kind}' needs a connector registered by the application")
