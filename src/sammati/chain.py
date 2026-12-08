"""Hash chains: each record commits to the one before it, so editing, deleting or reordering history is detectable.

A chain does not prevent tampering by someone who can rewrite the whole table and recompute every hash. To close
that gap, publish or sign the head hash somewhere the database administrator cannot write (see docs/THREAT_MODEL.md).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

GENESIS = "0" * 64


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def link(prev_hash: str, payload: Any) -> str:
    return hashlib.sha256(prev_hash.encode("ascii") + b"\n" + canonical(payload)).hexdigest()


class ChainTable:
    """An append-only table whose rows are hash-linked. `columns` are the payload columns, in a fixed order.

    The table must also have `seq INTEGER PRIMARY KEY AUTOINCREMENT`, `prev_hash` and `hash` columns. Table and column
    names come from constants in this package, never from user input.
    """

    def __init__(self, table: str, columns: Tuple[str, ...]) -> None:
        self.table, self.columns = table, columns
        self._insert = f"INSERT INTO {table} ({', '.join(columns)}, prev_hash, hash) VALUES ({', '.join('?' * (len(columns) + 2))})"
        self._select = f"SELECT seq, {', '.join(columns)}, prev_hash, hash FROM {table}"

    def head(self, conn: sqlite3.Connection) -> Tuple[int, str]:
        row = conn.execute(f"SELECT seq, hash FROM {self.table} ORDER BY seq DESC LIMIT 1").fetchone()
        return (int(row["seq"]), str(row["hash"])) if row else (0, GENESIS)

    def append(self, conn: sqlite3.Connection, values: Dict[str, Any]) -> Tuple[int, str]:
        """Append one row. The caller must hold a write transaction so the head cannot move underneath us."""
        if set(values) != set(self.columns):
            raise ValueError(f"expected columns {self.columns}, got {tuple(values)}")
        _, prev = self.head(conn)
        h = link(prev, {c: values[c] for c in self.columns})
        cur = conn.execute(self._insert, tuple(values[c] for c in self.columns) + (prev, h))
        return int(cur.lastrowid or 0), h

    def verify(self, conn: sqlite3.Connection, anchor: Optional[Tuple[int, str]] = None, base: Optional[Tuple[int, str]] = None) -> ChainResult:
        """Check every link. `anchor` is a (seq, hash) you recorded earlier; `base` is the (seq, hash) of the last row legitimately pruned."""
        prev, n = (base[1] if base else GENESIS), 0
        anchored = anchor is None
        for row in conn.execute(self._select + " ORDER BY seq"):
            n += 1
            seq = int(row["seq"])
            if base and n == 1 and seq <= base[0]:
                return ChainResult(False, n, seq, "rows that should have been pruned are still present or the base is wrong", prev)
            if row["prev_hash"] != prev:
                return ChainResult(False, n, seq, "prev_hash does not match the previous row (a row was removed, inserted or reordered)", prev)
            expect = link(prev, {c: row[c] for c in self.columns})
            if row["hash"] != expect:
                return ChainResult(False, n, seq, "row content does not match its hash (the row was edited)", prev)
            prev = str(row["hash"])
            if anchor is not None and seq == anchor[0]:
                if prev != anchor[1]:
                    return ChainResult(False, n, seq, "the anchored head hash does not match: history before the anchor was rewritten", prev)
                anchored = True
        if not anchored:
            return ChainResult(False, n, anchor[0] if anchor else 0, "the anchored row is missing: the chain was truncated", prev)
        return ChainResult(True, n, 0, "ok", prev)


@dataclass(frozen=True)
class ChainResult:
    ok: bool
    rows: int
    first_bad_seq: int
    message: str
    head: str
