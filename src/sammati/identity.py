"""Pseudonymous principals.

Everything Sammati stores about a person is keyed by a random `pid`. The only link between real identifiers (an email
address, a phone number, a customer id) and the pid is a set of alias rows, each found by an HMAC of the identifier's
name and normalised value under a secret master key. Deleting those rows ("unlinking") leaves the consent ledger,
access log and receipts intact as evidence while making them unattributable: nobody can recompute the pid from an
identifier, because the pid is random.

This is not encryption and does not erase data held elsewhere. It is the step that lets an organisation keep
proof-of-consent history without keeping the person.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import unicodedata
from typing import Dict, List, Mapping, Optional

from .db import Database
from .timeutil import Clock, iso

AGE_CLASSES = ("adult", "child", "guardian-managed")
_PHONE = re.compile(r"^\+?\d{10,13}$")
_NAME = re.compile(r"^[a-z][a-z0-9_]{0,30}$")


class IdentityConflict(ValueError):
    """Two identifiers that were given as one person already belong to different principals."""


def normalise(identifier: str) -> str:
    """Canonical form used for lookups, so 'Asha@Example.com ' and 'asha@example.com' are the same person."""
    if not isinstance(identifier, str):
        raise TypeError("identifier must be a string")
    s = unicodedata.normalize("NFKC", identifier).strip()
    if not s or len(s) > 320:
        raise ValueError("identifier must be 1-320 characters")
    compact = re.sub(r"[\s\-().]", "", s)
    if _PHONE.match(compact):
        return "tel:" + compact[-10:]
    return s.casefold()


def load_or_create_key(path: str, nbytes: int = 32) -> bytes:
    """Read a secret key file, creating it (mode 0600) if absent. Refuses a key file readable by group or others."""
    if os.path.exists(path):
        if os.name == "posix" and os.stat(path).st_mode & 0o077:
            raise PermissionError(f"{path} is readable by other users; run: chmod 600 {path}")
        with open(path, "rb") as fh:
            key = fh.read()
        if len(key) < 16:
            raise ValueError(f"{path} holds fewer than 16 bytes; delete it to generate a new key (this unlinks existing identities)")
        return key
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    key = secrets.token_bytes(nbytes)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    return key


class IdentityMap:
    def __init__(self, db: Database, master_key: bytes, clock: Clock) -> None:
        if len(master_key) < 16:
            raise ValueError("master key too short")
        self.db, self._key, self.clock = db, master_key, clock

    # --------------------------------------------------------------------------------------------- tags
    def tag(self, identifier: str, name: str = "id") -> str:
        """HMAC of 'name:normalised value'. The name keeps an email and a customer id with the same text from colliding."""
        if not _NAME.match(name):
            raise ValueError("identifier name must be lower-case letters, digits and underscores")
        return hmac.new(self._key, f"{name}:{normalise(identifier)}".encode(), hashlib.sha256).hexdigest()

    def _tags(self, identifiers: Mapping[str, str]) -> Dict[str, str]:
        out = {}
        for name, value in identifiers.items():
            if isinstance(value, str) and value.strip() and not name.startswith("_"):
                out[name] = self.tag(value, name)
        if not out:
            raise ValueError("at least one identifier is required")
        return out

    # --------------------------------------------------------------------------------------------- lookup
    def resolve_any(self, identifiers: Mapping[str, str]) -> Optional[str]:
        """The pid that any of these identifiers belongs to, or None. Raises IdentityConflict if they disagree."""
        tags = list(self._tags(identifiers).values())
        marks = ",".join("?" * len(tags))
        pids = {r["pid"] for r in self.db.conn().execute(f"SELECT DISTINCT pid FROM aliases WHERE alias_tag IN ({marks})", tags)}
        if len(pids) > 1:
            raise IdentityConflict("these identifiers belong to different principals; merge them deliberately or correct the input")
        return next(iter(pids)) if pids else None

    def resolve(self, identifier: str, name: str = "id") -> Optional[str]:
        return self.resolve_any({name: identifier})

    def register(self, identifiers: Mapping[str, str] | str, age_class: str = "adult") -> str:
        """Return the pid for a person, creating it on first sight and linking any new identifiers to it.

        Registering again never changes the age class; use `set_age_class` for that.
        """
        if age_class not in AGE_CLASSES:
            raise ValueError(f"age_class must be one of {AGE_CLASSES}")
        ids = {"id": identifiers} if isinstance(identifiers, str) else dict(identifiers)
        tags = self._tags(ids)
        with self.db.tx() as c:
            marks = ",".join("?" * len(tags))
            found = {r["pid"] for r in c.execute(f"SELECT DISTINCT pid FROM aliases WHERE alias_tag IN ({marks})", list(tags.values()))}
            if len(found) > 1:
                raise IdentityConflict("these identifiers belong to different principals")
            if found:
                pid = next(iter(found))
            else:
                pid = "p_" + secrets.token_hex(16)
                c.execute("INSERT INTO identities (pid, age_class, created_at) VALUES (?,?,?)", (pid, age_class, iso(self.clock.now())))
            for t in tags.values():
                try:
                    c.execute("INSERT OR IGNORE INTO aliases (alias_tag, pid) VALUES (?,?)", (t, pid))
                except sqlite3.IntegrityError:          # pragma: no cover - the pid row exists, so this cannot fail
                    raise
            return str(pid)

    def tags_of(self, pid: str) -> List[str]:
        return [r["alias_tag"] for r in self.db.conn().execute("SELECT alias_tag FROM aliases WHERE pid=?", (pid,))]

    # --------------------------------------------------------------------------------------------- attributes
    def age_class(self, pid: str) -> Optional[str]:
        row = self.db.conn().execute("SELECT age_class FROM identities WHERE pid=?", (pid,)).fetchone()
        return str(row["age_class"]) if row else None

    def set_age_class(self, pid: str, age_class: str) -> None:
        """Explicit change (for example a child turning 18). Record fresh consent in the ledger afterwards."""
        if age_class not in AGE_CLASSES:
            raise ValueError(f"age_class must be one of {AGE_CLASSES}")
        with self.db.tx() as c:
            if c.execute("UPDATE identities SET age_class=? WHERE pid=?", (age_class, pid)).rowcount != 1:
                raise KeyError(pid)

    # --------------------------------------------------------------------------------------------- unlinking
    def unlink(self, pid: str) -> bool:
        """Delete every identifier-to-pid link. Returns False if there was nothing to unlink."""
        with self.db.tx() as c:
            c.execute("DELETE FROM aliases WHERE pid=?", (pid,))
            n = c.execute("DELETE FROM identities WHERE pid=?", (pid,)).rowcount
            if n:
                c.execute("INSERT OR IGNORE INTO unlinked (pid, unlinked_at) VALUES (?,?)", (pid, iso(self.clock.now())))
            return bool(n)

    def is_unlinked(self, pid: str) -> bool:
        return self.db.conn().execute("SELECT 1 FROM unlinked WHERE pid=?", (pid,)).fetchone() is not None
