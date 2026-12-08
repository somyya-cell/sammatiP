import os
import sqlite3
import sys
from datetime import datetime, UTC

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from sammati.demo import FakeProcessor, build_demo, open_demo  # noqa: E402
from sammati.timeutil import FixedClock  # noqa: E402


@pytest.fixture
def clock():
    return FixedClock(datetime(2026, 12, 7, 9, 0, tzinfo=UTC))


@pytest.fixture
def shop(tmp_path, clock):
    """A synthetic shop work directory (30 invented customers) and its description."""
    info = build_demo(str(tmp_path / "shop"), clock, users=30)
    return info


@pytest.fixture
def sm(shop, clock):
    s = open_demo(shop["workdir"], clock, FakeProcessor(polls_needed=1))
    yield s
    s.close()


def ids_of(p):
    return {"email": p["email"], "user_id": p["user_id"]}


def consenting(sm, people, purpose="marketing_email"):
    for p in people:
        pid = sm.identities.resolve_any({"email": p["email"]})
        if pid and sm.ledger.status(pid, purpose).usable:
            return p
    raise AssertionError("no consenting person in the demo shop")


def shop_rows(workdir, sql, *args):
    c = sqlite3.connect(os.path.join(workdir, "data", "shop.db"))
    try:
        return c.execute(sql, args).fetchall()
    finally:
        c.close()


@pytest.fixture
def helpers():
    class H:
        ids = staticmethod(ids_of)
        consenting = staticmethod(consenting)
        rows = staticmethod(shop_rows)
    return H
