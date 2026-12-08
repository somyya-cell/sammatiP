import sqlite3

import pytest

from sammati.chain import GENESIS, ChainTable, canonical, link
from sammati.db import Database


def make(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    return db, ChainTable("consent_events", ("ts", "pid", "purpose", "purpose_version", "action", "channel", "evidence", "expires_at"))


def row(i, action="grant"):
    return {"ts": f"2026-01-0{i}T00:00:00Z", "pid": "p_a", "purpose": "x", "purpose_version": 1, "action": action, "channel": "web", "evidence": "{}", "expires_at": None}


def test_append_and_verify(tmp_path):
    db, t = make(tmp_path)
    with db.tx() as c:
        for i in range(1, 6):
            t.append(c, row(i))
    r = t.verify(db.conn())
    assert r.ok and r.rows == 5
    db.close()


def test_empty_chain_is_ok(tmp_path):
    db, t = make(tmp_path)
    assert t.verify(db.conn()).ok
    assert t.head(db.conn()) == (0, GENESIS)
    db.close()


def test_triggers_block_update_and_delete(tmp_path):
    db, t = make(tmp_path)
    with db.tx() as c:
        t.append(c, row(1))
    with pytest.raises(sqlite3.DatabaseError):
        db.conn().execute("UPDATE consent_events SET action='withdraw'")
    with pytest.raises(sqlite3.DatabaseError):
        db.conn().execute("DELETE FROM consent_events")
    db.close()


def test_edit_detected_when_triggers_dropped(tmp_path):
    db, t = make(tmp_path)
    with db.tx() as c:
        for i in range(1, 5):
            t.append(c, row(i))
    c = db.conn()
    c.execute("DROP TRIGGER IF EXISTS consent_events_no_update")
    names = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='consent_events'")]
    for n in names:
        c.execute(f"DROP TRIGGER {n}")
    c.execute("UPDATE consent_events SET action='withdraw' WHERE seq=2")
    r = t.verify(c)
    assert not r.ok and r.first_bad_seq == 2
    db.close()


def test_delete_middle_and_tail_and_anchor(tmp_path):
    db, t = make(tmp_path)
    with db.tx() as c:
        for i in range(1, 6):
            t.append(c, row(i))
    c = db.conn()
    anchor = t.head(c)
    for n in [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='consent_events'")]:
        c.execute(f"DROP TRIGGER {n}")
    c.execute("DELETE FROM consent_events WHERE seq=5")
    assert t.verify(c).ok                      # truncating the tail is invisible without an anchor
    assert not t.verify(c, anchor=anchor).ok   # and visible with one
    c.execute("DELETE FROM consent_events WHERE seq=3")
    assert not t.verify(c).ok
    db.close()


def test_append_rejects_wrong_columns(tmp_path):
    db, t = make(tmp_path)
    with db.tx() as c:
        with pytest.raises(ValueError):
            t.append(c, {"ts": "x"})
    db.close()


def test_link_is_order_and_content_sensitive():
    a = link(GENESIS, {"a": 1, "b": 2})
    assert a == link(GENESIS, {"b": 2, "a": 1})
    assert a != link(GENESIS, {"a": 1, "b": 3})
    assert a != link("1" * 64, {"a": 1, "b": 2})
    assert canonical({"a": "é"}) == canonical({"a": "é"})


def test_tx_rolls_back_on_error_and_nests(tmp_path):
    db, t = make(tmp_path)
    with pytest.raises(RuntimeError):
        with db.tx() as c:
            t.append(c, row(1))
            with db.tx() as c2:
                assert c2 is c
                t.append(c2, row(2))
            raise RuntimeError("boom")
    assert db.conn().execute("SELECT COUNT(*) FROM consent_events").fetchone()[0] == 0
    db.close()


def test_close_closes_every_threads_connection(tmp_path):
    import threading
    db = Database(str(tmp_path / "t.db"))
    conns = []

    def work():
        conns.append(db.conn())
    th = [threading.Thread(target=work) for _ in range(4)]
    [x.start() for x in th]
    [x.join() for x in th]
    db.close()
    for c in conns:
        with pytest.raises(sqlite3.ProgrammingError):
            c.execute("SELECT 1")


def test_dead_thread_connections_are_reaped(tmp_path):
    import threading
    db = Database(str(tmp_path / "t.db"))
    for _ in range(6):
        th = threading.Thread(target=db.conn)
        th.start()
        th.join()
    db.conn()
    assert len(db._conns) <= 3
    db.close()
