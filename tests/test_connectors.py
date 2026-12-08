import json
import os
import sqlite3

import pytest

from sammati.connectors import ConnectorError, CsvConnector, JsonlConnector, SQLiteConnector, make_connector
from sammati.inventory import Inventory
from sammati.registry import Registry

REG = '''
[[purpose]]
id = "p"
version = 1
title = "P"
description = "A purpose used only by the connector tests, with a long enough description."
basis = "consent"
data_fields = ["email", "name", "n"]
notice_id = "x"
'''


def inv(kind, extra="", match='{ email = "email" }', time_col="ts", policy="redact", loc="f"):
    toml = f'''
[[store]]
id = "s"
kind = "{kind}"
location = "{loc}"
owner = "t"
  [[store.target]]
  name = "t"
  match = {match}
  time_column = "{time_col}"
  row_policy = "{policy}"
    [[store.target.field]]
    column = "email"
    purposes = ["p"]
    [[store.target.field]]
    column = "name"
    purposes = ["p"]
    {extra}
'''
    i = Inventory.from_toml(toml, Registry.from_toml(REG))
    assert not i.errors, i.errors
    s = i.stores["s"]
    return s, s.targets[0]


# ------------------------------------------------------------------------------------------------ sqlite
@pytest.fixture
def sdb(tmp_path):
    path = str(tmp_path / "t.db")
    c = sqlite3.connect(path)
    c.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, email TEXT, name TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 5, ts TEXT)")
    rows = [("a@example.com", "Asha", 7, "2020-01-01T00:00:00Z"), ("A@Example.com", "Asha again", 8, "2026-01-01T00:00:00Z"),
            ("b@example.com", "Bela", 9, "2020-01-01T00:00:00Z"), (None, "Nobody", 1, "2020-01-01T00:00:00Z")]
    c.executemany("INSERT INTO t (email, name, n, ts) VALUES (?,?,?,?)", rows)
    c.commit()
    c.close()
    return path


def sq(sdb, with_n=True):
    extra = '[[store.target.field]]\n    column = "n"\n    purposes = ["p"]' if with_n else ""
    s, t = inv("sqlite", extra)
    return SQLiteConnector(s, sdb), t


def dump(path):
    c = sqlite3.connect(path)
    try:
        return c.execute("SELECT email, name, n, ts FROM t ORDER BY id").fetchall()
    finally:
        c.close()


def test_sqlite_erase_matches_case_insensitively_and_only_that_person(sdb):
    conn, t = sq(sdb)
    assert conn.count(t, {"email": "a@example.com"}, ["email", "name"]) == 2
    assert conn.erase(t, {"email": "a@example.com"}, ["email", "name", "n"]) == 2
    rows = dump(sdb)
    assert rows[0][:2] == (None, "") and rows[1][:2] == (None, "")
    assert rows[0][2] == 0                                          # NOT NULL integer is blanked to 0, not NULL
    assert rows[2] == ("b@example.com", "Bela", 9, "2020-01-01T00:00:00Z")
    assert conn.count(t, {"email": "a@example.com"}, ["email", "name", "n"]) == 0   # blank means blank, including the 0


def test_sqlite_older_than_leaves_newer_rows(sdb):
    conn, t = sq(sdb)
    assert conn.erase(t, {"email": "a@example.com"}, ["email", "name"], older_than="2023-01-01T00:00:00Z") == 1
    assert dump(sdb)[1][0] == "A@Example.com"


def test_sqlite_injection_in_values_is_inert(sdb):
    conn, t = sq(sdb)
    for evil in ("x' OR '1'='1", "a@example.com' --", "%", "' ; DROP TABLE t; --"):
        assert conn.count(t, {"email": evil}, ["email"]) == 0
    assert conn.erase(t, {"email": "x' OR '1'='1"}, ["email", "name"]) == 0
    assert len(dump(sdb)) == 4 and dump(sdb)[2][0] == "b@example.com"


def test_sqlite_unknown_identifier_name_matches_nothing(sdb):
    conn, t = sq(sdb)
    assert conn.erase(t, {"user_id": "u1"}, ["email"]) == 0 and conn.count(t, {}, ["email"]) == 0


def test_sqlite_delete_rows(sdb):
    s, t = inv("sqlite", policy="delete")
    conn = SQLiteConnector(s, sdb)
    assert conn.erase(t, {"email": "b@example.com"}, ["email", "name"], delete_rows=True) == 1
    assert len(dump(sdb)) == 3


def test_sqlite_past_is_column_aware(sdb):
    conn, t = sq(sdb)
    got = conn.past(t, "2023-01-01T00:00:00Z", ["email"])
    assert sorted(d["email"] for d in got) == ["a@example.com", "b@example.com"]
    conn.erase(t, {"email": "a@example.com"}, ["email", "name"], older_than="2023-01-01T00:00:00Z")
    assert [d["email"] for d in conn.past(t, "2023-01-01T00:00:00Z", ["email"])] == ["b@example.com"]


def test_sqlite_missing_table_or_time_column_is_a_clean_error(sdb, tmp_path):
    s, t = inv("sqlite")
    with pytest.raises(ConnectorError):
        SQLiteConnector(s, str(tmp_path / "missing.db")).count(t, {"email": "a"}, ["email"])
    s2, t2 = inv("sqlite", time_col="nope")
    with pytest.raises(ConnectorError):
        SQLiteConnector(s2, sdb).past(t2, "2020", ["email"])


def test_sqlite_is_opened_without_creating_files(tmp_path):
    s, t = inv("sqlite")
    p = str(tmp_path / "nope.db")
    with pytest.raises(ConnectorError):
        SQLiteConnector(s, p).count(t, {"email": "a"}, ["email"])
    assert not os.path.exists(p)


# ------------------------------------------------------------------------------------------------ jsonl / csv
def read(path, **kw):
    with open(path, encoding="utf-8", **kw) as fh:
        return fh.read()


def write(path, text):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def test_jsonl_erase_keeps_other_lines_byte_identical(tmp_path):
    p = str(tmp_path / "e.jsonl")
    lines = ['{"email":"a@example.com","name":"A","ts":"2020-01-01T00:00:00Z"}',
             '{ "email" : "b@example.com",   "name":"B", "ts":"2020-01-01T00:00:00Z", "z":[1,2] }',
             '', 'garbage {not json mentions nothing']
    write(p, "\n".join(lines) + "\n")
    s, t = inv("jsonl", policy="delete")
    c = JsonlConnector(s, p)
    assert c.erase(t, {"email": "a@example.com"}, ["email", "name"], delete_rows=True) == 1
    out = read(p).split("\n")
    assert out[0] == lines[1] and out[1:] == lines[2:] + [""]


def test_jsonl_unparseable_lines_that_mention_the_person_are_flagged(tmp_path):
    p = str(tmp_path / "e.jsonl")
    write(p, '{"email":"a@example.com","name":"A"}\n{broken a@example.com\n')
    s, t = inv("jsonl")
    c = JsonlConnector(s, p)
    assert c.unresolved(t, {"email": "a@example.com"}) == 1
    assert c.unresolved(t, {"email": "zed@example.com"}) == 0


def test_jsonl_redact_blanks_columns_and_handles_missing_file(tmp_path):
    p = str(tmp_path / "e.jsonl")
    write(p, '{"email":"a@example.com","name":"A","other":1}\n')
    s, t = inv("jsonl")
    c = JsonlConnector(s, p)
    c.erase(t, {"email": "a@example.com"}, ["email", "name"])
    row = json.loads(read(p))
    assert row["other"] == 1 and not row["email"] and not row["name"]
    with pytest.raises(ConnectorError):
        JsonlConnector(s, str(tmp_path / "gone.jsonl")).count(t, {"email": "a"}, ["email"])


def test_csv_roundtrip_with_quotes_and_newlines(tmp_path):
    p = str(tmp_path / "e.csv")
    write(p, 'email,name,ts\r\na@example.com,"Asha, ""A""\nline2",2020-01-01T00:00:00Z\r\nb@example.com,Bela,2020-01-01T00:00:00Z\r\n')
    s, t = inv("csv", policy="delete")
    c = CsvConnector(s, p)
    assert c.count(t, {"email": "a@example.com"}, ["name"]) == 1
    assert c.erase(t, {"email": "a@example.com"}, ["email", "name"], delete_rows=True) == 1
    text = read(p, newline="")
    assert "Bela" in text and "Asha" not in text and text.splitlines()[0] == "email,name,ts"


def test_file_connectors_leave_no_temp_files_and_write_atomically(tmp_path, monkeypatch):
    p = str(tmp_path / "e.jsonl")
    write(p, '{"email":"a@example.com","name":"A"}\n{"email":"b@example.com","name":"B"}\n')
    s, t = inv("jsonl")
    c = JsonlConnector(s, p)
    import sammati.connectors as mod
    real = os.replace

    def boom(a, b):
        raise OSError("disk full")
    monkeypatch.setattr(mod.os, "replace", boom)
    with pytest.raises(OSError):
        c.erase(t, {"email": "a@example.com"}, ["email", "name"])
    monkeypatch.setattr(mod.os, "replace", real)
    assert json.loads(read(p).splitlines()[0])["email"] == "a@example.com"       # original untouched after a failed write
    assert sorted(os.listdir(tmp_path)) == ["e.jsonl", "e.jsonl.lock"]


def test_make_connector_rejects_processor_without_registration():
    s, _ = inv("processor", match="{}")
    with pytest.raises(ConnectorError):
        make_connector(s, "")


def test_tag_rows_yields_hmac_tags_not_values(sm):
    conn = sm.connectors["shop_db"]
    t = sm.inventory.stores["shop_db"].targets[0]
    seen = list(conn.tag_rows(t, lambda n, v: sm.identities.tag(v, n)))
    assert seen and all(isinstance(tags, list) for _, tags, _ in seen)
    flat = json.dumps([tags for _, tags, _ in seen])
    assert "@example.com" not in flat


def test_file_snapshot_is_reused_until_the_file_changes(tmp_path):
    p = str(tmp_path / "e.jsonl")
    write(p, '{"email":"a@example.com","name":"A"}\n')
    s, t = inv("jsonl")
    c = JsonlConnector(s, p)
    first = c._snapshot()
    assert c._snapshot() is first                                          # unchanged file: parsed once
    assert c.count(t, {"email": "a@example.com"}, ["name"]) == 1
    with open(p, "a", encoding="utf-8") as fh:                             # another process appends a row
        fh.write('{"email":"A@EXAMPLE.COM","name":"A2"}\n')
    assert c.count(t, {"email": "a@example.com"}, ["name"]) == 2
    c.erase(t, {"email": "a@example.com"}, ["email", "name"])              # our own write swaps the file in
    assert c.count(t, {"email": "a@example.com"}, ["name"]) == 0
    assert c._snapshot() is not first
