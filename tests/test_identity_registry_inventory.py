import os
import stat

import pytest

from sammati.db import Database
from sammati.identity import IdentityConflict, IdentityMap, load_or_create_key, normalise
from sammati.inventory import Inventory, check, resolve_location
from sammati.registry import Registry, lint
from sammati.timeutil import Clock


def idmap(tmp_path):
    db = Database(str(tmp_path / "i.db"))
    return db, IdentityMap(db, b"k" * 32, Clock())


def test_normalise():
    assert normalise("  Asha.K@Example.COM ") == "asha.k@example.com"
    assert normalise("ａｓｈａ@example.com") == "asha@example.com"           # NFKC full-width forms


def test_phone_normalisation_variants_match():
    assert normalise("+91 98765 43210") == normalise("98765-43210")


def test_register_resolve_aliases_and_conflict(tmp_path):
    db, m = idmap(tmp_path)
    pid = m.register({"email": "a@example.com", "user_id": "u1"})
    assert m.resolve_any({"user_id": "u1"}) == pid
    assert m.resolve_any({"email": "A@EXAMPLE.com"}) == pid
    assert m.register({"email": "a@example.com"}) == pid                 # idempotent
    pid2 = m.register({"email": "b@example.com", "user_id": "u2"})
    assert pid2 != pid
    with pytest.raises(IdentityConflict):
        m.register({"email": "a@example.com", "user_id": "u2"})           # would join two people
    db.close()


def test_unlink_removes_the_link_not_the_pid_history(tmp_path):
    db, m = idmap(tmp_path)
    pid = m.register({"email": "a@example.com"})
    assert m.unlink(pid) is True
    assert m.resolve_any({"email": "a@example.com"}) is None
    assert m.is_unlinked(pid)
    assert m.age_class(pid) is None
    assert m.unlink(pid) is False
    db.close()


def test_tags_are_keyed(tmp_path):
    db, m = idmap(tmp_path)
    other = IdentityMap(db, b"z" * 32, Clock())
    assert m.tag("a@example.com", "email") != other.tag("a@example.com", "email")
    assert m.tag("a@example.com", "email") != m.tag("a@example.com", "user_id")
    db.close()


def test_key_file_permissions(tmp_path):
    p = str(tmp_path / "k")
    k = load_or_create_key(p)
    assert len(k) == 32 and stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert load_or_create_key(p) == k
    os.chmod(p, 0o644)
    with pytest.raises(PermissionError):
        load_or_create_key(p)


REG = '''
[[purpose]]
id = "news"
version = 1
title = "News"
description = "We email you our monthly newsletter about product news and offers."
basis = "consent"
data_fields = ["email"]
notice_id = "n1"
'''


def test_registry_lint_rules():
    reg = Registry.from_toml(REG)
    assert not reg.errors
    base = reg.get("news")
    from dataclasses import replace
    assert any("data_fields" in i.message for i in lint(replace(base, data_fields=()), "w"))
    assert any(i.level == "error" and "basis_ref" in i.message for i in lint(replace(base, basis="legitimate_use", retention_days=10), "w"))
    assert any(i.level == "error" and "retention_days" in i.message for i in lint(replace(base, basis="legal_obligation", basis_ref="x"), "w"))
    assert any(i.level == "error" and "exempt" in i.message for i in lint(replace(base, children="exempt"), "w"))
    assert any(i.level == "error" for i in lint(replace(base, children="verifiable_consent", basis="legitimate_use", basis_ref="x", retention_days=1), "w"))
    assert any(i.level == "error" and "prohibited for children" in i.message for i in lint(replace(base, children="verifiable_consent", flags=("tracking",)), "w"))
    assert any(i.level == "warning" and "open-ended" in i.message for i in lint(replace(base, description="Used for any purpose we see fit, " + "x" * 40), "w"))
    assert any(i.level == "warning" and "notice_id" in i.message for i in lint(replace(base, notice_id=""), "w"))
    assert any(i.level == "error" for i in lint(replace(base, id="Bad Id"), "w"))


def test_registry_rejects_unknown_keys_and_duplicates():
    with pytest.raises(ValueError):
        Registry.from_toml("bogus = 1\n" + REG)
    assert any("unknown key" in i.message for i in Registry.from_toml(REG + "\nbogus = 1\n").errors)
    dup = Registry.from_toml(REG + REG)
    assert any("duplicate" in i.message.lower() for i in dup.issues)


INV = '''
[[store]]
id = "db"
kind = "sqlite"
location = "data/x.db"
  [[store.target]]
  name = "t"
  match = { email = "email" }
    [[store.target.field]]
    column = "email"
    purposes = ["news"]
'''


def test_inventory_check_flags_unknown_purpose_and_bad_ids():
    reg = Registry.from_toml(REG)
    inv = Inventory.from_toml(INV, reg)
    assert not [i for i in check(inv, reg) if i.level == "error"]
    bad = Inventory.from_toml(INV.replace('purposes = ["news"]', 'purposes = ["nope"]'), reg)
    assert any("nope" in i.message for i in bad.issues + check(bad, reg))
    inj = Inventory.from_toml(INV.replace('name = "t"', 'name = "t; DROP TABLE x"'), reg)
    assert any(i.level == "error" for i in inj.issues + check(inj, reg))


def test_resolve_location_blocks_escape(tmp_path):
    base = str(tmp_path)
    assert resolve_location(base, "data/x.db").startswith(os.path.realpath(base))
    for bad in ("../x.db", "/etc/passwd", "data/../../x"):
        with pytest.raises(ValueError):
            resolve_location(base, bad)
    os.symlink("/tmp", os.path.join(base, "link"))
    with pytest.raises(ValueError):
        resolve_location(base, "link/x")
