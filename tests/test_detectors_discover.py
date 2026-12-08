import os
import random
import sqlite3


from sammati.demo import synthetic_aadhaar, synthetic_pan, synthetic_phone
from sammati.detectors import find_all, mask, verhoeff_check_digit, verhoeff_valid
from sammati.discover import discover, scan_csv, scan_jsonl, scan_sqlite, scan_text


def kinds(text, hint=""):
    return [(h.kind, h.text) for h in find_all(text, hint)]


# ------------------------------------------------------------------------------------------------ Verhoeff
def test_verhoeff_known_vectors():
    assert verhoeff_valid("2363") and not verhoeff_valid("2364")
    assert verhoeff_check_digit("236") == 3
    assert not verhoeff_valid("") and not verhoeff_valid("12a4") and not verhoeff_valid("١٢٣٤")      # arabic-indic digits are not ASCII


def test_verhoeff_detects_every_single_digit_error_and_adjacent_swap():
    r = random.Random(1)
    for _ in range(200):
        body = "".join(str(r.randint(0, 9)) for _ in range(11))
        full = body + str(verhoeff_check_digit(body))
        assert verhoeff_valid(full)
        i = r.randrange(len(full))
        for d in "0123456789":
            if d != full[i]:
                assert not verhoeff_valid(full[:i] + d + full[i + 1:])
        j = r.randrange(len(full) - 1)
        if full[j] != full[j + 1]:
            assert not verhoeff_valid(full[:j] + full[j + 1] + full[j] + full[j + 2:])


# ------------------------------------------------------------------------------------------------ detection
def test_aadhaar_formats_and_rejections():
    r = random.Random(2)
    a = synthetic_aadhaar(r)
    for shown in (a, f"{a[:4]} {a[4:8]} {a[8:]}", f"{a[:4]}-{a[4:8]}-{a[8:]}"):
        assert ("aadhaar", shown) in kinds(f"aadhaar {shown}")
    bad = a[:-1] + str((int(a[-1]) + 1) % 10)
    assert not kinds(f"aadhaar {bad}")
    assert not kinds("aadhaar 1" + a[1:])                           # first digit must be 2-9
    assert not kinds("aadhaar " + "2" * 12)                         # a single repeated digit
    assert not kinds(f"x{a}")                                       # glued to a word
    assert not kinds(f"{a}3")                                       # longer digit run
    assert not kinds(f"{a[:4]} {a[4:8]}-{a[8:]}")                   # mixed separators


def test_reference_context_suppresses_checksum_lookalikes_but_not_with_aadhaar_words():
    r = random.Random(3)
    a = synthetic_aadhaar(r)
    assert not kinds(f"UTR {a} credited") and not kinds(f"txn ref {a}")
    assert kinds(f"aadhaar ref {a}")
    assert kinds(a, hint="aadhaar_number")


def test_card_numbers_and_long_digit_runs_are_not_aadhaar():
    r = random.Random(12)
    hits = 0
    for _ in range(300):
        a = synthetic_aadhaar(r)
        card = f"{a[:4]} {a[4:8]} {a[8:]} {r.randint(1000, 9999)}"
        assert not [h for h in find_all(f"card {card}") if h.kind == "aadhaar"]
        assert not [h for h in find_all(f"card {r.randint(1000, 9999)} {a[:4]} {a[4:8]} {a[8:]}") if h.kind == "aadhaar"]
        hits += bool(find_all(f"aadhaar {a[:4]} {a[4:8]} {a[8:]}"))
    assert hits == 300


def test_bare_91_prefix_needs_a_phone_word():
    assert not kinds("order 919876543210 shipped")
    assert ("phone", "919876543210") in kinds("whatsapp 919876543210")
    assert ("phone", "+919876543210") in kinds("ping +919876543210")


def test_pan_rules():
    assert kinds("PAN ABCPE1234F") == [("pan", "ABCPE1234F")]
    assert not kinds("sku ABCDE1234F")                              # 4th letter D is not a holder type
    assert not kinds("abcpe1234f")                                  # lower case
    assert not kinds("XABCPE1234F") and not kinds("ABCPE1234FG")


def test_upi_phone_email():
    assert ("upi", "riya@okaxis") in kinds("pay riya@okaxis now")
    assert not kinds("deploy@build-3 finished") and not kinds("user@localhost")
    assert ("phone", "+91 98765 43210") in kinds("call +91 98765 43210")
    assert ("phone", "9876543210") in kinds("phone: 9876543210")
    assert not kinds("order 9876543210 shipped")                    # bare ten digits with no phone context
    assert not kinds("phone: 1234567890")                           # Indian mobiles start 6-9
    assert ("email", "riya.k+tag@mail.example.in") in kinds("to riya.k+tag@mail.example.in.")
    assert not kinds("a@b") and not kinds("@property")


def test_overlaps_keep_the_longer_match():
    hits = find_all("mail ABCPE1234F@example.com now")
    assert [(h.kind, h.text) for h in hits] == [("email", "ABCPE1234F@example.com")]


def test_masks_never_contain_the_value():
    r = random.Random(4)
    a, p, ph = synthetic_aadhaar(r), synthetic_pan(r), synthetic_phone(r)
    assert a[:8] not in mask("aadhaar", a) and mask("aadhaar", a).endswith(a[-4:])
    assert mask("pan", p) == p[:3] + "****" + p[-1]
    assert ph.replace("+91 ", "")[:6] not in mask("phone", ph)
    assert mask("email", "riya@example.com") == "r***@example.com" and mask("upi", "riya@okaxis") == "r***@okaxis"


def test_detectors_survive_hostile_input_quickly():
    import time
    r = random.Random(5)
    nasty = ["9" * 200000, "a" * 200000 + "@", "@" * 50000, ("1 " * 100000), "A1" * 100000, "a@" + "b." * 30000, "\x00" * 10000, "\u202e" * 1000 + "x@y.com"]
    nasty += ["".join(chr(r.randint(0, 0x2FF)) for _ in range(50000))]
    t = time.time()
    for s in nasty:
        find_all(s)
    assert time.time() - t < 10


def test_synthetic_pan_and_phone_shapes():
    r = random.Random(6)
    for _ in range(100):
        assert kinds("pan " + synthetic_pan(r))
        assert kinds("phone " + synthetic_phone(r))


# ------------------------------------------------------------------------------------------------ discovery
def test_scan_text_counts_and_masks(tmp_path):
    r = random.Random(7)
    a = synthetic_aadhaar(r)
    p = tmp_path / "x.log"
    p.write_text(f"ok\nkyc aadhaar={a}\nrefund to riya@okaxis\n", encoding="utf-8")
    fs = {f.kind: f for f in scan_text(str(p), "x.log")}
    assert set(fs) == {"aadhaar", "upi"} and fs["aadhaar"].samples == ["XXXX XXXX " + a[-4:]]
    assert a not in repr([f.as_dict() for f in fs.values()])


def test_scan_sqlite_csv_jsonl_columns(tmp_path):
    r = random.Random(8)
    c = sqlite3.connect(tmp_path / "d.db")
    c.execute("CREATE TABLE people (id INTEGER, contact TEXT, notes TEXT, amount REAL)")
    for i in range(30):
        c.execute("INSERT INTO people VALUES (?,?,?,?)", (i, synthetic_phone(r), f"fine; pan {synthetic_pan(r)} on file" if i % 3 == 0 else "fine", i * 1.5))
    c.commit()
    c.close()
    got = {(f.location, f.kind, f.shape) for f in scan_sqlite(str(tmp_path / "d.db"), "d.db")}
    assert ("people.contact", "phone", "column") in got and ("people.notes", "pan", "column") not in got
    (tmp_path / "e.csv").write_text("name,tax\n" + "".join(f"n{i},{synthetic_pan(r)}\n" for i in range(10)), encoding="utf-8")
    assert {(f.location, f.kind) for f in scan_csv(str(tmp_path / "e.csv"), "e.csv")} == {("tax", "pan")}
    (tmp_path / "f.jsonl").write_text("".join(f'{{"u":{{"mail":"a{i}@example.com"}},"n":{i}}}\n' for i in range(10)) + "not json\n", encoding="utf-8")
    assert {(f.location, f.kind) for f in scan_jsonl(str(tmp_path / "f.jsonl"), "f.jsonl")} == {("u.mail", "email")}


def test_numeric_ids_are_not_flagged_as_aadhaar_by_column_ratio(tmp_path):
    r = random.Random(9)
    p = tmp_path / "ids.csv"
    p.write_text("order_id\n" + "".join(f"{r.randint(2 * 10**11, 10**12 - 1)}\n" for _ in range(200)), encoding="utf-8")
    assert not [f for f in scan_csv(str(p), "ids.csv") if f.kind == "aadhaar" and f.confidence == "high"]


def test_discover_marks_shadow_vs_declared(sm, shop):
    rep = discover(shop["workdir"], sm.inventory, sm.workdir)
    shadow = {(f.store, f.kind) for f in rep.shadow}
    assert ("shadow/app-debug.log", "aadhaar") in shadow and ("shadow/app-debug.log", "pan") in shadow and ("shadow/old_customers.csv", "pan") in shadow
    declared = {(f.store, f.location) for f in rep.findings if f.declared}
    assert ("data/shop.db", "users.email") in declared
    assert not rep.errors
    assert all("@example.com" not in s or "***" in s for f in rep.findings for s in f.samples)


def test_discover_is_safe_on_odd_trees(tmp_path):
    root = tmp_path / "r"
    root.mkdir()
    (root / "a.txt").write_text("phone: 9876543210\n")
    os.symlink(str(tmp_path / "outside.txt"), str(root / "link.txt"))
    (tmp_path / "outside.txt").write_text("mail secret@example.com\n")
    (root / "bin.dat").write_bytes(b"\x00\x01\x02" * 100)
    (root / "bad.db").write_bytes(b"not a database at all")
    (root / "empty.csv").write_text("")
    os.symlink(str(tmp_path), str(root / "dirlink"))
    rep = discover(str(root))
    assert rep.files_scanned >= 2 and rep.files_skipped.get("symlink", 0) >= 1
    assert any(f.kind == "phone" for f in rep.findings) and not any(f.kind == "email" for f in rep.findings)
    assert rep.errors and "bad.db" in rep.errors[0]


def test_discover_read_only(tmp_path):
    p = tmp_path / "x.db"
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE t (e TEXT)")
    c.execute("INSERT INTO t VALUES ('a@example.com')")
    c.commit()
    c.close()
    before = p.read_bytes()
    discover(str(p))
    assert p.read_bytes() == before and not (tmp_path / "x.db-wal").exists()
