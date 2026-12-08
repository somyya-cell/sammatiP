import json
import os
import stat
import subprocess
import sys

import pytest

from sammati.cli import main

SRC = os.path.join(os.path.dirname(__file__), "..", "src")


def run(argv, capsys):
    code = main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_init_check_and_permissions(tmp_path, capsys):
    wd = str(tmp_path / "w")
    code, out, _ = run(["init", wd], capsys)
    assert code == 0 and "created" in out
    for k in ("master.key", "receipt.key", "webhook.secret", "api_app.token", "api_admin.token"):
        assert stat.S_IMODE(os.stat(os.path.join(wd, "keys", k)).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(os.path.join(wd, "keys")).st_mode) == 0o700
    code, out, _ = run(["check", wd], capsys)
    assert code == 0 and "1 purposes" in out
    code, _, err = run(["init", wd], capsys)
    assert code == 2 and "refusing to overwrite" in err                  # never clobber keys


def test_check_reports_errors_with_exit_1(tmp_path, capsys):
    wd = str(tmp_path / "w")
    main(["init", wd])
    capsys.readouterr()
    reg = os.path.join(wd, "registry.toml")
    with open(reg, "a", encoding="utf-8") as fh:
        fh.write('\n[[purpose]]\nid = "ads"\nversion = 1\ntitle = "Ads"\ndescription = "Used for any purpose we see fit, including targeted advertising to everyone."\nbasis = "legitimate_use"\n')
    code, out, _ = run(["check", wd], capsys)
    assert code == 1 and "basis_ref" in out and "open-ended" in out


def test_commands_on_missing_workdir_exit_2(tmp_path, capsys):
    for argv in (["report", str(tmp_path / "nope")], ["ledger", "verify", str(tmp_path / "nope")], ["sweep", str(tmp_path / "nope")]):
        code, _, err = run(argv, capsys)
        assert code == 2 and "error" in err


def test_consent_roundtrip_and_ledger_verify(tmp_path, capsys):
    wd = str(tmp_path / "w")
    main(["init", wd])
    capsys.readouterr()
    base = ["--id", "email=a@example.com", "--purpose", "newsletter", "--channel", "web"]
    code, out, _ = run(["consent", "grant", wd, *base, "--evidence", "method=checkbox", "--evidence", "notice_id=nl-v1", "--json"], capsys)
    assert code == 0 and json.loads(out)["purpose"] == "newsletter"
    code, out, _ = run(["consent", "status", wd, "--id", "email=a@example.com", "--purpose", "newsletter", "--json"], capsys)
    assert json.loads(out)["usable"] is True
    code, out, _ = run(["consent", "grant", wd, *base, "--evidence", "method=checkbox"], capsys)
    assert code == 2                                                    # wrong notice_id
    code, out, _ = run(["consent", "withdraw", wd, *base, "--no-erase"], capsys)
    assert code == 0 and "withdrawn" in out
    code, out, _ = run(["ledger", "verify", wd], capsys)
    assert code == 0 and "consent_ledger: ok" in out
    code, out, _ = run(["ledger", "head", wd], capsys)
    assert json.loads(out)["seq"] == 2


def test_bad_id_argument(tmp_path, capsys):
    wd = str(tmp_path / "w")
    main(["init", wd])
    capsys.readouterr()
    code, _, err = run(["consent", "status", wd, "--id", "oops", "--purpose", "newsletter"], capsys)
    assert code == 2 and "name=value" in err
    code, _, err = run(["consent", "status", wd, "--purpose", "newsletter"], capsys)
    assert code == 2


def test_ledger_verify_detects_tampering_exit_1(tmp_path, capsys):
    import sqlite3
    wd = str(tmp_path / "w")
    main(["init", wd])
    main(["consent", "grant", wd, "--id", "email=a@example.com", "--purpose", "newsletter", "--channel", "web", "--evidence", "method=checkbox", "--evidence", "notice_id=nl-v1"])
    capsys.readouterr()
    c = sqlite3.connect(os.path.join(wd, "state", "sammati.db"))
    for (n,) in c.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall():
        c.execute(f"DROP TRIGGER {n}")
    c.execute("UPDATE consent_events SET channel='api'")
    c.commit()
    c.close()
    code, out, _ = run(["ledger", "verify", wd], capsys)
    assert code == 1 and "BROKEN" in out
    code, out, _ = run(["report", wd], capsys)
    assert code == 1


def test_discover_exit_codes(sm, shop, capsys):
    wd = shop["workdir"]
    code, out, _ = run(["discover", wd, "--workdir", wd], capsys)
    assert code == 0 and "SHADOW" in out and "XXXX XXXX" in out
    code, _, _ = run(["discover", wd, "--workdir", wd, "--fail-on-shadow"], capsys)
    assert code == 1
    code, out, _ = run(["discover", wd, "--json"], capsys)
    assert code == 0 and json.loads(out)["findings"]


def test_erase_sweep_jobs_report_flow(sm, shop, capsys):
    wd = shop["workdir"]
    sm.close()
    p = shop["people"][2]
    code, out, _ = run(["erase", wd, "--id", f"email={p['email']}", "--id", f"user_id={p['user_id']}", "--plan-only"], capsys)
    assert code == 0 and "planned" in out
    code, out, _ = run(["sweep", wd, "--dry-run"], capsys)
    assert code == 0 and json.loads(out)["would_create"] >= 0
    code, out, _ = run(["jobs", wd, "--run-due"], capsys)
    assert code == 0 and "erasure_request" in out
    code, out, _ = run(["report", wd], capsys)
    assert "Tamper-evidence" in out
    code, out, _ = run(["report", wd, "--json"], capsys)
    assert json.loads(out)["people"] == 30
    code, _, err = run(["erase", wd, "--id", "email=ghost@example.com"], capsys)
    assert code == 2


def test_breach_cli(sm, shop, capsys):
    wd = shop["workdir"]
    sm.close()
    code, out, _ = run(["breach", "new", wd, "--summary", "keys in a public repo", "--nature", "credential exposure", "--affected", "50"], capsys)
    assert code == 0 and "opened br_" in out
    bid = out.split("opened ")[1].split()[0]
    code, out, _ = run(["breach", "outline", wd, "--id", bid], capsys)
    assert code == 0 and "DETAILED REPORT" in out
    code, _, err = run(["breach", "new", wd, "--summary", ""], capsys)
    assert code == 2


def test_legal_and_version(capsys):
    code, out, _ = run(["legal"], capsys)
    assert code == 0 and "not legal advice" in out and "Rule 7" in out
    with pytest.raises(SystemExit):
        main(["--version"])


def test_module_entry_point_runs_isolated():
    r = subprocess.run([sys.executable, "-I", "-W", "error", "-c", f"import sys; sys.path.insert(0, {os.path.abspath(SRC)!r}); from sammati.cli import main; sys.exit(main(['legal']))"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "Sammati" in r.stdout and r.stderr == ""


def test_serve_subprocess_answers_and_stops_cleanly(tmp_path):
    import http.client
    import socket
    import time
    wd = str(tmp_path / "w")
    assert main(["init", wd]) == 0
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    code = f"import sys; sys.path.insert(0, {os.path.abspath(SRC)!r}); from sammati.cli import main; sys.exit(main(['serve', {wd!r}, '--port', '{port}']))"
    proc = subprocess.Popen([sys.executable, "-I", "-W", "error", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        status = None
        for _ in range(100):
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c.request("GET", "/healthz")
                status = c.getresponse().status
                c.close()
                break
            except OSError:
                time.sleep(0.1)
        assert status == 200
        with open(os.path.join(wd, "keys", "api_app.token"), encoding="utf-8") as fh:
            tok = fh.read().strip()
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("POST", "/v1/consents/query", body=json.dumps({"identifiers": {"email": "x@example.com"}, "purpose": "newsletter"}), headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
        r = c.getresponse()
        assert r.status == 200 and json.loads(r.read())["state"] == "none"
        c.close()
    finally:
        proc.terminate()
        out, err = proc.communicate(timeout=20)
    assert "Traceback" not in err
