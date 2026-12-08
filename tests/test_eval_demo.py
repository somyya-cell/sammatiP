import os

from sammati.demo import run_walkthrough
from sammati.evalset import eval_concurrency, eval_discovery, eval_erasure, eval_tamper, wilson


def test_wilson_interval():
    lo, hi = wilson(50, 100)
    assert 0.40 < lo < 0.41 and 0.59 < hi < 0.60
    assert wilson(0, 0) == (0.0, 1.0) and wilson(10, 10)[1] == 1.0


def test_discovery_eval_thresholds():
    """Regression guard, not a claim of general accuracy: the corpora are synthetic."""
    for split in ("dev", "holdout"):
        d = eval_discovery(split)
        assert d["overall"]["precision"] >= 0.95 and d["overall"]["recall"] >= 0.95, d["overall"]
        hi = eval_discovery(split, high_only=True)
        assert hi["overall"]["precision"] >= 0.98
        for kind in ("pan", "upi", "email"):
            assert d["by_kind"][kind]["precision"] == 1.0 and d["by_kind"][kind]["recall"] >= 0.99


def test_erasure_invariants_hold_across_random_shops():
    r = eval_erasure(scenarios=12, seed=11)
    assert r["ok"], r["failures"]
    assert all(v == r["scenarios"] for v in r["checks"].values())


def test_tamper_results_are_what_the_docs_claim():
    t = eval_tamper()["cases"]
    assert all(v["detected_with_anchor"] for v in t.values())
    assert not t["delete_last_row"]["detected_without_anchor"] and not t["rewrite_whole_chain"]["detected_without_anchor"]
    assert all(t[k]["detected_without_anchor"] for k in ("edit_a_field", "edit_evidence", "delete_middle_row", "delete_first_row", "swap_two_rows"))


def test_concurrency_eval():
    r = eval_concurrency(threads=6, per_thread=10)
    assert r["ok"], r


def test_demo_walkthrough_runs_clean(tmp_path, capsys):
    assert run_walkthrough(str(tmp_path / "demo")) == 0
    out = capsys.readouterr().out
    assert "SHADOW" in out and "signed certificate verifies: True" in out and "ok=False" in out and "overall ok True" in out
    assert "Not legal advice" in out
    assert not os.path.exists(str(tmp_path / "demo" / "state" / "tampered.db"))
