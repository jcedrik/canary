"""Tests for bench/review_labels.py: the label-confirmation bookkeeping.

bench/ is not shipped in the sdist, so the module is skipped when it is
absent (running the sdist's test suite must not error).
"""

import importlib.util
import subprocess
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent.parent / "bench" / "review_labels.py"
if not _PATH.exists():
    pytest.skip("bench/ is not part of this distribution", allow_module_level=True)
_spec = importlib.util.spec_from_file_location("review_labels", _PATH)
rl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rl)


def _row(label="TP", note="x [first-pass label, assistant-reviewed, to confirm]", **kw):
    row = {"repo": "o/r", "rule_id": "CANARY-PI-001", "file": "a.py", "line": "2"}
    row.update(label=label, note=note, **kw)
    return row


def test_status_kinds():
    assert rl.status(_row()) == "first-pass"
    assert rl.status(_row(note="")) == "labelled"
    assert rl.status(_row(label="", note="")) == "unreviewed"
    assert rl.status(_row(note="x [confirmed by maintainer A, 2026-12-12]")) == "confirmed"
    # a maintainer marker without a TP/FP label is not a confirmation
    assert rl.status(_row(label="", note="[confirmed by maintainer A, d]")) == "unreviewed"


def test_confirm_records_reviewer_and_date():
    row = _row()
    rl.decide(row, "t", "Alice", "2026-12-12")
    assert row["label"] == "TP"
    assert row["note"] == "x [confirmed by maintainer Alice, 2026-12-12]"


def test_correction_keeps_old_reason_marked_as_first_pass():
    row = _row()
    rl.decide(row, "f", "Alice", "2026-12-12")
    assert row["label"] == "FP"
    assert row["note"] == "[corrected by maintainer Alice, 2026-12-12, was TP] first-pass note: x"
    assert rl.status(row) == "confirmed"


def test_save_round_trip_keeps_unix_newlines(tmp_path):
    path = tmp_path / "labels.csv"
    fields = ["rule_id", "label", "note"]
    row = {"rule_id": "CANARY-PI-001", "label": "TP", "note": "n"}
    rl.save(path, fields, [row])
    assert b"\r\n" not in path.read_bytes()
    assert rl.load(path) == (fields, [row])


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def _repo(tmp_path, text="x = 1\nprompt = f'{user_input}'\n"):
    repo = tmp_path / "work" / "o" / "r"
    repo.mkdir(parents=True)
    (repo / "a.py").write_text(text)
    _git(repo, "init", "-q")
    _git(repo, "add", "a.py")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "c")
    sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True
    ).stdout.strip()
    return tmp_path / "work", sha


def test_row_shown_only_at_snapshot_with_matching_snippet(tmp_path):
    work, sha = _repo(tmp_path)
    row = _row(snippet="prompt = f'{user_input}'")
    ok = rl.verified_repos(work, {"o/r": sha})
    assert rl.problem(work, row, ok) == ""
    wrong = rl.verified_repos(work, {"o/r": "0" * 40})
    assert "snapshot" in rl.problem(work, row, wrong)
    assert "no longer matches" in rl.problem(work, _row(snippet="other"), ok)
    assert "not found" in rl.problem(work, _row(file="missing.py", snippet=""), ok)
    assert "not in snapshots" in rl.problem(work, _row(repo="x/y"), ok)


def test_checkout_without_its_own_git_is_refused(tmp_path):
    # bench/run_benchmark.py deletes .git: `git -C` would then report a
    # parent repository's HEAD. The tree must be refused, not trusted.
    parent = tmp_path / "parent"
    parent.mkdir()
    _git(parent, "init", "-q")
    (parent / "work" / "o" / "r").mkdir(parents=True)
    problems = rl.verified_repos(parent / "work", {"o/r": "0" * 40})
    assert "not its own git checkout" in problems["o/r"]


def test_path_cannot_escape_the_checkout(tmp_path):
    work, _ = _repo(tmp_path)
    (tmp_path / "secret.txt").write_text("s")
    assert rl.source_lines(work, _row(file="../../../secret.txt")) is None


def test_redacted_secret_snippet_matches_on_prefix():
    lines = ['KEY = "sk-proj-abcdefghijklmnopqrstuvwxyz"']
    assert rl.snippet_matches(lines, {"line": "1", "snippet": 'KEY = "sk-p****wxyz"'})


def test_agreement_lists_disagreements_and_skips_small_kappa(tmp_path, capsys):
    second = tmp_path / "second.csv"
    second.write_text(
        "repo,rule_id,file,line,label,reason\n"
        "o/r,CANARY-PI-001,a.py,1,TP,x\n"
        "o/r,CANARY-PI-001,b.py,2, tp ,y\n"
        "o/r,CANARY-PI-001,c.py,3,TP,z\n"
    )
    rows = [
        {"repo": "o/r", "rule_id": "CANARY-PI-001", "file": "a.py", "line": "1", "label": "TP"},
        {"repo": "o/r", "rule_id": "CANARY-PI-001", "file": "b.py", "line": "2", "label": "FP"},
    ]
    rl.agreement(rows, second)
    out = capsys.readouterr().out
    assert "| CANARY-PI-001 | 2 | 1 | n/a |" in out
    assert "1 second-pass row(s) had no labelled counterpart" in out
    assert "1 disagreement(s)" in out
    assert "b.py:2" in out


def test_interactive_mode_refuses_without_a_terminal(tmp_path, monkeypatch):
    labels = tmp_path / "labels.csv"
    rl.save(labels, list(_row().keys()), [_row()])
    monkeypatch.setattr("sys.argv", ["x", "--work", str(tmp_path), "--labels", str(labels)])
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert rl.main() == 2
    assert rl.load(labels)[1][0]["note"] == _row()["note"]
