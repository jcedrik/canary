"""Tests for bench/review_labels.py: the label-confirmation bookkeeping."""

import importlib.util
from pathlib import Path

_PATH = Path(__file__).resolve().parent.parent / "bench" / "review_labels.py"
_spec = importlib.util.spec_from_file_location("review_labels", _PATH)
rl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rl)


def _row(label="TP", note="x [first-pass label, assistant-reviewed, to confirm]"):
    return {"rule_id": "CANARY-PI-001", "label": label, "note": note}


def test_status_kinds():
    assert rl.status(_row()) == "first-pass"
    assert rl.status(_row(note="")) == "labelled"
    assert rl.status(_row(label="", note="")) == "unreviewed"
    assert rl.status(_row(note="x [confirmed by maintainer]")) == "confirmed"


def test_confirm_keeps_label_and_drops_first_pass_marker():
    row = _row()
    rl.decide(row, "t")
    assert row["label"] == "TP"
    assert row["note"] == "x [confirmed by maintainer]"


def test_correction_records_previous_label():
    row = _row()
    rl.decide(row, "f")
    assert row["label"] == "FP"
    assert row["note"] == "x [corrected by maintainer, was TP]"
    assert rl.status(row) == "confirmed"


def test_save_round_trip_keeps_unix_newlines(tmp_path):
    path = tmp_path / "labels.csv"
    fields = ["rule_id", "label", "note"]
    rl.save(path, fields, [_row()])
    assert b"\r\n" not in path.read_bytes()
    assert rl.load(path) == (fields, [_row()])


def test_agreement_lists_disagreements(tmp_path, capsys):
    second = tmp_path / "second.csv"
    second.write_text(
        "repo,rule_id,file,line,label,reason\n"
        "o/r,CANARY-PI-001,a.py,1,TP,x\n"
        "o/r,CANARY-PI-001,b.py,2,TP,y\n"
    )
    rows = [
        {"repo": "o/r", "rule_id": "CANARY-PI-001", "file": "a.py", "line": "1", "label": "TP"},
        {"repo": "o/r", "rule_id": "CANARY-PI-001", "file": "b.py", "line": "2", "label": "FP"},
    ]
    rl.agreement(rows, second)
    out = capsys.readouterr().out
    assert "| CANARY-PI-001 | 2 | 1 |" in out
    assert "1 disagreement(s)" in out
    assert "b.py:2" in out
