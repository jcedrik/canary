"""A report stays proportional to the scanned code: at most one finding per
rule and line, and snippets cut to a fixed length (after masking)."""

from __future__ import annotations

import json
import time

from canary.cli import main
from canary.scanner import _MAX_SNIPPET, Scanner, _display_snippet

KEY = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWx12"


def _scan(tmp_path, src):
    (tmp_path / "a.py").write_text(src)
    return Scanner().scan_path(str(tmp_path))


def test_one_finding_per_rule_and_line(tmp_path):
    line = "; ".join(f"prompt{i} = f'Summarize {{user_input}}'" for i in range(50))
    r = _scan(tmp_path, "def f(user_input):\n    " + line + "\n")
    keys = [(f.rule_id, f.line) for f in r.findings]
    assert keys == [("CANARY-PI-001", 2)]


def test_different_lines_and_rules_are_kept(tmp_path):
    src = (
        "def f(user_input, user):\n"
        "    prompt1 = f'Summarize {user_input}'\n"
        "    prompt2 = f'Translate {user_input}'\n"
        f"    k = '{KEY}'\n"
        f"    prompt3 = f'Use {KEY} for {{user_input}}'\n"
    )
    keys = sorted((f.rule_id, f.line) for f in _scan(tmp_path, src).findings)
    assert keys == [
        ("CANARY-PI-001", 2),
        ("CANARY-PI-001", 3),
        ("CANARY-PI-001", 5),
        ("CANARY-SEC-001", 4),
        ("CANARY-SEC-001", 5),
    ]


def test_long_snippet_is_cut_after_masking(tmp_path):
    # A prompt line with a key that straddles the cut.
    pad = "x" * (_MAX_SNIPPET - 50)
    src = f"def f(user_input):\n    prompt = f'Summarize {{user_input}} {pad}' + '{KEY}'\n"
    (f,) = _scan(tmp_path, src).findings
    assert len(f.snippet) == _MAX_SNIPPET + 1 and f.snippet.endswith("…")
    assert KEY[:8] not in f.snippet  # the key was masked before the cut


def test_many_findings_on_one_long_line_stay_small_and_fast(tmp_path):
    calls = "; ".join("os.system(cmd)" for _ in range(2500))
    src = (
        "import os\nfrom langchain.tools import tool\n@tool\ndef run(cmd: str):\n    "
        + calls
        + "\n"
    )
    start = time.perf_counter()
    r = _scan(tmp_path, src)
    assert time.perf_counter() - start < 1.0
    assert len(r.findings) <= 2
    assert all(len(f.snippet) <= _MAX_SNIPPET + 1 for f in r.findings)


def test_baseline_from_an_older_report_with_a_full_long_line_still_matches(
    tmp_path, capsys, monkeypatch
):
    line = "    prompt = f'Summarize {user_input}' + '" + "y" * 600 + "'"
    (tmp_path / "a.py").write_text("def f(user_input):\n" + line + "\n")
    monkeypatch.chdir(tmp_path)
    main([".", "--format", "json"])
    report = json.loads(capsys.readouterr().out)
    assert report["findings"]
    for f in report["findings"]:
        f["snippet"] = line.strip()  # as an older, uncut report had it
    (tmp_path / "base.json").write_text(json.dumps(report))
    main([".", "--format", "json", "--baseline", "base.json"])
    assert json.loads(capsys.readouterr().out)["findings"] == []


def test_a_snippet_read_back_from_a_report_comes_out_the_same():
    # The cut ends the word right after something shaped like an AWS key id,
    # which then matches the pattern it did not match inside the longer word.
    key_id = "AKIA" + "ABCDEFGHIJKLMNOP"
    line = "x" * (_MAX_SNIPPET - len(key_id) - 1) + " " + key_id + "MOREOFTHESAMEWORD"
    once = _display_snippet(line)
    assert _display_snippet(once) == once
    assert key_id not in once
    for text in ("short", "y" * 1000, "k = '" + KEY + "' " + "z" * 500):
        assert _display_snippet(_display_snippet(text)) == _display_snippet(text)
