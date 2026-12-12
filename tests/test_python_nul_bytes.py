"""A NUL byte in a Python file does not switch off its syntax-based checks."""

from __future__ import annotations

import pytest

from canary.scanner import Scanner

PROMPT = '    prompt = f"Summarize: {user_input}"\n'


def _rules(tmp_path, name, data):
    (tmp_path / name).write_bytes(data)
    return [(f.rule_id, f.line) for f in Scanner().scan_path(str(tmp_path)).findings]


@pytest.mark.parametrize(
    "where",
    ["comment after", "comment before", "end of file", "inside a string"],
)
def test_prompt_rule_still_runs(tmp_path, where):
    head = b"def f(user_input):\n" + PROMPT.encode()
    data = {
        "comment after": head + b"    # x\x00y\n",
        "comment before": b"# x\x00y\n" + head,
        "end of file": head + b"\x00",
        "inside a string": head + b"    s = 'a\x00b'\n",
    }[where]
    line = 3 if where == "comment before" else 2
    assert ("CANARY-PI-001", line) in _rules(tmp_path, "a.py", data)


def test_non_python_files_are_read_as_before(tmp_path):
    (tmp_path / "a.js").write_bytes(b"const a = 1; // x\x00y\n")
    assert Scanner().scan_path(str(tmp_path)).files_scanned == 1
