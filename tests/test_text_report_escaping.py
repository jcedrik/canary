"""The text report prints file names and source lines as inert text.

Control characters (newlines, carriage returns, escape sequences) taken from
scanned file names or lines are shown escaped, so the report's own line
structure is the only one a CI log sees.
"""

from __future__ import annotations

import sys

import pytest

from canary.cli import main as cli_main

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="file names with control chars")

LINE = 'prompt = f"Answer: {user_input}"'


def _scan_text(tmp_path, capsys) -> str:
    cli_main([str(tmp_path), "--fail-on", "critical"])
    return capsys.readouterr().out


def test_newline_in_a_file_name_does_not_start_a_new_log_line(tmp_path, capsys):
    (tmp_path / "x\n::notice::hello\n.py").write_text(LINE + "\n")
    out = _scan_text(tmp_path, capsys)
    assert "CANARY-PI-001" in out
    assert not any(line.startswith("::") for line in out.splitlines())
    assert "\\x0a::notice::hello\\x0a.py" in out


def test_escape_sequences_in_a_source_line_are_not_printed_raw(tmp_path, capsys):
    (tmp_path / "a.py").write_text(LINE + "  # \x1b[2K\x1b[1Ahidden\n")
    out = _scan_text(tmp_path, capsys)
    assert "\x1b" not in out
    assert "\\x1b[2K" in out


def test_plain_text_is_unchanged(tmp_path, capsys):
    (tmp_path / "plain.py").write_text(LINE + "\n")
    out = _scan_text(tmp_path, capsys)
    assert f"   > {LINE}" in out
    assert "plain.py:1" in out
