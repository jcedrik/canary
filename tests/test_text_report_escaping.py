"""The text report prints file names and source lines as inert text.

Control characters, line separators, bidi formatting characters and bytes
that are not valid UTF-8, taken from scanned file names or lines, are shown
escaped, so the report's own line structure is the only one a CI log sees.
Ordinary non-ASCII text and tabs are printed unchanged.
"""

from __future__ import annotations

import os
import sys

import pytest

from canary.cli import main as cli_main

posix_names = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file names")

LINE = 'prompt = f"Answer: {user_input}"'


def _scan_text(path, capsys) -> str:
    cli_main([str(path), "--fail-on", "critical"])
    return capsys.readouterr().out


def _no_command_lines(out: str) -> bool:
    return not any(line.lstrip().startswith("::") for line in out.splitlines())


@posix_names
@pytest.mark.parametrize(
    "sep,shown",
    [
        ("\n", "\\x0a"),
        ("\r", "\\x0d"),
        ("\x85", "\\x85"),
        (" ", "\\u2028"),
        ("\x0b", "\\x0b"),
        ("\x9b", "\\x9b"),
    ],
)
def test_separators_in_a_file_name_are_escaped(tmp_path, capsys, sep, shown):
    (tmp_path / f"x{sep}::notice::hello{sep}.py").write_text(LINE + "\n")
    out = _scan_text(tmp_path, capsys)
    assert "CANARY-PI-001" in out
    assert _no_command_lines(out)
    assert f"x{shown}::notice::hello{shown}.py" in out


@posix_names
def test_undecodable_bytes_in_a_file_name_are_escaped(tmp_path, capsys):
    name = os.fsencode(str(tmp_path)) + b"/i\xff\x9b2K.py"
    with open(name, "w") as fh:
        fh.write(LINE + "\n")
    out = _scan_text(tmp_path, capsys)
    assert "i\\xff\\x9b2K.py" in out
    out.encode("utf-8")  # nothing left that cannot be written as UTF-8


@posix_names
def test_bidi_characters_in_a_file_name_are_escaped(tmp_path, capsys):
    (tmp_path / "e‮gnp.py").write_text(LINE + "\n")
    out = _scan_text(tmp_path, capsys)
    assert "‮" not in out and "e\\u202egnp.py" in out


def test_escape_sequences_in_a_source_line_are_not_printed_raw(tmp_path, capsys):
    (tmp_path / "a.py").write_text(LINE + "  # \x1b[31mred\x07\x7f\n")
    out = _scan_text(tmp_path, capsys)
    assert "\x1b" not in out and "\x07" not in out and "\x7f" not in out
    assert "\\x1b[31mred\\x07\\x7f" in out


def test_non_ascii_text_and_tabs_are_unchanged(tmp_path, capsys):
    (tmp_path / "é漢字.py").write_text(LINE + "\t# é漢字 ∑\n")
    out = _scan_text(tmp_path, capsys)
    assert "é漢字.py:1" in out
    assert f"   > {LINE}\t# é漢字 ∑" in out
