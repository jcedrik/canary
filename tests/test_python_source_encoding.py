"""Python files are decoded with their coding declaration (PEP 263), as
Python itself decodes them, so a declared encoding cannot hide code from
the scan. Files without one, or with one Python would reject, are read as
UTF-8 exactly as before."""

from __future__ import annotations

import pytest

from canary.scanner import Scanner, _read_text

PROMPT_LINE = '    prompt = f"Summarize: {user_input}"'


def _rules(tmp_path, name: str, data: bytes) -> list:
    (tmp_path / name).write_bytes(data)
    return [f.rule_id for f in Scanner().scan_path(str(tmp_path)).findings]


def test_code_hidden_by_a_utf7_declaration_is_scanned(tmp_path):
    # In UTF-7, "+AAo-" is a newline, so Python reads the prompt line as code.
    data = (
        "# -*- coding: utf-7 -*-\n"
        "def f(user_input):\n"
        "    x = 1  #+AAo-" + PROMPT_LINE + "\n"
        "    return x\n"
    ).encode("ascii")
    assert "CANARY-PI-001" in _rules(tmp_path, "a.py", data)


def test_latin1_declaration_decodes_text(tmp_path):
    data = ("# coding: latin-1\n# café\ndef f(user_input):\n" + PROMPT_LINE + "\n").encode(
        "latin-1"
    )
    (tmp_path / "a.py").write_bytes(data)
    assert "café" in _read_text(str(tmp_path / "a.py"))
    assert "CANARY-PI-001" in _rules(tmp_path, "a.py", data)


@pytest.mark.parametrize("cookie", ["no-such-codec", "rot13", "utf-8"])
def test_unknown_unusable_or_utf8_declaration_reads_as_utf8(tmp_path, cookie):
    data = (f"# coding: {cookie}\n# café\ndef f(user_input):\n" + PROMPT_LINE + "\n").encode()
    path = tmp_path / "a.py"
    path.write_bytes(data)
    with open(path, encoding="utf-8", errors="ignore") as fh:
        assert _read_text(str(path)) == fh.read()
    assert "CANARY-PI-001" in _rules(tmp_path, "a.py", data)


def test_bom_is_read_as_before(tmp_path):
    path = tmp_path / "a.py"
    path.write_bytes(b"\xef\xbb\xbfx = 1\n")
    with open(path, encoding="utf-8", errors="ignore") as fh:
        assert _read_text(str(path)) == fh.read()


def test_declaration_in_a_non_python_file_is_ignored(tmp_path):
    path = tmp_path / "a.yaml"
    path.write_bytes(b"# coding: utf-7\nkey: a+AAo-b\n")
    with open(path, encoding="utf-8", errors="ignore") as fh:
        assert _read_text(str(path)) == fh.read()
