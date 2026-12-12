"""Python files are decoded with their coding declaration (PEP 263), as
Python itself decodes them, so a declared encoding cannot hide code from
the scan. Files without one, or with one Python would reject, are read as
UTF-8 exactly as before."""

from __future__ import annotations

import subprocess
import sys
import time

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


# Cases where the declaration and the line endings must be read as Python
# reads them. Where Python runs the code, the test checks that it does.

RUNS = "def f(user_input):\n" + PROMPT_LINE + "\n    return prompt\nprint('RAN', f('a'))\n"


def _python_runs(path) -> bool:
    proc = subprocess.run([sys.executable, str(path)], capture_output=True, timeout=30)
    return b"RAN" in proc.stdout


def test_cr_only_file_with_a_declaration_on_line_three_reads_as_utf8(tmp_path):
    # Python reads a lone CR as a line end, so "coding: utf-7" on line 3 is
    # not a declaration; reading it as one would turn "+ACM-" into "#" and
    # hide the rest of the line.
    src = (
        "#!/usr/bin/env python\nACM = 0\nX = 'coding: utf-7'\n"
        "def f(user_input):\n"
        '    x = 1 +ACM-1; prompt = f"Summarize: {user_input}"\n'
        "    return prompt\nprint('RAN', f('a'))\n"
    )
    data = src.replace("\n", "\r").encode()
    path = tmp_path / "a.py"
    path.write_bytes(data)
    assert _python_runs(path)
    assert "CANARY-PI-001" in _rules(tmp_path, "a.py", data)


def test_idna_declaration_is_decoded_strictly(tmp_path):
    data = ("# coding: idna\nif 0:\n    from a.xn--bcher-kva.b import c\n" + RUNS).encode("ascii")
    path = tmp_path / "a.py"
    path.write_bytes(data)
    assert _python_runs(path)
    assert "CANARY-PI-001" in _rules(tmp_path, "a.py", data)


def test_non_utf8_bytes_on_the_declaration_line(tmp_path):
    data = ("# -*- coding: shift_jis -*- あ\ns = '―'\n" + RUNS).encode("shift_jis")
    path = tmp_path / "a.py"
    path.write_bytes(data)
    assert _python_runs(path)
    assert "CANARY-PI-001" in _rules(tmp_path, "a.py", data)


@pytest.mark.parametrize("cookie", ["utf-16", "utf-32", "cp037", "punycode"])
def test_declarations_python_cannot_use_for_source_read_as_utf8(tmp_path, cookie):
    data = (f"# coding: {cookie}\n" + RUNS).encode()
    path = tmp_path / "a.py"
    path.write_bytes(data)
    with open(path, encoding="utf-8", errors="ignore") as fh:
        assert _read_text(str(path)) == fh.read()


def test_punycode_declaration_is_read_quickly(tmp_path):
    path = tmp_path / "a.py"
    path.write_bytes(b"# coding: punycode\n-" + b"a" * 900_000 + b"\n")
    start = time.perf_counter()
    _read_text(str(path))
    assert time.perf_counter() - start < 1.0


def test_uppercase_extension_is_treated_as_python(tmp_path):
    data = (
        "# -*- coding: utf-7 -*-\n"
        "def f(user_input):\n"
        "    x = 1  #+AAo-" + PROMPT_LINE + "\n"
        "    return x\n"
    ).encode("ascii")
    (tmp_path / "A.PY").write_bytes(data)
    assert "+AAo-" not in _read_text(str(tmp_path / "A.PY"))


def test_declaration_after_a_code_line_is_ignored(tmp_path):
    path = tmp_path / "a.py"
    path.write_bytes(b"x = 1\n# coding: utf-7\ny = 'a+AAo-b'\n")
    with open(path, encoding="utf-8", errors="ignore") as fh:
        assert _read_text(str(path)) == fh.read()


def test_bom_with_a_non_utf8_declaration_reads_as_before(tmp_path):
    # Python refuses this combination; the file is read as UTF-8 as before.
    path = tmp_path / "a.py"
    path.write_bytes(b"\xef\xbb\xbf# coding: latin-1\nx = '\xc3\xa9'\n")
    with open(path, encoding="utf-8", errors="ignore") as fh:
        assert _read_text(str(path)) == fh.read()
