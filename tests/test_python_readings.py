"""A Python file is analysed in every way Python may read it.

The UTF-8 text is always one of the readings, so nothing canary found before
is lost. A coding declaration and NUL characters add readings; the findings
of all readings are merged. The cases in `python_reading_cases.py` are files
that at least one supported interpreter runs (see `tools/observe_readings.py`).
"""

from __future__ import annotations

import json
import subprocess
import sys
import time

import pytest

from canary.cli import main
from canary.detectors.base import Detector
from canary.scanner import (
    Scanner,
    _declared_encodings,
    _glued_at_nul,
    _glued_in_head,
    _nul_readings,
    _plan,
    _read_text,
    _readings,
)
from tests.python_reading_cases import CASES

PROMPT = '    prompt = f"Summarize: {user_input}"\n'
CODE = "def f(user_input):\n" + PROMPT + "    return prompt\n"


def _found(tmp_path, name: str, data: bytes) -> list:
    (tmp_path / name).write_bytes(data)
    return [(f.rule_id, f.line) for f in Scanner().scan_path(str(tmp_path)).findings]


def _texts(name: str, data: bytes) -> list:
    return [text for text, _ in _readings(name, data)]


# ---- the hostile cases -----------------------------------------------------


@pytest.mark.parametrize("name", sorted(CASES))
def test_code_some_interpreter_runs_is_reported(tmp_path, name):
    rules = [rule for rule, _ in _found(tmp_path, "a.py", CASES[name])]
    assert "CANARY-PI-001" in rules


# ---- the UTF-8 reading -----------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        CODE.encode(),
        b"# coding: latin-1\n# caf\xe9\n" + CODE.encode(),
        b"# coding: utf-7\nx = 'a+AAo-b'\n",
        b"x = 1 #\x00 y\nz = 2\n",
        b"# coding: cp037\n\x25\x84\x85\x86",
    ],
)
def test_the_first_reading_is_the_utf8_text(tmp_path, data):
    path = tmp_path / "a.py"
    path.write_bytes(data)
    with open(path, encoding="utf-8", errors="ignore") as fh:
        as_before = fh.read()
    first = _texts("a.py", data)[0]
    assert first == as_before.replace("\x00", " ")
    assert _read_text(str(path)) == as_before


def test_an_ordinary_file_has_one_reading():
    assert _readings("a.py", CODE.encode()) == [(CODE, None)]


def test_a_byte_order_mark_is_not_part_of_the_text(tmp_path):
    assert _texts("a.py", b"\xef\xbb\xbf" + CODE.encode()) == [CODE]
    assert _texts("a.js", b"\xef\xbb\xbfconst a = 1;\n") == ["const a = 1;\n"]
    assert ("CANARY-PI-001", 2) in _found(tmp_path, "a.py", b"\xef\xbb\xbf" + CODE.encode())


@pytest.mark.parametrize("name", ["a.yaml", "a.js", "a.env"])
def test_only_python_files_get_other_readings(name):
    data = b"# coding: utf-7\nkey: a+AAo-b\x00c\n"
    assert _readings(name, data) == [("# coding: utf-7\nkey: a+AAo-b\x00c\n", None)]


@pytest.mark.parametrize("name", ["A.PY", "a.Py"])
def test_the_extension_is_read_without_regard_to_case(tmp_path, name):
    assert ("CANARY-PI-001", 2) in _found(tmp_path, name, CODE.encode())
    utf7 = b"# coding: utf-7\ndef f(user_input):\n    x = 1  #+AAo-" + PROMPT.encode()
    assert ("CANARY-PI-001", 3) in _found(tmp_path, name, utf7)


def test_upper_case_js_and_tool_files_are_analysed(tmp_path):
    js = "function f(userInput) {\n  const prompt = `Summarize: ${userInput}`;\n}\n"
    assert ("CANARY-PI-002", 2) in _found(tmp_path, "A.JS", js.encode())
    tool = "import os\nfrom langchain.tools import tool\n@tool\ndef run(cmd: str):\n    os.system(cmd)\n"
    assert ("CANARY-EA-001", 5) in _found(tmp_path, "TOOL.PY", tool.encode())


def test_a_file_ending_with_a_backslash_is_also_read_without_it():
    assert _texts("a.py", b"x = 1\\\r\n") == ["x = 1\\\n", "x = 1\n"]
    assert _texts("a.py", b"x = 1\\") == ["x = 1\\", "x = 1\n"]
    assert _texts("a.py", b"x = 1\\\ny = 2\n") == ["x = 1\\\ny = 2\n"]
    assert _texts("a.js", b"x = 1\\\n") == ["x = 1\\\n"]


def test_warnings_about_scanned_code_do_not_reach_the_log_or_stop_a_rule(tmp_path, capfd):
    # Python 3.12 and later warn about "\\d" in a plain string when parsing.
    (tmp_path / "a.py").write_text('import re\nPATTERN = "\\d+"\n' + CODE)
    code = (
        "import sys; from canary.scanner import Scanner; "
        "print([f.rule_id for f in Scanner().scan_path(sys.argv[1]).findings])"
    )
    for options in ([], ["-W", "error"]):
        out = subprocess.run(
            [sys.executable, *options, "-c", code, str(tmp_path)], capture_output=True, text=True
        )
        assert out.stdout.strip() == "['CANARY-PI-001']" and out.stderr == ""


# ---- the coding declaration ------------------------------------------------


@pytest.mark.parametrize(
    "head, expected",
    [
        (b"# coding: latin-1\n", ["iso8859-1"]),
        (b"# -*- coding: Latin_1 -*-\n", ["iso8859-1"]),
        (b"# coding: latin-1-x\n", ["iso8859-1"]),  # Python settles it from the start
        (b"# coding: iso-8859-1-bar\n", ["iso8859-1"]),
        (b"# coding: ISO_LATIN_1\n", ["iso8859-1"]),
        (b"#!/usr/bin/python\n# vim: set fileencoding=utf-7 :\n", ["utf-7"]),
        (b"\n# coding=cp037\n", ["cp037"]),
        (b"\x0c# coding: utf-7\r\n", ["utf-7"]),
        (b"# coding: utf-8\n", []),
        (b"# coding: UTF_8\n", []),
        (b"# coding: utf-8-x\n", []),  # UTF-8 for Python, although no codec has the name
        (b"# coding: utf8\n", []),
        (b"# coding: no-such-codec\n", []),
        (b"# coding: latin-1x\n", []),  # no "-" after the spelling: an unknown codec
        (b"# coding: rot13\n", []),  # not a text encoding
        (b"# coding: punycode\n", ["punycode"]),
        (b"x = 1\n# coding: utf-7\n", []),  # after a line of code
        (b"#\n#\n# coding: utf-7\n", []),  # line 3
        (b"#!/x\rX = 0\r# coding: utf-7\r", []),  # line 3 of a file with \r line ends
        (b"\xef\xbb\xbf# coding: latin-1\n", []),  # with a byte order mark, UTF-8
    ],
)
def test_declared_encodings(head, expected):
    assert [name for name, _ in _declared_encodings(head + b"x = 1\n")] == expected


def test_a_declaration_is_looked_for_in_the_lines_glued_at_a_nul_too():
    data = b"#\x00\n#\x00\n# coding: utf-7\nx = 1\n"
    assert [name for name, _ in _declared_encodings(data)] == ["utf-7"]
    both = b"#\x00 coding: latin-1\n# coding: utf-7\nx = 1\n"
    assert [name for name, _ in _declared_encodings(both)] == ["iso8859-1", "utf-7"]


def test_a_latin1_file_is_also_read_as_latin1():
    data = b"# coding: latin-1\n# caf\xe9\n" + CODE.encode()
    texts = _texts("a.py", data)
    assert texts[0] == "# coding: latin-1\n# caf\n" + CODE
    assert "# coding: latin-1\n# café\n" + CODE in texts


def test_a_baseline_from_0_2_0_still_matches_in_a_file_with_a_declaration(
    tmp_path, capsys, monkeypatch
):
    # 0.2.0 read this file as UTF-8 and dropped the two bytes that are not;
    # the finding keeps that snippet, so a report accepted then still hides it.
    data = b"# coding: latin-1\ndef f(user_input):\n" + (
        b'    prompt = f"R\xe9sum\xe9: {user_input}"\n    return prompt\n'
    )
    (tmp_path / "a.py").write_bytes(data)
    monkeypatch.chdir(tmp_path)
    main([".", "--format", "json"])
    (finding,) = json.loads(capsys.readouterr().out)["findings"]
    assert finding["snippet"] == 'prompt = f"Rsum: {user_input}"'
    old = {"rule_id": "CANARY-PI-001", "file_path": finding["file_path"]}
    old["snippet"] = 'prompt = f"Rsum: {user_input}"'
    (tmp_path / "base.json").write_text(json.dumps({"findings": [old]}))
    main([".", "--format", "json", "--baseline", "base.json"])
    assert json.loads(capsys.readouterr().out)["findings"] == []


def test_a_script_is_decoded_from_the_end_of_the_declaration_line():
    # Read whole, "~{" switches HZ to two-byte characters and the code is
    # lost; a script's decoder starts after that line and reads plain ASCII.
    texts = _texts("a.py", b"# coding: hz ~{\n" + CODE.encode())
    assert "# coding: hz ~{\n" + CODE in texts


def test_a_module_is_decoded_after_its_line_ends_are_read():
    # "\\" + "\r\n" is a backslash before a line end once \r\n is read as \n:
    # unicode_escape then joins the two lines.
    data = b"# coding: unicode_escape\r\nx = 1 #\\\r\ny = 2\r\n"
    assert "# coding: unicode_escape\nx = 1 #y = 2\n" in _texts("a.py", data)


def test_a_file_python_cannot_decode_keeps_its_utf8_reading(tmp_path):
    data = b"# coding: ascii\n# caf\xc3\xa9\n" + CODE.encode()
    assert ("CANARY-PI-001", 4) in _found(tmp_path, "a.py", data)


def test_punycode_is_decoded_in_linear_time(tmp_path):
    # Decoding all of it at once takes time quadratic in its length; as a
    # script, Python decodes it 8192 bytes at a time, and so does canary.
    (tmp_path / "a.py").write_bytes(b"# coding: punycode\n-" + b"a" * 900_000 + b"\n")
    start = time.perf_counter()
    Scanner().scan_path(str(tmp_path))
    assert time.perf_counter() - start < 20.0  # about 1 to 2 s; loose for slow or busy machines


def test_a_large_file_is_analysed_within_the_budget_and_said_so(tmp_path):
    # Two declarations (one seen only once the NUL lines are glued), NUL
    # bytes and many calls: analysing all 10 readings, each a full analysis,
    # would take about a minute. Every decoding is analysed; the variants
    # share what is left of four times the largest file canary reads.
    data = (
        b"#\x00 coding: cp1252 \x80\n# coding: latin-1 \x80\n# \x80\nx = 1 #\x00 c\n"
        + b"f(a)(b)(c)(d)(e)\n" * 57_000
    )
    readings, decodings = _plan("a.py", data)
    assert (len(readings), decodings) == (10, 3)
    (tmp_path / "a.py").write_bytes(data)
    seen = []
    scanner = Scanner()

    class Recorder(Detector):
        def scan_file(self, file_path, content):
            seen.append(content)
            return []

    scanner.detectors = [Recorder()]
    result = scanner.scan_path(str(tmp_path))
    assert seen[:decodings] == [text for text, _ in readings[:decodings]]
    assert sum(len(text) for text in seen) <= 4_000_000
    assert len(seen) < len(readings)
    assert result.partly_analysed == 1
    assert result.to_dict()["partly_analysed"] == 1


def _hidden_behind_nul_and_declarations(size: int) -> bytes:
    # Python 3.9 and 3.10 see "# coding: utf-7" once line 1 is glued at its
    # NUL; the bytes after the NUL make the other decodings longer.
    code = (
        b"#\x00 coding: unicode_escape " + b"\x80" * 50 + b"\n"
        b"# coding: utf-7\n"
        b"def f(user_input):\n"
        b'    x = 1  #+AAo-    prompt = f"Summarize: {user_input}"\n'
        b"    return prompt\n"
        b"print('RAN', f('a'))\n"
    )
    line = b"#" + b"a" * 38 + b"\n"
    return code + line * ((size - len(code)) // len(line))


def _hidden_behind_a_nul_after_a_declaration(size: int) -> bytes:
    # Python 3.10 glues only the first lines after a declaration.
    code = (
        b"# coding: idna\x00\n"
        b"\x1b(B\n"
        b"def f(user_input):  #\x00\n"
        b'    prompt = f"Summarize: {user_input}"\n'
        b"    return prompt\n"
        b"print('RAN', f('a'))\n"
        b"# a.xn--mgbh0fb.b\n"  # a label idna decodes: the idna readings differ
    )
    line = b"# aaaaaaaaaaaa.aaaaaaaaaaaa.aaaaaaaaaaa\n"
    return code + line * ((size - len(code)) // len(line))


@pytest.mark.parametrize("size", [2_000, 520_000, 990_000])
def test_every_decoding_is_analysed_whatever_the_size(tmp_path, size):
    (tmp_path / "a.py").write_bytes(_hidden_behind_nul_and_declarations(size))
    result = Scanner().scan_path(str(tmp_path))
    assert ("CANARY-PI-001", 4) in [(f.rule_id, f.line) for f in result.findings]


@pytest.mark.parametrize("size", [2_000, 450_000])
def test_a_file_of_half_a_megabyte_gets_all_its_readings(tmp_path, size):
    (tmp_path / "a.py").write_bytes(_hidden_behind_a_nul_after_a_declaration(size))
    result = Scanner().scan_path(str(tmp_path))
    assert "CANARY-PI-001" in [f.rule_id for f in result.findings]
    assert result.partly_analysed == 0


def test_a_variant_past_the_budget_is_skipped_and_counted(tmp_path):
    # The same file near the 1 MB limit: the variant that holds the code is
    # past the budget. The report says the file was only partly analysed.
    (tmp_path / "a.py").write_bytes(_hidden_behind_a_nul_after_a_declaration(990_000))
    result = Scanner().scan_path(str(tmp_path))
    assert "CANARY-PI-001" not in [f.rule_id for f in result.findings]
    assert result.partly_analysed == 1


def test_a_file_that_fits_the_budget_is_not_counted(tmp_path):
    data = b"#\x00 c\n# coding: latin-1\n" + CODE.encode()
    (tmp_path / "a.py").write_bytes(data)
    assert Scanner().scan_path(str(tmp_path)).partly_analysed == 0


def test_decodings_come_before_their_variants(tmp_path):
    # A file too large for all its readings: the UTF-7 one, which holds the
    # prompt, is not among those skipped.
    padding = b"x = 1 #\x00 c\n" + b"#" + b"y" * 150_000 + b"\n"
    data = (
        b"# coding: utf-7\n"
        b"def f(user_input):\n"
        b'    x = 1  #+AAo-    prompt = f"Summarize: {user_input}"\n'
        b"    return prompt\n" + padding * 4
    )
    assert len(data) > 500_000
    texts = [text for text, _ in _readings("a.py", data)]
    assert texts[1].startswith("# coding: utf-7\ndef f(user_input):\n    x = 1  #\n")
    assert ("CANARY-PI-001", 3) in _found(tmp_path, "a.py", data)


# ---- NUL characters --------------------------------------------------------


def test_a_text_without_nul_has_one_reading():
    assert _nul_readings("a = 1\nb = 2\n") == [("a = 1\nb = 2\n", None)]


def test_the_readings_of_a_text_with_a_nul():
    text = "a = (1 +\x00 x\n 2)\nb = 3\n"
    assert _nul_readings(text) == [
        ("a = (1 +  x\n 2)\nb = 3\n", None),  # the NUL as a space
        ("a = (1 +", None),  # cut at the NUL
        ("a = (1 + 2)\nb = 3\n", [1, 3, 4]),  # glued, as Python 3.9 reads it
        ("a = (1 + 2)\nb = 3\n", [1, 3, 4]),  # glued, as Python 3.10 reads it
    ]
    # after a coding declaration, also glued in the first lines only, as
    # Python 3.10 does then; those come before its glue without declaration
    assert _nul_readings(text, through_codec=True)[3:5] == [
        ("a = (1 + 2)\nb = 3\n", [1, 3, 4]),
        ("a = (1 + 2)\nb = 3\n", [1, 3, 4]),
    ]
    assert len(_readings("a.py", text.encode())) == 3  # equal texts are read once


@pytest.mark.parametrize(
    "text, glued, starts",
    [
        ("a\x00x\nb\x00y\nc\nd\n", "abc\nd\n", [1, 4, 5]),  # two NUL lines in a row
        ("a = 1\nb = 2 #\x00 tail", "a = 1\nb = 2 #", [1, 2]),  # last line, no line end
        ("\x00x\n\x00y\n", "", [1]),  # nothing left
        ("a\x00x\x00y\nb\n", "ab\n", [1, 3]),  # two NULs on one line
        ("y = 1 +\x00 x\n \\\n 2\n", "y = 1 + \\\n 2\n", [1, 3, 4]),  # then a continuation
    ],
)
def test_lines_are_glued_at_a_nul(text, glued, starts):
    assert _glued_at_nul(text, strip_at_column_0=False) == (glued, starts)


def test_on_a_long_line_a_nul_takes_only_the_rest_of_its_part():
    # Python 3.9 and 3.10 read a line 8191 bytes at a time.
    first = "a = 1; \x00" + "x" * (8191 - 8)  # the first 8191 bytes
    text = first + "b = 2\nc = 3\n"
    assert _glued_at_nul(text, strip_at_column_0=False) == ("a = 1; b = 2\nc = 3\n", [1, 2, 3])
    # ... and when the line end is in the part that is dropped, the next line is glued.
    text = first[:-1] + "\nc = 3\n"
    assert _glued_at_nul(text, strip_at_column_0=False) == ("a = 1; c = 3\n", [1, 3])


def test_after_the_first_lines_a_nul_can_drop_only_the_rest_of_its_line():
    text = "# c\x00 x\n# coding: latin-1\ndef f():  #\x00 y\n    return 1\n"
    assert _glued_in_head(text, head_lines=1) == (
        "# c# coding: latin-1\ndef f():  #\n    return 1\n",
        [1, 3, 4, 5],
    )
    assert _glued_in_head(text, head_lines=2) == _glued_in_head(text, head_lines=1)
    # a glue that starts in the first lines goes on past them
    assert _glued_in_head("a\x00\nb\x00\nc\nd\x00 e\n", head_lines=1) == (
        "abc\nd\n",
        [1, 4, 5],
    )


def test_indentation_is_dropped_only_after_a_nul_at_column_0():
    at_column_0 = "\x00 x\n    a = 1\nb = 2\n"
    assert _glued_at_nul(at_column_0, strip_at_column_0=False)[0] == "    a = 1\nb = 2\n"
    assert _glued_at_nul(at_column_0, strip_at_column_0=True)[0] == "a = 1\nb = 2\n"
    after_spaces = "if 1:\n    \x00 x\n        a = 1\n"
    for strip in (False, True):
        assert _glued_at_nul(after_spaces, strip)[0] == "if 1:\n            a = 1\n"


def test_a_glued_line_is_reported_where_it_starts_and_later_lines_keep_their_numbers(tmp_path):
    data = b"y = (1 +\x00 ]]]] not python\n 2)\n" + CODE.encode()
    # Only the glued readings parse: the prompt is line 3 there, line 4 in the file.
    assert _found(tmp_path, "a.py", data) == [("CANARY-PI-001", 4)]
    moved = b'def f(user_input):\n    x = 1; \x00 y = """\n' + PROMPT.encode()[:-1] + b'  #"""\n'
    assert _found(tmp_path, "a.py", moved) == [("CANARY-PI-001", 2)]


@pytest.mark.parametrize(
    "where",
    ["comment after", "comment before", "end of file", "inside a string"],
)
def test_a_nul_does_not_switch_off_the_syntax_based_rules(tmp_path, where):
    head = b"def f(user_input):\n" + PROMPT.encode()
    data = {
        "comment after": head + b"    # x\x00y\n",
        "comment before": b"# x\x00y\n" + head,
        "end of file": head + b"\x00",
        "inside a string": head + b"    s = 'a\x00b'\n",
    }[where]
    line = 3 if where == "comment before" else 2
    assert ("CANARY-PI-001", line) in _found(tmp_path, "a.py", data)


def test_a_finding_seen_in_several_readings_is_reported_once(tmp_path):
    data = b"def f(user_input):\n" + PROMPT.encode() + b"    return prompt  # \x00\n"
    assert _found(tmp_path, "a.py", data).count(("CANARY-PI-001", 2)) == 1


def test_a_suppression_is_read_from_the_line_of_the_reading(tmp_path):
    data = (
        b"y = (1 +\x00 ]]]] not python\n 2)\n"
        b"def f(user_input):\n" + PROMPT.encode()[:-1] + b"  # canary: ignore\n"
    )
    (tmp_path / "a.py").write_bytes(data)
    result = Scanner().scan_path(str(tmp_path))
    assert result.findings == [] and result.suppressed == 1


@pytest.mark.parametrize(
    "data",
    [
        b"x = 1 #\x00 y\n" * 80_000,
        b" a\x00\n" * 249_000,
        b" \xf0\x9f\x98\x80\x00\n" * 140_000,
        b"# c\n" + b"\x00" * 900_000,
        b"\x00\n" * 499_000,
    ],
    ids=["comment", "leading-space", "leading-space-wide", "one-line", "column-0"],
)
def test_many_nul_bytes_are_read_in_time_proportional_to_the_file(tmp_path, data):
    (tmp_path / "a.py").write_bytes(data)
    start = time.perf_counter()
    result = Scanner().scan_path(str(tmp_path))
    assert time.perf_counter() - start < 20.0  # about 1 to 2 s; loose for slow or busy machines
    assert result.files_scanned == 1


FINDINGS = (
    b"def f(user_input):\n"
    b'    prompt = f"Summarize: {user_input}"\n'
    b'    logger.info("x %s", password) #\x00 ~{\n'
)


@pytest.mark.parametrize(
    "data",
    [
        b"# coding: idna\n" + b"xn--bcher-kva." * 70_000,
        b"# coding: utf-7\n" + FINDINGS * 9_800,
        b"# coding: hz\n" + FINDINGS * 9_800,
    ],
    ids=["idna", "utf-7-and-nul", "hz-and-nul"],
)
def test_a_megabyte_with_a_declaration_and_nul_bytes_is_scanned_in_seconds(tmp_path, data):
    # Several readings of the largest file canary reads: about 3 s on the
    # machine this was written on, against 1.5 s for 0.9 MB of ordinary code.
    assert 900_000 < len(data) <= 1_000_000
    (tmp_path / "a.py").write_bytes(data)
    start = time.perf_counter()
    result = Scanner().scan_path(str(tmp_path))
    assert time.perf_counter() - start < 45.0  # about 3 s; loose for slow or busy machines
    assert result.files_scanned == 1
