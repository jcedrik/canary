"""Lines are counted as the scanned language counts them.

str.splitlines() cuts at a form feed, a vertical tab, U+001C to U+001E,
U+0085, U+2028 and U+2029. Python reads all of those as part of the line, so
one such character used to cut a statement in two for the line-based rules
(hiding the finding) and to move every later line number.
"""

from __future__ import annotations

import ast

import pytest

from canary.detectors.base import numbered_lines, source_lines
from canary.scanner import Scanner

SEPARATORS = {
    "form feed": "\x0c",
    "vertical tab": "\x0b",
    "file separator": "\x1c",
    "group separator": "\x1d",
    "record separator": "\x1e",
    "next line": "\x85",
    "line separator": "\u2028",
    "paragraph separator": "\u2029",
}
KEY = "sk-" + "proj-" + "Ab3Cd4Ef5G" * 4


def _found(tmp_path, name: str, text: str) -> list:
    (tmp_path / name).write_text(text, encoding="utf-8")
    result = Scanner().scan_path(str(tmp_path))
    return [(f.rule_id, f.line) for f in result.findings]


# U+2028 and U+2029 end a line in JavaScript as well, so a template holding
# one is a template over two lines, for JavaScript as for canary.
NOT_A_JS_LINE_END = {k: v for k, v in SEPARATORS.items() if v not in "\u2028\u2029"}


@pytest.mark.parametrize("sep", NOT_A_JS_LINE_END.values(), ids=NOT_A_JS_LINE_END.keys())
def test_a_separator_inside_a_js_template_does_not_hide_the_prompt(tmp_path, sep):
    text = (
        "function f(userInput) {\n"
        f"  const prompt = `Summarize: {sep}${{userInput}}`;\n"
        "  return prompt;\n}\n"
    )
    assert ("CANARY-PI-002", 2) in _found(tmp_path, "a.js", text)


@pytest.mark.parametrize("sep", SEPARATORS.values(), ids=SEPARATORS.keys())
def test_a_separator_in_a_python_string_does_not_hide_a_logged_password(tmp_path, sep):
    text = (
        "import logging\nlogger = logging.getLogger()\n"
        "def g(password):\n"
        f'    logger.info("login{sep} %s", password)\n'
    )
    ast.parse(text)  # Python reads this as four lines
    assert ("CANARY-PII-001", 4) in _found(tmp_path, "a.py", text)


def test_a_form_feed_between_arguments_does_not_hide_a_logged_password(tmp_path):
    # A form feed is white space in Python: this runs as written.
    text = (
        "import logging\nlogger = logging.getLogger()\n"
        "def g(password):\n"
        '    logger.info("login %s", \x0cpassword)\n'
    )
    ast.parse(text)
    assert ("CANARY-PII-001", 4) in _found(tmp_path, "a.py", text)


@pytest.mark.parametrize("sep", SEPARATORS.values(), ids=SEPARATORS.keys())
def test_line_numbers_after_a_separator_are_the_files(tmp_path, sep):
    text = f"# a comment{sep} with a separator\nKEY = '{KEY}'\n"
    assert _found(tmp_path, "a.py", text) == [("CANARY-SEC-001", 2)]


@pytest.mark.parametrize("sep", SEPARATORS.values(), ids=SEPARATORS.keys())
def test_tool_body_is_read_at_the_lines_python_gives(tmp_path, sep):
    # The excessive-agency rule reads a tool's body by the line numbers of
    # its syntax tree; a separator above the tool used to shift that window.
    text = (
        f"# header{sep}{sep}{sep}{sep}\n"
        "import os\n"
        "from langchain.tools import tool\n"
        "@tool\n"
        "def run(cmd: str):\n"
        "    os.system(cmd)\n"
    )
    assert ("CANARY-EA-001", 6) in _found(tmp_path, "a.py", text)


@pytest.mark.parametrize("sep", ["\u2028", "\u2029"])
def test_js_comment_ends_at_a_js_line_end(tmp_path, sep):
    # In JavaScript the comment stops at U+2028 / U+2029 and the rest runs.
    text = f"// note{sep}const prompt = `Summarize: ${{userInput}}`;\n"
    assert _found(tmp_path, "a.js", text) == [("CANARY-PI-002", 1)]


@pytest.mark.parametrize("sep", ["\u2028", "\u2029"])
def test_every_line_based_rule_reads_past_a_js_line_end(tmp_path, sep):
    guardrail = f"// note{sep}const r = await client.chat.completions.create(q);\n"
    assert _found(tmp_path, "a.ts", guardrail) == [("CANARY-GR-001", 1)]
    (tmp_path / "a.ts").unlink()
    logging = f"// note{sep}console.log(`login ${{password}}`);\n"
    assert ("CANARY-PII-001", 1) in _found(tmp_path, "b.js", logging)


def test_inline_suppression_is_read_from_the_findings_own_line(tmp_path):
    text = (
        "# header\x0c\n"
        "def f(user_input):\n"
        '    prompt = f"Summarize: {user_input}"  # canary: ignore\n'
        "    return prompt\n"
    )
    (tmp_path / "a.py").write_text(text, encoding="utf-8")
    result = Scanner().scan_path(str(tmp_path))
    assert result.findings == [] and result.suppressed == 1


def test_source_lines_and_numbered_lines():
    text = "a\x0cb\nc\u2028d\ne\n"
    assert source_lines(text) == ["a\x0cb", "c\u2028d", "e", ""]
    assert list(numbered_lines("x.py", text)) == [(1, "a\x0cb"), (2, "c\u2028d"), (3, "e"), (4, "")]
    assert list(numbered_lines("x.TS", text)) == [
        (1, "a\x0cb"),
        (2, "c"),
        (2, "d"),
        (3, "e"),
        (4, ""),
    ]
