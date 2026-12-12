"""Scan time stays linear in line length on JS lines.

Each case below is one line of 40,000 characters in a JS file and must be
scanned, by the full scanner, in under one second. The pattern must also
match exactly the lines its earlier form matched.
"""

from __future__ import annotations

import random
import re
import time

import pytest

from canary.detectors.prompt_injection import _JS_PROMPT_TARGET
from canary.scanner import Scanner

N = 40_000
LINES = {
    "letters": "a" * N,
    "spaces": " " * N,
    "words": "ab " * (N // 3),
    "hint-like": "promptx" * (N // 7),
    "near-miss": "a" * N + "prompt",
    "template-opens": "prompt=`" + "${" * (N // 2),
    "template-names": "prompt=`" + "${a" * (N // 3),
    "log-braces": 'console.log("' + "{" * N + '")',
    "log-template": "console.log(`" + "${" * (N // 2) + "`)",
}


@pytest.mark.parametrize("name", sorted(LINES))
def test_one_long_line_scans_in_under_a_second(tmp_path, name):
    (tmp_path / "long.js").write_text(LINES[name] + "\n")
    start = time.perf_counter()
    result = Scanner().scan_path(str(tmp_path))
    elapsed = time.perf_counter() - start
    assert result.files_scanned == 1
    assert elapsed < 1.0, f"{name}: {elapsed:.2f} s"


# The form this pattern replaced, kept to check that the matches are unchanged.
_EARLIER = re.compile(
    r"(const|let|var|this\.)?\s*\w*(prompt|instruction|systemMessage|systemText|template)\w*\s*[=:]",
    re.IGNORECASE,
)
_PIECES = [
    "prompt",
    "Prompt",
    "SYSTEMMESSAGE",
    "systemText",
    "template",
    "instruction",
    "const ",
    "let ",
    "this.",
    "var ",
    "=",
    ":",
    " ",
    "\t",
    "\u00e9",
    "_",
    "1",
    "x",
    "\u017fystemText",
    "(",
    ".",
    "`",
    "${a}",
]


def test_matches_the_same_lines_as_the_earlier_form():
    rng = random.Random(0)
    for _ in range(20_000):
        line = "".join(rng.choice(_PIECES) for _ in range(rng.randint(0, 12)))
        assert bool(_JS_PROMPT_TARGET.search(line)) == bool(_EARLIER.search(line)), line
