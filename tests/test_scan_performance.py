"""A single long line must not make the scan slow.

Pattern-based detectors run on every line; a pattern that backtracks can turn
one long line into minutes of CPU. Each case below is one line of 40,000
characters in a JS file (the JS/TS prompt rule is pattern based) and must be
scanned, by the full scanner, in under one second.
"""

from __future__ import annotations

import time

import pytest

from canary.scanner import Scanner

N = 40_000
LINES = {
    "letters": "a" * N,
    "spaces": " " * N,
    "words": "ab " * (N // 3),
    "hint-like": "promptx" * (N // 7),
    "near-miss": "a" * N + "prompt",
}


@pytest.mark.parametrize("name", sorted(LINES))
def test_one_long_line_scans_in_under_a_second(tmp_path, name):
    (tmp_path / "long.js").write_text(LINES[name] + "\n")
    start = time.perf_counter()
    result = Scanner().scan_path(str(tmp_path))
    elapsed = time.perf_counter() - start
    assert result.files_scanned == 1
    assert elapsed < 1.0, f"{name}: {elapsed:.2f} s"
