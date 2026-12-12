"""The 0.1.0 vs 0.2.0 finding counts agree across README, CHANGELOG and the
write-up, and the stated ratios follow from them.

The counts come from `python bench/v01_scope.py --v01 <0.1.0 checkout at
f68fd34> --work <snapshots>` (0.1.0 findings: 2230; in files 0.2.0 skips by
default: 834; in files 0.2.0 still reads: 1396) and from the 0.2.0 total in
bench/RESULTS.md (222).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / "bench").is_dir() or not (ROOT / "docs").is_dir():
    # bench/ and docs/ are not in the sdist.
    pytest.skip("bench/ or docs/ not present", allow_module_level=True)
TOTAL, SKIPPED, KEPT, NEW = 2230, 834, 1396, 222


def _text(name: str) -> str:
    return re.sub(r"\s+", " ", (ROOT / name).read_text(encoding="utf-8"))


def test_counts_add_up():
    assert SKIPPED + KEPT == TOTAL
    assert round(TOTAL / NEW) == 10
    assert round(KEPT / NEW) == 6


def test_readme_table():
    text = _text("README.md")
    assert "| Findings on the same 10 repos | 2,230 | 222 |" in text
    assert (
        "| … in files 0.2.0 skips by default (test files and directories, docs, `.github`) | 834 | not read |"
        in text
    )
    assert "| … in files both versions read | 1,396 | 222 |" in text


def test_changelog():
    text = _text("CHANGELOG.md")
    assert (
        "0.1.0 produced **2,230 findings** on those repos. 0.2.0 produces **222**, about 10x fewer"
        in text
    )
    assert "834 of the 2,230 were in files 0.2.0 no longer reads by default" in text
    assert "on the files both versions read it is 1,396 against 222, about 6x fewer" in text


def test_writeup():
    text = _text("docs/WRITEUP.md")
    assert "**2,230 findings** on those commits; 0.2.0 produces **222**" in text
    assert "**834** of the 2,230 sat in files 0.2.0 no longer reads by default" in text
    assert "On the files both versions read, it is **1,396** against 222, about 6x fewer." in text
    assert "| 2,230 findings with 0.1.0; 834 in files 0.2.0 skips |" in text


def test_results_total():
    lines = (ROOT / "bench" / "RESULTS.md").read_text(encoding="utf-8").splitlines()
    total = next(line for line in lines if line.startswith("| **Total** |"))
    cells = [c.strip() for c in total.strip("|").split("|")]
    assert cells[4] == f"**{NEW}**"
