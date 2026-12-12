"""The README "Recall" subsection quotes bench/recall.py; keep them identical.

bench/ is not shipped in the sdist, so the module is skipped when absent.
"""

import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if not (ROOT / "bench" / "recall.py").exists():
    pytest.skip("bench/ is not part of this distribution", allow_module_level=True)


def _section(readme: str) -> str:
    start = readme.index("### Recall")
    return readme[start : readme.index("\n## ", start)]


def test_readme_recall_section_matches_script_output():
    out = subprocess.run(
        [sys.executable, str(ROOT / "bench" / "recall.py")],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    section = _section((ROOT / "README.md").read_text(encoding="utf-8"))

    assert "not measurable with confirmed labels" in out
    assert "**not measurable with confirmed labels**" in section
    m = re.search(
        r"confirmed: (\d+) of (\d+) labelled findings, (\d+) findings in total; "
        r"(\d+) of (\d+) candidate misses",
        out,
    )
    assert m, out
    assert (
        f"{m[1]} of {m[2]} labelled findings, {m[3]} findings in total; "
        f"{m[4]} of {m[5]} candidate misses"
    ) in section

    figures = re.findall(r"\b(\d+ / \d+ = \d+%)", out)
    assert len(figures) == 2, out
    for fig in figures:
        assert f"| {fig} |" in section

    s = re.search(r"(\d+) textbook cases caught, (\d+) bypasses missed", out)
    assert f"{s[1]} textbook cases caught, {s[2]} bypasses missed" in section
    assert f"| Synthetic evasion suite ({int(s[1]) + int(s[2])} cases) |" in section

    u = re.search(r"found (\d+) TP; missed (\d+) TP among (\d+) candidate prompts", out)
    assert f"the {u[1]} PI-001 findings labelled TP" in section
    assert f"Missed: {u[2]} of the {u[3]} candidate prompts" in section


def test_readme_quotes_the_pytest_line():
    out = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            str(ROOT / "tests" / "test_evasion.py"),
            "-q",
            "-p",
            "no:cacheprovider",
            "-k",
            "still_caught or known_bypass",
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
    ).stdout
    summary = re.search(r"(\d+ passed, \d+ deselected, \d+ xfailed)", out)
    assert summary, out
    assert f"`{summary[1]}`" in _section((ROOT / "README.md").read_text(encoding="utf-8"))
