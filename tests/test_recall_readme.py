"""The README "Recall" table quotes bench/recall.py; keep them identical.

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


def test_readme_recall_figures_match_script_output():
    out = subprocess.run(
        [sys.executable, str(ROOT / "bench" / "recall.py")],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    figures = re.findall(r"\b(\d+ / \d+ = \d+%)", out)
    assert len(figures) == 3, out
    for fig in figures:
        assert fig in readme, f"{fig} from bench/recall.py is not in the README"
    assert "not measurable with confirmed labels" in out
    assert "not measurable with confirmed labels" in readme
    m = re.search(r"confirmed rows: (\d+) of (\d+) findings, (\d+) of (\d+) candidate", out)
    assert m, out
    assert f"({m[1]} of {m[2]} findings, {m[3]} of {m[4]} candidate misses)" in readme
