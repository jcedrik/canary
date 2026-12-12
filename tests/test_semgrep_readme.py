"""README "Compared with Semgrep" quotes bench/SEMGREP.md; keep them identical.

bench/ is not shipped in the sdist, so the module is skipped when absent.
"""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = ROOT / "bench" / "semgrep_compare.py"
_REPORT = ROOT / "bench" / "SEMGREP.md"
if not (_SCRIPT.exists() and _REPORT.exists()):
    pytest.skip("bench/ is not part of this distribution", allow_module_level=True)

_spec = importlib.util.spec_from_file_location("semgrep_compare", _SCRIPT)
sc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sc)


def test_readme_family_table_is_the_report_table():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    block = readme.split(sc._README_START, 1)[1].split(sc._README_END, 1)[0]
    assert block.strip() == sc.family_table(_REPORT.read_text(encoding="utf-8"))


def test_readme_counts_quoted_in_prose_match_the_report():
    report = _REPORT.read_text(encoding="utf-8")
    pi = next(line for line in report.splitlines() if line.startswith("| PI | "))
    canary_pi, llm_pi = (int(x) for x in pi.split("|")[2:4])
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"canary's {canary_pi} findings and Semgrep's {llm_pi}" in readme
