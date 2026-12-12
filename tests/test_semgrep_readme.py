"""bench/SEMGREP.md and the README "Compared with Semgrep" section must be what
bench/semgrep_compare.py renders from its committed outputs.

bench/ is not shipped in the sdist, so the module is skipped when absent.
"""

import csv
import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = ROOT / "bench" / "semgrep_compare.py"
_REPORT = ROOT / "bench" / "SEMGREP.md"
_RES = ROOT / "bench" / "results" / "semgrep"
if not (_SCRIPT.exists() and _REPORT.exists() and _RES.exists()):
    pytest.skip("bench/ is not part of this distribution", allow_module_level=True)

_spec = importlib.util.spec_from_file_location("semgrep_compare", _SCRIPT)
sc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sc)


def _rows():
    with (_RES / "findings.csv").open(newline="") as fh:
        rows = list(csv.DictReader(fh))
    for r in rows:
        r["line"] = int(r["line"])
        for k in ("also_canary", "also_semgrep_llm", "also_semgrep_classic"):
            r[k] = int(r[k] or 0)
    return rows


def test_report_is_rendered_from_committed_results():
    meta = json.loads((_RES / "comparison.json").read_text())
    assert sc.render(meta, _rows()) == _REPORT.read_text(encoding="utf-8")


def test_families_in_csv_follow_the_current_mapping():
    for r in _rows():
        if r["tool"] == "semgrep":
            assert sc.semgrep_family(r["rule_id"], "") == r["family"] or r["family"] == "SEC"


def test_readme_family_table_is_the_report_table():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    block = readme.split(sc._README_START, 1)[1].split(sc._README_END, 1)[0]
    assert block.strip() == sc.family_table(_REPORT.read_text(encoding="utf-8"))


def test_readme_counts_quoted_in_prose_match_the_report():
    report = _REPORT.read_text(encoding="utf-8")
    pi = next(line for line in report.splitlines() if line.startswith("| PI | "))
    canary_pi, llm_pi = (int(x) for x in pi.split("|")[2:4])
    uip = re.search(r"`\*-user-input-in-system-prompt` findings: (\d+)\.", report)[1]
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"canary's {canary_pi} findings and Semgrep's {llm_pi} share" in readme
    assert f"fire {uip} times here" in readme
