"""docs/WRITEUP.md quotes figures produced elsewhere in the repo; keep them equal.

Checked against the committed outputs (bench/RESULTS.md, bench/SEMGREP.md,
the evasion suite and bench/recall.py). The 0.1.0 figure (2,230) needs the
old commit and the benchmark checkouts, so it is listed with its command in
the document instead. bench/ is not in the sdist, so the module skips there.
"""

import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WRITEUP = ROOT / "docs" / "WRITEUP.md"
if not (WRITEUP.exists() and (ROOT / "bench" / "recall.py").exists()):
    pytest.skip("docs/ or bench/ is not part of this distribution", allow_module_level=True)

sys.path.insert(0, str(ROOT / "tests"))
import test_evasion as ev  # noqa: E402


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_precision_rows_match_results():
    results = _text(ROOT / "bench" / "RESULTS.md")
    w = _text(WRITEUP)
    for rule, label in (
        ("CANARY-PI-001", "prompt injection"),
        ("CANARY-GR-001", "missing output check"),
    ):
        row = re.search(rf"\| {rule} \| (\d+) \| (\d+) \| \d+ \| (\d+%) \|", results)
        assert f"| `{rule}` {label} | {row[1]} | {row[2]} | {row[3]} |" in w
    total = re.search(
        r"\| \*\*All\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \| \*\*\d+\*\* \| \*\*(\d+%)\*\*",
        results,
    )
    assert f"| All reviewed rules | {total[1]} | {total[2]} | {total[3]} |" in w
    confirmed = re.search(r"\*\*(\d+) / (\d+)\*\* \| \*\*\d+\*\* \|\n", results)
    assert f"**{confirmed[1]} of {confirmed[2]} are confirmed by the" in w


def test_evasion_counts_match_suite():
    w = _text(WRITEUP)
    assert f"**{len(ev.BYPASSES)} rewrites**" in w
    assert f"next to {len(ev.CAUGHT)}\ntextbook forms" in w


def test_recall_figures_match_script():
    out = subprocess.run(
        [sys.executable, str(ROOT / "bench" / "recall.py")],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    w = _text(WRITEUP)
    assert "not measurable with confirmed labels" in out
    for fig in re.findall(r"\b(\d+ / \d+ = \d+%)", out):
        assert fig in w
    n = re.search(r"among (\d+) candidate prompts", out)[1]
    assert f"list of {n} candidate prompts" in w


def test_semgrep_figures_match_report():
    rep = _text(ROOT / "bench" / "SEMGREP.md")
    w = _text(WRITEUP)
    fam = {
        line.split("|")[1].strip(): [c.strip() for c in line.split("|")[2:5]]
        for line in rep.split("## Findings per family", 1)[1].split("## Overlap", 1)[0].splitlines()
        if line.startswith("| ") and not line.startswith("| Family")
    }
    assert f"canary {fam['PI'][0]} findings, Semgrep {fam['PI'][1]}" in w
    assert f"canary {fam['GR'][0]}, Semgrep {fam['GR'][1]}" in w
    assert f"Semgrep classic {fam['EA'][2]}" in w
    gr = re.search(r"\| GR \| \d+ \| (\d+) \|", rep.split("## Overlap", 1)[1])[1]
    assert f"{gr} of canary's in" in w
    total = re.search(
        r"\| \*\*Total\*\* \| \*\*\d+\*\* \| \*\*([\d.]+)\*\* \| \*\*([\d.]+)\*\* \| \*\*([\d.]+)\*\*",
        rep,
    )
    assert f"canary {total[1]} s, Semgrep {total[2]} s" in w
    assert f"and {total[3]} s (classic)" in w
    uip = re.search(r"findings: (\d+)\.", rep)[1]
    assert f"fire {uip} times on these repositories" in w


def test_second_pass_agreement_and_total_findings():
    out = subprocess.run(
        [
            sys.executable,
            str(ROOT / "bench" / "review_labels.py"),
            "--agreement",
            str(ROOT / "bench" / "results" / "second_pass.csv"),
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    rows = re.findall(r"^\| (CANARY-[A-Z0-9-]+) \| (\d+) \| (\d+) \|", out, re.M)
    compared = sum(int(r[1]) for r in rows)
    agree = sum(int(r[2]) for r in rows)
    n_dis = re.search(r"(\d+) disagreement", out)[1]
    w = _text(WRITEUP)
    assert f"agreed on {agree} of {compared}, with all {n_dis}\ndisagreements on `GR-001`" in w
    import json

    summary = json.loads(_text(ROOT / "bench" / "results" / "summary.json"))
    assert f"0.2.0 produces **{sum(r['total'] for r in summary)}**" in w
