"""docs/WRITEUP.md quotes figures produced elsewhere in the repo; keep them equal.

Every figure is compared with the output of the command or file that produced
it (bench/RESULTS.md, bench/SEMGREP.md, bench/results/*, the evasion suite,
bench/recall.py, bench/review_labels.py). Only the 0.1.0 figures (2,230 and
834) are not checked here: they need the 0.1.0 commit and the benchmark
checkouts, so the document lists their command (bench/v01_scope.py).

Whitespace is normalised, so re-wrapping a paragraph does not break a check.
bench/ is not in the sdist, so the module skips there.
"""

import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "bench"
if not (BENCH / "recall.py").exists():
    pytest.skip("bench/ is not part of this distribution", allow_module_level=True)

sys.path.insert(0, str(ROOT / "tests"))
import test_evasion as ev  # noqa: E402

WRITEUP = ROOT / "docs" / "WRITEUP.md"


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


@pytest.fixture(scope="module")
def w() -> str:
    assert WRITEUP.exists(), "docs/WRITEUP.md is missing"
    return _flat(WRITEUP.read_text(encoding="utf-8"))


def _run(*args: str) -> str:
    return subprocess.run(
        [sys.executable, *args], capture_output=True, text=True, check=True, cwd=ROOT
    ).stdout


def test_precision_table_matches_results(w):
    results = (BENCH / "RESULTS.md").read_text(encoding="utf-8")
    labels = {
        "CANARY-PI-001": "prompt injection",
        "CANARY-PI-002": "prompt injection (JS/TS)",
        "CANARY-PII-001": "PII in logs",
        "CANARY-SEC-005": "generic secret",
        "CANARY-GR-001": "missing output check",
    }
    for rule, label in labels.items():
        row = re.search(rf"\| {rule} \| (\d+) \| (\d+) \| \d+ \| (\d+%) \|", results)
        assert f"| `{rule}` {label} | {row[1]} | {row[2]} | {row[3]} |" in w
    total = re.search(
        r"\| \*\*All\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \| \*\*\d+\*\* \| \*\*(\d+%)\*\*",
        results,
    )
    assert f"| All reviewed rules | {total[1]} | {total[2]} | {total[3]} |" in w
    gr = re.search(r"\| CANARY-GR-001 \| (\d+) \|.*\| (\d+) \|\n", results)
    reviewed, unreviewed = int(gr[1]), int(gr[2])
    assert (
        f"`GR-001` produced {reviewed + unreviewed} findings; {reviewed} of them were "
        f"reviewed and {unreviewed} were not" in w
    )


def test_label_status_and_second_pass(w):
    stats = _run("bench/review_labels.py", "--stats")
    allrow = re.search(r"\| \*\*All\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\*", stats)
    confirmed, first_pass, labelled = (int(x) for x in allrow.groups())
    assert f"**{confirmed} of {confirmed + first_pass + labelled} are confirmed by the" in w

    out = _run("bench/review_labels.py", "--agreement", "bench/results/second_pass.csv")
    rows = re.findall(r"^\| (CANARY-[A-Z0-9-]+) \| (\d+) \| (\d+) \| ([^|]+) \|", out, re.M)
    compared = sum(int(r[1]) for r in rows)
    agree = sum(int(r[2]) for r in rows)
    off = [r for r in rows if int(r[1]) != int(r[2])]
    assert [r[0] for r in off] == ["CANARY-GR-001"], "disagreements are no longer only on GR-001"
    kappa = off[0][3].strip()
    assert (
        f"agreed on {agree} of {compared}; all {compared - agree} disagreements are on `GR-001`"
        in w
    )
    assert f"Cohen's kappa is {kappa}" in w


def test_evasion_counts_match_suite(w):
    areas = Counter(case_id.split("-")[0] for case_id, *_ in ev.BYPASSES)
    assert f"**{len(ev.BYPASSES)} known bypasses**" in w
    assert f"next to {len(ev.CAUGHT)} textbook forms" in w
    assert f"{len(ev.BYPASSES) - areas['scope']} are rewrites of a real issue" in w
    assert f"{areas['scope']} are files the scanner does not read" in w
    assert f"({len(ev.CAUGHT) + len(ev.BYPASSES)} cases, not real code)" in w


def test_recall_figures_match_script(w):
    out = _run("bench/recall.py")
    assert "not measurable with confirmed labels" in out
    assert "**recall is not measurable with confirmed labels**" in w
    for fig in re.findall(r"\b(\d+ / \d+ = \d+%)", out):
        assert fig in w
    m = re.search(r"found (\d+) TP; missed (\d+) TP among (\d+) candidate prompts", out)
    assert f"canary's own findings hold {m[1]} true positives" in w
    assert f"a separate list of {m[3]} candidate prompts" in w
    assert f"holds {m[2]} more" in w


def test_total_findings_match_summary(w):
    summary = json.loads((BENCH / "results" / "summary.json").read_text())
    assert f"0.2.0 produces **{sum(r['total'] for r in summary)}**" in w
    assert f"Each change to a detector is judged on {_words(len(summary))} public" in w


def _words(n: int) -> str:
    return {10: "ten"}.get(n, str(n))


def test_semgrep_figures_match_report(w):
    rep = (BENCH / "SEMGREP.md").read_text(encoding="utf-8")
    meta = json.loads((BENCH / "results" / "semgrep" / "comparison.json").read_text())
    fam_block = rep.split("## Findings per family", 1)[1].split("## Overlap", 1)[0]
    fam = {
        line.split("|")[1].strip(): [int(c) for c in line.split("|")[2:5]]
        for line in fam_block.splitlines()
        if line.startswith("| ") and not line.startswith(("| Family", "| **"))
    }
    overlap = rep.split("## Overlap", 1)[1].split("## Rules", 1)[0]
    gr_overlap = re.search(r"\| GR \| \d+ \| (\d+) \|", overlap)[1]
    fired = re.findall(r"\| Semgrep `llm` \| GR \| `([^`]+)` \| (\d+) \|", rep)
    refusal = sum(int(n) for rule, n in fired if "refusal" in rule)
    total = re.search(
        r"\| \*\*Total\*\* \| \*\*(\d+)\*\* \| \*\*([\d.]+)\*\* \| \*\*([\d.]+)\*\* \| \*\*([\d.]+)\*\*",
        rep,
    )
    files_llm = sum(e["semgrep_llm_files_scanned"] for e in meta["repos"])
    uip = re.search(r"`\*-user-input-in-system-prompt` findings: (\d+)\.", rep)[1]

    assert f"Semgrep {meta['semgrep_version']} gives" in w
    assert f"reads {files_llm:,} of the {int(total[1]):,}" in w
    assert f"canary {fam['PI'][0]} findings, Semgrep {fam['PI'][1] + fam['PI'][2]}" in w
    assert f"fire {uip} times on these repositories" in w
    assert f"canary {fam['GR'][0]} (output used without validation), Semgrep {fam['GR'][1]}" in w
    assert f"{gr_overlap} of canary's in the same place" in w
    assert f"{refusal} are refusal checks on the output" in w
    assert f"canary {fam['EA'][0]} (it only looks inside agent tools)" in w
    assert f"Semgrep classic {fam['EA'][2]}" in w
    assert f"its LLM pack adds {fam['EA'][1]}" in w
    assert f"canary {fam['SEC'][0]} and {fam['PII'][0]}, Semgrep" in w
    assert f"Semgrep {fam['SEC'][1] + fam['SEC'][2]} and {fam['PII'][1] + fam['PII'][2]}" in w
    assert f"canary {total[2]} s, Semgrep {total[3]} s" in w
    assert f"{total[4]} s (classic, {meta['rule_files']['classic']} rule files)" in w
    assert f"(LLM pack, {meta['rule_files']['llm']} rule files)" in w
    assert f"`--jobs {meta['semgrep_jobs']}`" in w
