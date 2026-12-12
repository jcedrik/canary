#!/usr/bin/env python3
"""Recall of canary, at three levels of evidence.

1. Confirmed labels (the headline). Recall needs real issues canary missed.
   It is computed only from rows a person confirmed with
   bench/review_labels.py; with none confirmed it is "not measurable".
2. Synthetic evasion suite. tests/test_evasion.py holds real issues written
   to slip past canary (plus textbook forms it still catches). Caught over
   total there is a property of that hand-written suite, not of real code.
3. Unconfirmed labels, CANARY-PI-001 only. Numerator: canary's PI-001
   findings labelled TP in bench/results/labels.csv (first-pass). Misses:
   the prompt constructions listed by bench/recall_candidates.py that PI-001
   does not flag, labelled TP in bench/results/recall_candidates.csv. Every
   label here comes from an assistant and is unconfirmed, and the candidate
   net is itself a heuristic, so this is recall against that net.

Usage:
    python bench/recall.py
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
RES = HERE / "results"
BY_MAINTAINER = "by maintainer"


def _rows(path: Path) -> list[dict]:
    with path.open(newline="") as fh:
        return list(csv.DictReader(fh))


def _label(row: dict) -> str:
    return (row.get("label") or "").strip().upper()


def _confirmed(row: dict) -> bool:
    return BY_MAINTAINER in (row.get("note") or "") and _label(row) in {"TP", "FP"}


def suite() -> tuple[int, int]:
    """(caught, total) over the CAUGHT + BYPASSES cases of the evasion suite."""
    import tempfile

    sys.path.insert(0, str(ROOT / "tests"))
    sys.path.insert(0, str(ROOT))
    import test_evasion as t

    caught = 0
    cases = t.CAUGHT + t.BYPASSES
    for _, rule, rel, code in cases:
        with tempfile.TemporaryDirectory() as d:
            if rule in t._scan(Path(d), rel, code):
                caught += 1
    return caught, len(cases)


def main() -> int:
    labels = _rows(RES / "labels.csv")
    cands = _rows(RES / "recall_candidates.csv")
    pi = [r for r in labels if r["rule_id"] == "CANARY-PI-001"]

    print("1. Recall with confirmed labels")
    found = sum(1 for r in pi if _confirmed(r) and _label(r) == "TP")
    missed = sum(1 for r in cands if _confirmed(r) and _label(r) == "TP")
    if found + missed == 0:
        print("   not measurable with confirmed labels")
        print(
            f"   (confirmed rows: {sum(map(_confirmed, labels))} of {len(labels)} findings, "
            f"{sum(map(_confirmed, cands))} of {len(cands)} candidate misses)"
        )
    else:
        print(f"   CANARY-PI-001: {found} / {found + missed} = {found / (found + missed):.0%}")

    c, n = suite()
    print("2. Recall on the synthetic evasion suite (tests/test_evasion.py, not real code)")
    print(f"   {c} / {n} = {c / n:.0%}")

    tp_found = sum(1 for r in pi if _label(r) == "TP")
    tp_missed = sum(1 for r in cands if _label(r) == "TP")
    unlabelled = sum(1 for r in cands if _label(r) not in {"TP", "FP"})
    print("3. Recall with unconfirmed assistant labels, CANARY-PI-001 only")
    print(
        f"   {tp_found} / {tp_found + tp_missed} = {tp_found / (tp_found + tp_missed):.0%}"
        f"  (found {tp_found} TP; missed {tp_missed} TP among {len(cands)} candidates; "
        f"{unlabelled} candidate(s) unlabelled)"
    )
    # Sensitivity: canary's own fix advice is to pass untrusted text as a
    # separate chat message, so a value inside a message's "content" is a
    # judgement call. Same figure without those candidates:
    tp_missed_nc = sum(1 for r in cands if _label(r) == "TP" and r["target"] != '"content":')
    print(
        f'   without chat-message "content" candidates: {tp_found} / '
        f"{tp_found + tp_missed_nc} = {tp_found / (tp_found + tp_missed_nc):.0%}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
