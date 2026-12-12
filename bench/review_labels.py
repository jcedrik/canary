#!/usr/bin/env python3
"""Confirm (or correct) the benchmark labels by hand.

bench/results/labels.csv holds one row per finding. Rows whose note ends with
``[first-pass label, assistant-reviewed, to confirm]`` were labelled with
assistant help and still need a human decision. This tool walks those rows,
shows each finding in its source context, and records the maintainer's call:

    t  true positive        f  false positive
    s  skip for now         q  save and quit

A decision replaces the first-pass marker with ``[confirmed by maintainer]``
(same label) or ``[corrected by maintainer, was TP]`` / ``[..., was FP]``.
The CSV is saved after every answer, so quitting never loses work.

Usage:
    python bench/review_labels.py --work DIR            # interactive review
    python bench/review_labels.py --work DIR --export review.md
    python bench/review_labels.py --stats

DIR holds the checkouts at the commits listed in bench/snapshots.txt
(``DIR/<owner>/<name>``). Only a person should run the interactive mode:
an assistant marking its own labels as confirmed defeats the purpose.
"""

from __future__ import annotations

import argparse
import csv
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
LABELS = HERE / "results" / "labels.csv"
FIRST_PASS = "[first-pass label, assistant-reviewed, to confirm]"
CONFIRMED = "[confirmed by maintainer]"


def status(row: dict) -> str:
    note = row.get("note") or ""
    label = (row.get("label") or "").strip().upper()
    if "by maintainer" in note:
        return "confirmed"
    if FIRST_PASS in note:
        return "first-pass"
    if label in {"TP", "FP"}:
        return "labelled"
    return "unreviewed"


def load(path: Path) -> tuple[list[str], list[dict]]:
    with path.open(newline="") as fh:
        reader = csv.DictReader(fh)
        return list(reader.fieldnames or []), list(reader)


def save(path: Path, fields: list[str], rows: list[dict]) -> None:
    tmp = path.with_suffix(".csv.tmp")
    with tmp.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    tmp.replace(path)


def snapshots(path: Path) -> dict[str, str]:
    out = {}
    if path.exists():
        for line in path.read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                slug, sha = line.split()[:2]
                out[slug] = sha
    return out


def check_commits(work: Path, snaps: dict[str, str]) -> None:
    for slug, sha in snaps.items():
        repo = work / slug
        if not repo.exists():
            print(f"warning: {repo} missing, its rows will show no context", file=sys.stderr)
            continue
        head = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True
        ).stdout.strip()
        if head and head != sha:
            print(f"warning: {slug} is at {head[:12]}, labels refer to {sha[:12]}", file=sys.stderr)


def context(work: Path, row: dict, radius: int = 6) -> str:
    path = work / row["repo"] / row["file"]
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return f"(source not found: {path})"
    n = int(row["line"])
    lo, hi = max(1, n - radius), min(len(lines), n + radius * 2)
    return "\n".join(f"{'>' if i == n else ' '} {i:5d}  {lines[i - 1]}" for i in range(lo, hi + 1))


def decide(row: dict, answer: str) -> None:
    old = (row.get("label") or "").strip().upper()
    new = "TP" if answer == "t" else "FP"
    note = (row.get("note") or "").replace(FIRST_PASS, "").strip()
    marker = CONFIRMED if new == old else f"[corrected by maintainer, was {old or 'blank'}]"
    row["label"] = new
    row["note"] = f"{note} {marker}".strip()


def print_stats(rows: list[dict]) -> None:
    by = Counter((r["rule_id"], status(r)) for r in rows)
    rules = sorted({r["rule_id"] for r in rows})
    kinds = ["confirmed", "first-pass", "labelled", "unreviewed"]
    print("| Rule | " + " | ".join(kinds) + " |")
    print("|---|" + "---:|" * len(kinds))
    for k in rules:
        print(f"| {k} | " + " | ".join(str(by[(k, s)]) for s in kinds) + " |")
    tot = Counter(status(r) for r in rows)
    print("| **All** | " + " | ".join(f"**{tot[s]}**" for s in kinds) + " |")


def agreement(rows: list[dict], second: Path) -> None:
    """Compare first-pass labels with an independent blind pass, per rule."""
    with second.open(newline="") as fh:
        other = {(r["repo"], r["rule_id"], r["file"], r["line"]): r for r in csv.DictReader(fh)}
    pairs: dict[str, list[tuple[str, str]]] = {}
    disagree = []
    for r in rows:
        o = other.get((r["repo"], r["rule_id"], r["file"], r["line"]))
        a = (r.get("label") or "").strip().upper()
        if not o or a not in {"TP", "FP"}:
            continue
        pairs.setdefault(r["rule_id"], []).append((a, o["label"]))
        if a != o["label"]:
            disagree.append((r, o))
    print("| Rule | Compared | Agree | Cohen's kappa |")
    print("|---|---:|---:|---:|")
    for rule, v in sorted(pairs.items()):
        n = len(v)
        po = sum(x == y for x, y in v) / n
        p1 = sum(x == "TP" for x, _ in v) / n
        p2 = sum(y == "TP" for _, y in v) / n
        pe = p1 * p2 + (1 - p1) * (1 - p2)
        kappa = f"{(po - pe) / (1 - pe):.2f}" if pe < 1 else "n/a"
        print(f"| {rule} | {n} | {sum(x == y for x, y in v)} | {kappa} |")
    print(f"\n{len(disagree)} disagreement(s), review these first:")
    for r, o in disagree:
        print(
            f"  {r['rule_id']} {r['repo']}:{r['file']}:{r['line']}  first {r['label']}, blind {o['label']}"
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", help="dir with <owner>/<name> checkouts")
    ap.add_argument("--labels", default=str(LABELS))
    ap.add_argument("--snapshots", default=str(HERE / "snapshots.txt"))
    ap.add_argument("--rule", help="only review this rule id")
    ap.add_argument("--export", help="write a read-only Markdown review packet instead")
    ap.add_argument("--stats", action="store_true", help="print review status per rule")
    ap.add_argument(
        "--agreement",
        metavar="CSV",
        help="compare labels with a blind second pass (e.g. bench/results/second_pass.csv)",
    )
    args = ap.parse_args()

    path = Path(args.labels)
    fields, rows = load(path)
    if args.stats:
        print_stats(rows)
        return 0
    if args.agreement:
        agreement(rows, Path(args.agreement))
        return 0
    if not args.work:
        ap.error("--work is required unless --stats is given")
    work = Path(args.work)
    check_commits(work, snapshots(Path(args.snapshots)))

    todo = [
        r
        for r in rows
        if status(r) == "first-pass" and (not args.rule or r["rule_id"] == args.rule)
    ]

    if args.export:
        out = ["# Labels to confirm", ""]
        for i, r in enumerate(todo, 1):
            out += [
                f"## {i}. {r['rule_id']}  {r['repo']}:{r['file']}:{r['line']}",
                "",
                f"First-pass label: **{r['label']}**. Note: {r['note'].replace(FIRST_PASS, '').strip()}",
                "",
                "```",
                context(work, r),
                "```",
                "",
            ]
        Path(args.export).write_text("\n".join(out) + "\n", encoding="utf-8")
        print(f"wrote {args.export} ({len(todo)} rows)")
        return 0

    print(f"{len(todo)} first-pass row(s) to confirm. t=TP f=FP s=skip q=quit\n")
    for i, r in enumerate(todo, 1):
        print("=" * 78)
        print(f"[{i}/{len(todo)}] {r['rule_id']}  {r['repo']}  {r['file']}:{r['line']}")
        print(f"first-pass: {r['label']}  {r['note'].replace(FIRST_PASS, '').strip()}")
        print("-" * 78)
        print(context(work, r))
        while True:
            try:
                ans = input("TP / FP? [t/f/s/q] ").strip().lower()
            except EOFError:
                ans = "q"
            if ans in {"t", "f", "s", "q"}:
                break
        if ans == "q":
            break
        if ans == "s":
            continue
        decide(r, ans)
        save(path, fields, rows)
    print()
    print_stats(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
