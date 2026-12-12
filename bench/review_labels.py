#!/usr/bin/env python3
"""Confirm (or correct) the benchmark labels by hand.

bench/results/labels.csv holds one row per finding. Rows whose note ends with
``[first-pass label, assistant-reviewed, to confirm]`` were labelled with
assistant help and still need a human decision. This tool walks those rows,
shows each finding in its source context, and records the maintainer's call:

    t  true positive        f  false positive
    s  skip for now         q  save and quit

A decision replaces the first-pass marker with
``[confirmed by maintainer <name>, <date>]`` (same label) or
``[corrected by maintainer <name>, <date>, was TP]`` (label changed), where
<name> is ``git config user.name``. The CSV is saved after every answer.

Usage:
    python bench/review_labels.py --work DIR            # interactive review
    python bench/review_labels.py --work DIR --export review.md
    python bench/review_labels.py --stats
    python bench/review_labels.py --agreement bench/results/second_pass.csv

DIR holds the checkouts at the commits listed in bench/snapshots.txt
(``DIR/<owner>/<name>``, each its own git repository). A row is only shown
for a decision when its repository is at the snapshot commit and the flagged
line matches the snippet recorded at scan time; anything else is refused,
so a label can never be confirmed against the wrong code.

The interactive mode needs a terminal. That keeps scripted (or assistant)
input from producing a "confirmed by maintainer" marker by accident; it is a
guard, not an authentication.

bench/results/second_pass.csv is an independent second pass, made without the
first-pass labels (see bench/results/second_pass.md). It is a triage aid: rows
where the two passes disagree deserve the first look. It never counts as a
confirmation.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
LABELS = HERE / "results" / "labels.csv"
FIRST_PASS = "[first-pass label, assistant-reviewed, to confirm]"
BY_MAINTAINER = "by maintainer"
VALID = {"TP", "FP"}
RADIUS = 8


def norm(label: str | None) -> str:
    return (label or "").strip().upper()


def status(row: dict) -> str:
    note = row.get("note") or ""
    label = norm(row.get("label"))
    if BY_MAINTAINER in note and label in VALID:
        return "confirmed"
    if FIRST_PASS in note:
        return "first-pass"
    if label in VALID:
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


def _git(*args: str) -> str:
    try:
        proc = subprocess.run(["git", *args], capture_output=True, text=True)
    except FileNotFoundError:
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def verified_repos(work: Path, snaps: dict[str, str]) -> dict[str, str]:
    """slug -> problem ('' when the checkout is its own repo at the snapshot).

    The toplevel check matters: `git -C dir` climbs to a parent repository
    when `dir` has no .git of its own (bench/run_benchmark.py deletes .git),
    and would then report the parent's HEAD.
    """
    problems = {}
    for slug, sha in snaps.items():
        repo = (work / slug).resolve()
        if not repo.is_dir():
            problems[slug] = f"{repo} is missing"
            continue
        top = _git("-C", str(repo), "rev-parse", "--show-toplevel")
        if not top or Path(top).resolve() != repo:
            problems[slug] = f"{repo} is not its own git checkout"
            continue
        head = _git("-C", str(repo), "rev-parse", "HEAD")
        problems[slug] = "" if head == sha else f"{slug} is at {head[:12]}, snapshot is {sha[:12]}"
    return problems


def source_lines(work: Path, row: dict) -> list[str] | None:
    """Lines of the flagged file, or None if it is missing or escapes the repo."""
    root = (work / row["repo"]).resolve()
    path = (root / row["file"]).resolve()
    try:
        path.relative_to(root)
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except (ValueError, OSError):
        return None


def snippet_matches(lines: list[str], row: dict) -> bool:
    """The flagged line still holds the snippet recorded at scan time.

    Secret snippets are redacted (`****`), so only the part before the mask
    is compared for them.
    """
    n = int(row["line"])
    if not 0 < n <= len(lines):
        return False
    want = (row.get("snippet") or "").strip()
    if "*" in want:
        want = want.split("*", 1)[0]
    return lines[n - 1].strip().startswith(want[:60].rstrip())


def problem(work: Path, row: dict, repos: dict[str, str]) -> str:
    """Why a row cannot be shown for a decision ('' when it can)."""
    if repos.get(row["repo"]) is None:
        return f"{row['repo']} is not in snapshots.txt"
    if repos[row["repo"]]:
        return repos[row["repo"]]
    lines = source_lines(work, row)
    if lines is None:
        return f"source not found: {row['repo']}/{row['file']}"
    if not snippet_matches(lines, row):
        return f"line {row['line']} no longer matches the recorded snippet"
    return ""


def context(lines: list[str], line: int, radius: int = RADIUS) -> str:
    lo, hi = max(1, line - radius), min(len(lines), line + radius)
    return "\n".join(
        f"{'>' if i == line else ' '} {i:5d}  {lines[i - 1]}" for i in range(lo, hi + 1)
    )


def reviewer() -> str:
    return _git("config", "user.name") or "unknown"


def decide(row: dict, answer: str, who: str, today: str) -> None:
    old = norm(row.get("label"))
    new = "TP" if answer == "t" else "FP"
    first_note = (row.get("note") or "").replace(FIRST_PASS, "").strip()
    if new == old:
        marker = f"[confirmed by maintainer {who}, {today}]"
        note = f"{first_note} {marker}"
    else:
        marker = f"[corrected by maintainer {who}, {today}, was {old or 'blank'}]"
        # The first-pass reason argued for the old label: keep it, but say so.
        note = f"{marker} first-pass note: {first_note}" if first_note else marker
    row["label"] = new
    row["note"] = note.strip()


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


MIN_KAPPA_N = 10


def agreement(rows: list[dict], second: Path) -> None:
    """Compare the labels in labels.csv with a second pass, per rule.

    Kappa is only printed for rules with at least MIN_KAPPA_N compared rows;
    below that it means nothing.
    """
    with second.open(newline="") as fh:
        other = {(r["repo"], r["rule_id"], r["file"], r["line"]): r for r in csv.DictReader(fh)}
    pairs: dict[str, list[tuple[str, str]]] = {}
    disagree = []
    matched = set()
    for r in rows:
        key = (r["repo"], r["rule_id"], r["file"], r["line"])
        o = other.get(key)
        a, b = norm(r.get("label")), norm(o.get("label")) if o else ""
        if not o or a not in VALID or b not in VALID:
            continue
        matched.add(key)
        pairs.setdefault(r["rule_id"], []).append((a, b))
        if a != b:
            disagree.append((r, b))
    print("| Rule | Compared | Agree | Cohen's kappa |")
    print("|---|---:|---:|---:|")
    for rule, v in sorted(pairs.items()):
        n = len(v)
        agree = sum(x == y for x, y in v)
        p1 = sum(x == "TP" for x, _ in v) / n
        p2 = sum(y == "TP" for _, y in v) / n
        pe = p1 * p2 + (1 - p1) * (1 - p2)
        if n < MIN_KAPPA_N or pe >= 1:
            kappa = "n/a"
        else:
            kappa = f"{(agree / n - pe) / (1 - pe):.2f}"
        print(f"| {rule} | {n} | {agree} | {kappa} |")
    unmatched = len(other) - len(matched)
    if unmatched:
        print(f"\n{unmatched} second-pass row(s) had no labelled counterpart and were skipped.")
    print(f"\n{len(disagree)} disagreement(s), review these first:")
    for r, b in disagree:
        print(
            f"  {r['rule_id']} {r['repo']}:{r['file']}:{r['line']}  "
            f"labels.csv {norm(r['label'])} ({status(r)}), second pass {b}"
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
        help="compare labels with a second pass (e.g. bench/results/second_pass.csv)",
    )
    args = ap.parse_args()

    path = Path(args.labels)
    fields, rows = load(path)
    if args.stats or args.agreement:
        if args.stats:
            print_stats(rows)
        if args.agreement:
            if args.stats:
                print()
            agreement(rows, Path(args.agreement))
        return 0
    if not args.work:
        ap.error("--work is required unless --stats or --agreement is given")
    if args.rule and args.rule not in {r["rule_id"] for r in rows}:
        ap.error(f"unknown rule id {args.rule!r}")
    if not args.export and not sys.stdin.isatty():
        print(
            "error: the interactive review needs a terminal (stdin is not a tty)", file=sys.stderr
        )
        return 2

    work = Path(args.work)
    repos = verified_repos(work, snapshots(Path(args.snapshots)))
    todo = [
        r
        for r in rows
        if status(r) == "first-pass" and (not args.rule or r["rule_id"] == args.rule)
    ]
    ready, refused = [], []
    for r in todo:
        why = problem(work, r, repos)
        (refused if why else ready).append((r, why))
    for r, why in refused:
        print(f"refused {r['rule_id']} {r['repo']}:{r['file']}:{r['line']}: {why}", file=sys.stderr)

    if args.export:
        out = ["# Labels to confirm", ""]
        for i, (r, _) in enumerate(ready, 1):
            lines = source_lines(work, r) or []
            out += [
                f"## {i}. {r['rule_id']}  {r['repo']}:{r['file']}:{r['line']}",
                "",
                f"First-pass label: **{r['label']}**. "
                f"Note: {r['note'].replace(FIRST_PASS, '').strip()}",
                "",
                "```",
                context(lines, int(r["line"])),
                "```",
                "",
            ]
        Path(args.export).write_text("\n".join(out) + "\n", encoding="utf-8")
        print(f"wrote {args.export} ({len(ready)} rows, {len(refused)} refused)")
        return 1 if refused else 0

    who, today = reviewer(), datetime.date.today().isoformat()
    print(
        f"{len(ready)} first-pass row(s) to confirm as {who!r} "
        f"({len(refused)} refused). t=TP f=FP s=skip q=quit\n"
    )
    for i, (r, _) in enumerate(ready, 1):
        print("=" * 78)
        print(f"[{i}/{len(ready)}] {r['rule_id']}  {r['repo']}  {r['file']}:{r['line']}")
        print(f"first-pass: {r['label']}  {r['note'].replace(FIRST_PASS, '').strip()}")
        print("-" * 78)
        print(context(source_lines(work, r) or [], int(r["line"])))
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
        decide(r, ans, who, today)
        save(path, fields, rows)
    print()
    print_stats(rows)
    return 1 if refused else 0


if __name__ == "__main__":
    raise SystemExit(main())
