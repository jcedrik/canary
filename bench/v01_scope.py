#!/usr/bin/env python3
"""How many 0.1.0 findings sit in files that 0.2.0 no longer reads by default.

0.1.0 scanned everything; 0.2.0 skips test directories, fixtures, docs and
test files unless --include-tests. This runs a 0.1.0 checkout of canary on
the pinned benchmark checkouts and splits its findings by whether 0.2.0's
default file selection (canary/scanner.py of this checkout) still reads the
file. It says how much of the 2,230 -> 222 drop is a change of scope; it says
nothing about precision, which 0.1.0 never measured.

Usage:
    git worktree add --detach ../canary-v01 f68fd34    # version = "0.1.0"
    python bench/v01_scope.py --v01 ../canary-v01 --work DIR

Nothing in the scanned repositories is executed.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from canary import scanner as sc  # noqa: E402  (0.2.0 file-selection rules)


def skipped_by_default(root: str, file_path: str) -> bool:
    rel = os.path.relpath(file_path, root)
    parts = rel.split(os.sep)[:-1]
    in_skipped_dir = any(p in sc._TEST_DIRS or p in sc._SKIP_DIRS for p in parts)
    return in_skipped_dir or bool(sc._TEST_FILE.search(file_path))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--v01", required=True, help="checkout of canary at version 0.1.0")
    ap.add_argument("--work", required=True, help="dir with <owner>/<name> checkouts")
    ap.add_argument("--snapshots", default=str(HERE / "snapshots.txt"))
    args = ap.parse_args()

    v01 = Path(args.v01).resolve()
    version = (v01 / "pyproject.toml").read_text()
    if 'version = "0.1.0"' not in version:
        raise SystemExit(f"{v01} is not canary 0.1.0")
    skipped = kept = 0
    for line in Path(args.snapshots).read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        slug = line.split()[0]
        root = str((Path(args.work) / slug).resolve())
        proc = subprocess.run(
            [sys.executable, "-m", "canary.cli", root, "--format", "json", "--fail-on", "critical"],
            capture_output=True,
            text=True,
            cwd=v01,  # so `-m canary` imports the 0.1.0 code
        )
        findings = json.loads(proc.stdout)["findings"]
        s = sum(skipped_by_default(root, f["file_path"]) for f in findings)
        skipped += s
        kept += len(findings) - s
        print(f"{slug}: {len(findings)} findings, {s} in files 0.2.0 skips by default")
    print(
        f"0.1.0 findings: {skipped + kept}; in files 0.2.0 skips by default: {skipped}; "
        f"in files 0.2.0 still reads: {kept}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
