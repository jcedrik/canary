#!/usr/bin/env python3
"""Compare canary with Semgrep on the benchmark repositories.

Both tools scan the *same files*: the ones canary's own walker selects (tests,
fixtures, docs and vendored code skipped, same extensions). Semgrep is given
that list explicitly, so neither tool gets credit or blame for files the other
never saw.

Two Semgrep rule sets are run, both from a local checkout of
https://github.com/semgrep/semgrep-rules (the registry is not used, so the run
is reproducible and needs no account):

  * ``llm``     ai/ai-best-practices: Semgrep's own LLM / agent rules, the
                head-to-head comparison with canary.
  * ``classic`` python/ + generic/secrets/: what a classic SAST setup sees.

Each finding is put in a family so the tools can be compared:

  PI   prompt injection           EA   excessive agency / code or command exec
  SEC  hardcoded secret           GR   output guardrail / moderation missing
  PII  sensitive data in logs     OTHER anything else (best practice, crypto, ...)

Overlap: a canary finding and a Semgrep finding agree when they are in the
same family, the same file, and at most ``--line-window`` lines apart.

Usage:
    python bench/semgrep_compare.py --work DIR --rules SEMGREP_RULES_DIR

DIR holds one checkout per repository at ``DIR/<owner>/<name>``, at the
commits listed in bench/snapshots.txt. Writes bench/results/semgrep/.
Nothing in the scanned repositories is executed.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

from canary import scanner as _sc  # noqa: E402

CANARY_FAMILY = {
    "CANARY-PI-001": "PI",
    "CANARY-PI-002": "PI",
    "CANARY-EA-001": "EA",
    "CANARY-EA-002": "EA",
    "CANARY-SEC-001": "SEC",
    "CANARY-SEC-002": "SEC",
    "CANARY-SEC-003": "SEC",
    "CANARY-SEC-004": "SEC",
    "CANARY-SEC-005": "SEC",
    "CANARY-PII-001": "PII",
    "CANARY-GR-001": "GR",
}

# Semgrep rule id (last dotted component) -> family. Order matters: first
# match wins.
_SEMGREP_FAMILY = [
    (re.compile(r"user-input-in-system-prompt|prompt-injection|tool-poisoning"), "PI"),
    (
        re.compile(
            r"output-to-exec|command-injection|dangerous-exec|ssrf|subprocess|"
            r"os-system|eval|exec-|exec$|shell|code-injection|sqli|sql-injection|"
            r"formatted-sql|pickle|yaml-load|path-traversal|tainted"
        ),
        "EA",
    ),
    (
        re.compile(r"hardcoded-api-key|api-key-in-source|config-secret|^detected-|secret|password"),
        "SEC",
    ),
    (re.compile(r"credential-in-response|logging|log-"), "PII"),
    (
        re.compile(r"moderation|refusal-check|unsanitized-return|safety|safe-prompt|guardrail"),
        "GR",
    ),
]


def semgrep_family(rule_id: str, cwe: str) -> str:
    short = rule_id.rsplit(".", 1)[-1]
    for pat, fam in _SEMGREP_FAMILY:
        if pat.search(short):
            return fam
    if re.search(r"CWE-(78|94|95|89|22|918)\b", cwe or ""):
        return "EA"
    if re.search(r"CWE-798\b", cwe or ""):
        return "SEC"
    if re.search(r"CWE-532\b", cwe or ""):
        return "PII"
    return "OTHER"


def canary_files(root: Path) -> list[str]:
    """The exact file list canary scans by default (no --include-tests)."""
    out = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _sc._SKIP_DIRS and d not in _sc._TEST_DIRS]
        for name in files:
            fpath = os.path.join(dirpath, name)
            if _sc._TEST_FILE.search(fpath):
                continue
            ext = os.path.splitext(fpath)[1].lower()
            if ext not in _sc._SCANNABLE_EXT and not fpath.endswith(".env"):
                continue
            try:
                if os.path.getsize(fpath) > _sc._MAX_BYTES:
                    continue
            except OSError:
                continue
            out.append(fpath)
    return sorted(out)


def rule_files(rules: Path, subdirs: list[str]) -> list[Path]:
    """Rule YAML files only: semgrep-rules keeps test targets next to rules."""
    found = []
    for sub in subdirs:
        for p in sorted((rules / sub).rglob("*.yaml")):
            if p.name.endswith(".test.yaml"):
                continue
            try:
                head = p.read_text(encoding="utf-8", errors="ignore").lstrip()
            except OSError:
                continue
            if head.startswith("rules:"):
                found.append(p)
    return found


def git_head(path: Path) -> str:
    try:
        return subprocess.run(
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return ""


def run_canary(path: Path) -> tuple[list[dict], float, int]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-m", "canary.cli", str(path), "--format", "json", "--fail-on", "critical"],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    dt = time.perf_counter() - t0
    rep = json.loads(proc.stdout)
    return rep["findings"], dt, rep["files_scanned"]


def run_semgrep(config_dir: Path, files: list[str], jobs: int) -> tuple[dict, float]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as out:
        out_path = out.name
    cmd = [
        "semgrep",
        "scan",
        "--config",
        str(config_dir),
        "--json",
        "--output",
        out_path,
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--timeout",
        "30",
        "--jobs",
        str(jobs),
        "--quiet",
        *files,
    ]
    env = dict(os.environ, SEMGREP_ENABLE_VERSION_CHECK="0", SEMGREP_SEND_METRICS="off")
    t0 = time.perf_counter()
    subprocess.run(cmd, capture_output=True, text=True, env=env)
    dt = time.perf_counter() - t0
    data = json.loads(Path(out_path).read_text() or "{}")
    os.unlink(out_path)
    return data, dt


def stage_rules(files: list[Path], dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for i, f in enumerate(files):
        (dest / f"{i:04d}_{f.name}").write_text(f.read_text(encoding="utf-8"), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True, help="dir with <owner>/<name> checkouts")
    ap.add_argument("--rules", required=True, help="checkout of semgrep/semgrep-rules")
    ap.add_argument("--snapshots", default=str(HERE / "snapshots.txt"))
    ap.add_argument("--out", default=str(HERE / "results" / "semgrep"))
    ap.add_argument("--line-window", type=int, default=3)
    ap.add_argument("--jobs", type=int, default=4)
    args = ap.parse_args()

    work, rules, out = Path(args.work), Path(args.rules), Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    snapshots = [
        line.split()
        for line in Path(args.snapshots).read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]

    rulesets = {
        "llm": rule_files(rules, ["ai/ai-best-practices"]),
        "classic": rule_files(rules, ["python", "generic/secrets"]),
    }
    staged = Path(tempfile.mkdtemp(prefix="semgrep-rules-"))
    for name, files in rulesets.items():
        stage_rules(files, staged / name)

    meta = {
        "semgrep_version": subprocess.run(
            ["semgrep", "--version"],
            capture_output=True,
            text=True,
            env=dict(os.environ, SEMGREP_ENABLE_VERSION_CHECK="0"),
        ).stdout.strip(),
        "semgrep_rules_commit": git_head(rules),
        "rule_files": {k: len(v) for k, v in rulesets.items()},
        "line_window": args.line_window,
        "repos": [],
    }

    all_rows = []
    for slug, sha in snapshots:
        repo = work / slug
        head = git_head(repo)
        if head and head != sha:
            print(f"[{slug}] WARNING: checkout is {head}, snapshot is {sha}", file=sys.stderr)
        files = canary_files(repo)
        c_findings, c_dt, c_files = run_canary(repo)
        entry = {
            "repo": slug,
            "commit": head or sha,
            "files": len(files),
            "canary_files_scanned": c_files,
            "canary_seconds": round(c_dt, 2),
        }
        for f in c_findings:
            all_rows.append(
                {
                    "repo": slug,
                    "tool": "canary",
                    "ruleset": "canary",
                    "rule_id": f["rule_id"],
                    "family": CANARY_FAMILY.get(f["rule_id"], "OTHER"),
                    "file": os.path.relpath(f["file_path"], repo),
                    "line": f["line"],
                }
            )
        for name in rulesets:
            data, s_dt = run_semgrep(staged / name, files, args.jobs)
            entry[f"semgrep_{name}_seconds"] = round(s_dt, 2)
            entry[f"semgrep_{name}_files_scanned"] = len(data.get("paths", {}).get("scanned", []))
            entry[f"semgrep_{name}_errors"] = len(data.get("errors", []))
            for r in data.get("results", []):
                cwe = r.get("extra", {}).get("metadata", {}).get("cwe", "")
                if isinstance(cwe, list):
                    cwe = " ".join(cwe)
                rid = r["check_id"].rsplit(".", 1)[-1]
                all_rows.append(
                    {
                        "repo": slug,
                        "tool": "semgrep",
                        "ruleset": name,
                        "rule_id": rid,
                        "family": semgrep_family(rid, cwe),
                        "file": os.path.relpath(r["path"], repo),
                        "line": r["start"]["line"],
                    }
                )
        meta["repos"].append(entry)
        n_c = sum(1 for r in all_rows if r["repo"] == slug and r["tool"] == "canary")
        n_s = {
            k: sum(1 for r in all_rows if r["repo"] == slug and r["ruleset"] == k)
            for k in rulesets
        }
        print(f"[{slug}] {len(files)} files  canary {n_c}  semgrep {n_s}", flush=True)

    # ---- overlap ----
    by_key = defaultdict(list)
    for r in all_rows:
        by_key[(r["repo"], r["file"], r["family"], r["ruleset"] != "canary")].append(r)

    def matched(row: dict, other_is_semgrep: bool, ruleset: str | None) -> bool:
        for o in by_key[(row["repo"], row["file"], row["family"], other_is_semgrep)]:
            if ruleset and o["ruleset"] != ruleset:
                continue
            if abs(o["line"] - row["line"]) <= args.line_window:
                return True
        return False

    for r in all_rows:
        if r["tool"] == "canary":
            r["also_semgrep_llm"] = int(matched(r, True, "llm"))
            r["also_semgrep_classic"] = int(matched(r, True, "classic"))
        else:
            r["also_canary"] = int(matched(r, False, None))

    fields = [
        "repo",
        "tool",
        "ruleset",
        "rule_id",
        "family",
        "file",
        "line",
        "also_canary",
        "also_semgrep_llm",
        "also_semgrep_classic",
    ]
    all_rows.sort(key=lambda r: (r["repo"], r["ruleset"], r["file"], r["line"], r["rule_id"]))
    with (out / "findings.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for r in all_rows:
            w.writerow({k: r.get(k, "") for k in fields})

    fam = Counter((r["ruleset"], r["family"]) for r in all_rows)
    meta["findings_by_ruleset_family"] = {f"{k[0]}:{k[1]}": v for k, v in sorted(fam.items())}
    meta["rules_fired"] = {
        k: dict(Counter(r["rule_id"] for r in all_rows if r["ruleset"] == k).most_common())
        for k in ["canary", *rulesets]
    }
    (out / "comparison.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(json.dumps(meta["findings_by_ruleset_family"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
