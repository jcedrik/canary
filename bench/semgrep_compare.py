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
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Optional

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
    # Correctness rules whose name contains a sink word ("unchecked
    # subprocess call") are not execution sinks.
    (re.compile(r"^unchecked-"), "OTHER"),
    (
        re.compile(
            r"user-input-in-system-prompt|prompt-injection|tool-poisoning|unsanitized-return"
        ),
        "PI",
    ),
    (
        re.compile(
            r"output-to-exec|command-injection|dangerous-exec|ssrf|subprocess|os-system|"
            r"os-exec|spawn-process|asyncio-(create-exec|shell)|eval-detected|exec-detected|"
            r"sqli|sql-injection|formatted-sql|execute-raw-query|sqlalchemy-text|pickle|"
            r"yaml-load|path-traversal"
        ),
        "EA",
    ),
    (
        re.compile(
            r"hardcoded-api-key|api-key-in-source|config-secret|^detected-|generic-api-key|"
            r"hardcoded-(password|secret|token)"
        ),
        "SEC",
    ),
    (re.compile(r"credential-disclosure|credential-in-response|pii"), "PII"),
    (
        # Not "safety" alone: openai-missing-safety-identifier is about abuse
        # logging (CWE-778), like openai-missing-user-parameter.
        re.compile(r"moderation|refusal-check|safety-settings|safety-mode|safe-prompt|guardrail"),
        "GR",
    ),
]


def semgrep_family(rule_id: str, cwe: str) -> str:
    """Family by rule name. Rules whose name says nothing (correctness,
    style, XSS, crypto ...) stay OTHER, except a hardcoded credential CWE."""
    short = rule_id.rsplit(".", 1)[-1]
    for pat, fam in _SEMGREP_FAMILY:
        if pat.search(short):
            return fam
    if re.search(r"CWE-798\b", cwe or ""):
        return "SEC"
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
        [
            sys.executable,
            "-m",
            "canary.cli",
            str(path),
            "--format",
            "json",
            "--fail-on",
            "critical",
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    dt = time.perf_counter() - t0
    if proc.returncode == 2 or not proc.stdout.strip():
        raise SystemExit(f"canary failed on {path}: {proc.stderr.strip()[-500:]}")
    rep = json.loads(proc.stdout)
    return rep["findings"], dt, rep["files_scanned"]


def run_semgrep(config_dir: Path, files: list[str], jobs: int, timeout: int) -> tuple[dict, float]:
    if not files:
        # With no target Semgrep would scan the current directory.
        return {"results": [], "errors": [], "paths": {"scanned": []}}, 0.0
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
        str(timeout),
        "--jobs",
        str(jobs),
        "--quiet",
        *files,
    ]
    env = dict(os.environ, SEMGREP_ENABLE_VERSION_CHECK="0", SEMGREP_SEND_METRICS="off")
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env)
    dt = time.perf_counter() - t0
    raw = Path(out_path).read_text()
    os.unlink(out_path)
    # Semgrep exits 0 (no findings) or 1 (findings); anything else, or no
    # output, is a failed run and must not be recorded as "0 findings".
    if proc.returncode not in (0, 1) or not raw.strip():
        raise SystemExit(
            f"semgrep failed (exit {proc.returncode}) on {config_dir.name}: "
            f"{proc.stderr.strip()[-500:]}"
        )
    return json.loads(raw), dt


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
    ap.add_argument("--report", default=str(HERE / "SEMGREP.md"))
    ap.add_argument(
        "--readme",
        default=str(ROOT / "README.md"),
        help="README whose family table to update, or 'none'",
    )
    ap.add_argument("--line-window", type=int, default=3)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=30)
    args = ap.parse_args()

    work, rules, out = Path(args.work).resolve(), Path(args.rules).resolve(), Path(args.out)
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
    try:
        for name, files in rulesets.items():
            stage_rules(files, staged / name)
        meta, all_rows = scan(args, work, rules, snapshots, rulesets, staged)
    finally:
        shutil.rmtree(staged, ignore_errors=True)
    out.mkdir(parents=True, exist_ok=True)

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
    report = render(meta, all_rows)
    Path(args.report).write_text(report)
    if args.readme != "none":
        update_readme(report, Path(args.readme))
    print(report)
    return 0


def scan(args, work, rules, snapshots, rulesets, staged):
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
        "semgrep_jobs": args.jobs,
        "semgrep_timeout": args.timeout,
        "repos": [],
    }

    all_rows = []
    for slug, sha in snapshots:
        repo = work / slug
        head = git_head(repo)
        if head != sha:
            raise SystemExit(f"[{slug}] checkout is {head or 'not a git repo'}, snapshot is {sha}")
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
            data, s_dt = run_semgrep(staged / name, files, args.jobs, args.timeout)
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
            k: sum(1 for r in all_rows if r["repo"] == slug and r["ruleset"] == k) for k in rulesets
        }
        print(f"[{slug}] {len(files)} files  canary {n_c}  semgrep {n_s}", flush=True)

    # ---- overlap ----
    by_key = defaultdict(list)
    for r in all_rows:
        by_key[(r["repo"], r["file"], r["family"], r["ruleset"] != "canary")].append(r)

    def matched(row: dict, other_is_semgrep: bool, ruleset: Optional[str]) -> bool:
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

    return meta, all_rows


FAMILIES = ["PI", "EA", "SEC", "PII", "GR", "OTHER"]
_README_START = "<!-- semgrep-families:start -->"
_README_END = "<!-- semgrep-families:end -->"


def family_table(report: str) -> str:
    """The "Findings per family" table of a SEMGREP.md report."""
    part = report.split("## Findings per family", 1)[1].split("\n\n", 2)[1]
    return part.strip()


def update_readme(report: str, readme: Path) -> None:
    """Copy the family table into README.md between its markers, so the
    README never quotes a number the last run did not produce."""
    text = readme.read_text(encoding="utf-8")
    if _README_START not in text or _README_END not in text:
        return
    head, rest = text.split(_README_START, 1)
    _, tail = rest.split(_README_END, 1)
    new = f"{head}{_README_START}\n{family_table(report)}\n{_README_END}{tail}"
    readme.write_text(new, encoding="utf-8")


def render(meta: dict, rows: list[dict]) -> str:
    """bench/SEMGREP.md, generated: counts and overlaps only, no verdicts."""
    tot = Counter((r["ruleset"], r["family"]) for r in rows)
    sets = ["canary", "llm", "classic"]
    names = {"canary": "canary", "llm": "Semgrep `llm`", "classic": "Semgrep `classic`"}
    c_rows = [r for r in rows if r["tool"] == "canary"]
    s_rows = [r for r in rows if r["tool"] == "semgrep"]
    L = [
        "# canary compared with Semgrep",
        "",
        "Generated by `bench/semgrep_compare.py`. Both tools scan the same files (canary's "
        "default file selection) of the commits in `bench/snapshots.txt`.",
        "",
        f"- Semgrep: `{meta['semgrep_version']}`, rules from semgrep/semgrep-rules at "
        f"`{meta['semgrep_rules_commit']}`, no registry, metrics off.",
        f"- `llm` = `ai/ai-best-practices` ({meta['rule_files']['llm']} rule files); "
        f"`classic` = `python/` + `generic/secrets/` ({meta['rule_files']['classic']} rule files).",
        f"- Overlap: same family, same file, at most {meta['line_window']} lines apart.",
        f"- Files given to both tools: {sum(e['files'] for e in meta['repos'])}. Semgrep "
        f"reads only the files its rules' languages cover: "
        f"{sum(e['semgrep_llm_files_scanned'] for e in meta['repos'])} with `llm`, "
        f"{sum(e['semgrep_classic_files_scanned'] for e in meta['repos'])} with `classic`.",
        "- Nothing here says which findings are right: Semgrep findings are not labelled. "
        "These are counts and overlaps, not precision or recall.",
        "",
        "## Findings per family",
        "",
        "| Family | " + " | ".join(names[k] for k in sets) + " |",
        "|---|" + "---:|" * len(sets),
    ]
    for f in FAMILIES:
        L.append(f"| {f} | " + " | ".join(str(tot[(k, f)]) for k in sets) + " |")
    L.append(
        "| **All** | "
        + " | ".join(f"**{sum(v for (k2, _), v in tot.items() if k2 == k)}**" for k in sets)
        + " |"
    )
    L += [
        "",
        "Families: PI prompt injection (direct, tool poisoning, tool output returned "
        "unsanitized), EA dangerous sinks (code / command / SQL execution, path "
        "traversal, SSRF, unsafe deserialization), SEC hardcoded secret, PII sensitive "
        "data in logs or responses, GR missing output check (moderation, refusal check, "
        "safety settings), OTHER everything else (correctness, style, best practice, "
        "logging). canary's EA rules only look inside functions exposed as agent tools; "
        "Semgrep's rules look at every call site, inside a tool or not.",
        "",
        f"Semgrep `*-user-input-in-system-prompt` findings: "
        f"{sum(1 for r in s_rows if 'user-input-in-system-prompt' in r['rule_id'])}.",
        "",
        "## Overlap",
        "",
        "| Family | canary findings | also found by Semgrep `llm` | also found by Semgrep "
        "`classic` | Semgrep findings (both sets) | also found by canary |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for f in FAMILIES[:-1]:
        cf = [r for r in c_rows if r["family"] == f]
        sf = [r for r in s_rows if r["family"] == f]
        L.append(
            f"| {f} | {len(cf)} | {sum(r['also_semgrep_llm'] for r in cf)} | "
            f"{sum(r['also_semgrep_classic'] for r in cf)} | {len(sf)} | "
            f"{sum(r['also_canary'] for r in sf)} |"
        )
    L += ["", "## Rules that fired (outside OTHER)", ""]
    fired = Counter(
        (r["ruleset"], r["family"], r["rule_id"]) for r in rows if r["family"] != "OTHER"
    )
    L += ["| Set | Family | Rule | Findings |", "|---|---|---|---:|"]
    for (k, f, rid), n in sorted(
        fired.items(), key=lambda x: (sets.index(x[0][0]), x[0][1], -x[1])
    ):
        L.append(f"| {names[k]} | {f} | `{rid}` | {n} |")
    L += [
        "",
        "## Time",
        "",
        "Wall-clock seconds on the machine that ran the comparison, one run, each tool "
        f"after the other. Semgrep runs with `--jobs {meta.get('semgrep_jobs', '?')}` and "
        f"`--timeout {meta.get('semgrep_timeout', '?')}` and loads its rules once per "
        "repository and rule set; canary is one process per repository. Indicative only: "
        "a single run, on a shared machine.",
        "",
        "| Repository | Files | canary | Semgrep `llm` | Semgrep `classic` |",
        "|---|---:|---:|---:|---:|",
    ]
    T = [0.0, 0.0, 0.0]
    for e in meta["repos"]:
        t = [e["canary_seconds"], e["semgrep_llm_seconds"], e["semgrep_classic_seconds"]]
        T = [round(a + b, 2) for a, b in zip(T, t)]
        L.append(f"| {e['repo']} | {e['files']} | " + " | ".join(f"{x:.2f}" for x in t) + " |")
    L.append(
        f"| **Total** | **{sum(e['files'] for e in meta['repos'])}** | "
        + " | ".join(f"**{x:.2f}**" for x in T)
        + " |"
    )
    errs = {k: sum(e[f"semgrep_{k}_errors"] for e in meta["repos"]) for k in ("llm", "classic")}
    L += [
        "",
        f"Semgrep reported {errs['llm']} error(s) with `llm` and {errs['classic']} with "
        "`classic` (parse errors or timeouts on single files); the per-repo counts are in "
        "`bench/results/semgrep/comparison.json`.",
        "",
    ]
    return "\n".join(L)


if __name__ == "__main__":
    raise SystemExit(main())
