#!/usr/bin/env python3
"""List prompt constructions that CANARY-PI-001 does not flag.

Recall needs the issues canary missed, and nothing in the benchmark lists
them. This script builds a candidate list for one rule, CANARY-PI-001
(untrusted text spliced into a prompt, Python), with a deliberately broader
net than the detector:

  * any string built from a non-constant value: f-string with an
    interpolation, ``"...".format(...)``, ``"..." % x``, ``"..." + x``,
    ``"".join([...])`` with a non-constant element;
  * that lands in a prompt-like place: assigned to (or augmented into) a name
    or attribute whose name contains prompt / instruction / system / persona
    / template, returned from a function with such a name, passed as a
    keyword argument with such a name, or used as the ``"content"`` value of
    a chat message dict (one that also has a ``"role"`` key).

Candidates on a line canary already flags with CANARY-PI-001 are dropped.
What is left is what a person (or, marked as unconfirmed, an assistant)
labels TP / FP in bench/results/recall_candidates.csv; bench/recall.py turns
the labels into a recall figure. The candidate net is itself a heuristic, so
the result is recall against this net, not against every real issue.

Usage:
    python bench/recall_candidates.py --work DIR [--out CSV]

DIR holds checkouts of the commits in bench/snapshots.txt. Nothing in the
scanned repositories is executed. An existing CSV keeps its labels: rows are
matched on (repo, file, line, kind) and only new rows are added.
"""

from __future__ import annotations

import argparse
import ast
import csv
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from canary import scanner as _sc  # noqa: E402
from canary.detectors.prompt_injection import PromptInjectionDetector  # noqa: E402

# Same target hints as the detector (prompt_injection._PROMPT_HINTS) plus
# "system" alone, so the net differs from the rule only in *how* the string
# is built and in the value check, not in which names count as prompts.
_SINK_NAME = re.compile(r"(prompt|instruction|system|persona|template)", re.IGNORECASE)
FIELDS = ["repo", "file", "line", "kind", "target", "snippet", "label", "note"]


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _is_str_const(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def built_string(node: ast.AST) -> str:
    """Kind of dynamic string construction, or '' if node is not one."""
    if isinstance(node, ast.JoinedStr):
        return "fstring" if any(isinstance(v, ast.FormattedValue) for v in node.values) else ""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format" and _is_str_const(node.func.value):
            return "format" if (node.args or node.keywords) else ""
        if node.func.attr == "join" and _is_str_const(node.func.value) and node.args:
            arg = node.args[0]
            elts = getattr(arg, "elts", None)
            if elts is None or any(not _is_str_const(e) for e in elts):
                return "join"
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Mod) and _is_str_const(node.left):
            return "percent"
        if isinstance(node.op, ast.Add):
            parts = []
            stack = [node]
            while stack:
                n = stack.pop()
                if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
                    stack += [n.left, n.right]
                else:
                    parts.append(n)
            has_str = any(_is_str_const(p) or isinstance(p, ast.JoinedStr) for p in parts)
            has_var = any(not _is_str_const(p) for p in parts)
            if has_str and has_var:
                return "concat"
    return ""


def candidates(tree: ast.AST):
    """Yield (line, kind, target) for each built string in a prompt-like place."""
    funcs = []

    class V(ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            funcs.append(node.name)
            self.generic_visit(node)
            funcs.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def _emit(self, value, target, line):
            kind = built_string(value)
            if kind:
                out.append((line, kind, target))

        def visit_Assign(self, node):
            for t in node.targets:
                n = _name(t)
                if n and _SINK_NAME.search(n):
                    self._emit(node.value, n, node.lineno)
            self.generic_visit(node)

        def visit_AnnAssign(self, node):
            n = _name(node.target)
            if node.value is not None and n and _SINK_NAME.search(n):
                self._emit(node.value, n, node.lineno)
            self.generic_visit(node)

        def visit_AugAssign(self, node):
            n = _name(node.target)
            if n and _SINK_NAME.search(n) and isinstance(node.op, ast.Add):
                if not _is_str_const(node.value):
                    out.append((node.lineno, "augassign", n))
            self.generic_visit(node)

        def visit_Return(self, node):
            if node.value is not None and funcs and _SINK_NAME.search(funcs[-1]):
                self._emit(node.value, f"return of {funcs[-1]}()", node.lineno)
            self.generic_visit(node)

        def visit_keyword(self, node):
            if node.arg and _SINK_NAME.search(node.arg):
                self._emit(node.value, f"{node.arg}=", node.value.lineno)
            self.generic_visit(node)

        def visit_Dict(self, node):
            keys = {k.value for k in node.keys if k is not None and _is_str_const(k)}
            for k, v in zip(node.keys, node.values):
                if "role" in keys and k is not None and _is_str_const(k) and k.value == "content":
                    self._emit(v, '"content":', v.lineno)
            self.generic_visit(node)

    out: list[tuple[int, str, str]] = []
    V().visit(tree)
    return out


def python_files(root: Path):
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _sc._SKIP_DIRS and d not in _sc._TEST_DIRS)
        for name in sorted(files):
            fpath = os.path.join(dirpath, name)
            if not name.endswith(".py") or _sc._TEST_FILE.search(fpath):
                continue
            try:
                if os.path.getsize(fpath) > _sc._MAX_BYTES:
                    continue
            except OSError:
                continue
            yield Path(fpath)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--snapshots", default=str(HERE / "snapshots.txt"))
    ap.add_argument("--out", default=str(HERE / "results" / "recall_candidates.csv"))
    args = ap.parse_args()

    slugs = [
        line.split()[0]
        for line in Path(args.snapshots).read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]
    det = PromptInjectionDetector()
    rows = []
    for slug in slugs:
        root = Path(args.work) / slug
        for path in python_files(root):
            src = path.read_text(encoding="utf-8", errors="ignore")
            try:
                tree = ast.parse(src)
            except SyntaxError:
                continue
            flagged = {
                f.line for f in det.scan_file(str(path), src) if f.rule_id == "CANARY-PI-001"
            }
            lines = src.splitlines()
            seen = set()
            for line, kind, target in candidates(tree):
                if line in flagged or (line, kind) in seen:
                    continue
                seen.add((line, kind))
                rows.append(
                    {
                        "repo": slug,
                        "file": str(path.relative_to(root)),
                        "line": line,
                        "kind": kind,
                        "target": target,
                        "snippet": lines[line - 1].strip()[:160] if line <= len(lines) else "",
                        "label": "",
                        "note": "",
                    }
                )

    out = Path(args.out)
    old = {}
    if out.exists():
        with out.open(newline="") as fh:
            for r in csv.DictReader(fh):
                old[(r["repo"], r["file"], r["line"], r["kind"])] = r
    for r in rows:
        prev = old.get((r["repo"], r["file"], str(r["line"]), r["kind"]))
        if prev:
            r["label"], r["note"] = prev.get("label", ""), prev.get("note", "")
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} candidate(s) not flagged by CANARY-PI-001 -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
