#!/usr/bin/env python3
"""List prompt constructions that CANARY-PI-001 does not flag.

Recall needs the issues canary missed, and nothing in the benchmark lists
them. This script builds a candidate list for one rule, CANARY-PI-001
(untrusted text spliced into a prompt, Python), with a deliberately broader
net than the detector:

  * any string built from a non-constant value: f-string with an
    interpolation, ``.format(...)`` or ``%`` on a literal or on a template
    variable, ``"..." + x``, ``"".join([...])`` with a non-constant element,
    or ``+=`` of a non-constant value;
  * that lands in a prompt-like place: assigned to (or augmented into) a
    name, attribute or string-keyed subscript whose name contains prompt /
    instruction / system / persona / template, returned from a function with
    such a name, passed as a keyword argument with such a name, or used as
    the ``"content"`` of a ``{"role": "system", ...}`` message. User and
    assistant message content is left out: that is canary's own recommended
    fix, not a miss.

The unit is one prompt: every statement building the same variable,
attribute or return value inside one function is one candidate (its lines
are listed). A prompt canary already flags with CANARY-PI-001 is dropped
entirely, including the statements it does not flag.

What is left is labelled TP / FP in bench/results/recall_candidates.csv, in
the same format as bench/results/labels.csv, so bench/review_labels.py
can confirm the labels (`--labels bench/results/recall_candidates.csv`).
bench/recall.py turns the labels into a recall figure. The candidate net is
itself a heuristic, so the result is recall against this net, not against
every real issue.

Usage:
    python bench/recall_candidates.py --work DIR [--out CSV]

DIR holds checkouts of the commits in bench/snapshots.txt. Nothing in the
scanned repositories is executed. The checkouts must be at those commits
(checked as in review_labels.py). An existing CSV keeps its labels: a row
keeps the label of an old row on any of its lines; labelled rows that are no
longer candidates are reported.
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

sys.path.insert(0, str(HERE))

from canary import scanner as _sc  # noqa: E402
from canary.detectors.prompt_injection import PromptInjectionDetector  # noqa: E402

# Same target hints as the detector (prompt_injection._PROMPT_HINTS) plus
# "system" alone. Beyond the rule, the net also accepts other ways of
# building the string (format on a template variable, %, join, +=), other
# sinks (attribute and subscript targets, returns of prompt-named functions,
# prompt-named keyword arguments, the content of a system chat message), and
# drops the rule's check that the interpolated value looks like user input.
_SINK_NAME = re.compile(r"(prompt|instruction|system|persona|template)", re.IGNORECASE)
RULE = "CANARY-PI-001 miss candidate"
FIRST_PASS = "[first-pass label, assistant-reviewed, to confirm]"
FIELDS = [
    "repo",
    "rule_id",
    "file",
    "line",
    "kind",
    "target",
    "lines",
    "snippet",
    "label",
    "note",
]


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript) and _is_str_const(node.slice):
        return node.slice.value
    return ""


def _is_str_const(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _is_template(node: ast.AST) -> bool:
    """A string literal or a name/attribute that may hold a template."""
    return _is_str_const(node) or isinstance(node, (ast.Name, ast.Attribute))


def built_string(node: ast.AST) -> str:
    """Kind of dynamic string construction, or '' if node is not one."""
    if isinstance(node, ast.JoinedStr):
        return "fstring" if any(isinstance(v, ast.FormattedValue) for v in node.values) else ""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format" and _is_template(node.func.value):
            return "format" if (node.args or node.keywords) else ""
        if node.func.attr == "join" and _is_str_const(node.func.value) and node.args:
            arg = node.args[0]
            elts = getattr(arg, "elts", None)
            if elts is None or any(not _is_str_const(e) for e in elts):
                return "join"
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Mod) and _is_template(node.left):
            if not _is_str_const(node.right):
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
    """(line, kind, target, scope, group) for each built string in a prompt-like
    place. `group` is set for named targets (variables, attributes, returns):
    every statement building the same target in the same function is one
    prompt."""
    funcs: list[str] = []
    out: list[tuple[int, str, str, str, bool]] = []
    assigned: dict[int, tuple[str, str]] = {}

    class V(ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            funcs.append(node.name)
            self.generic_visit(node)
            funcs.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def _scope(self):
            return ".".join(funcs) or "<module>"

        def _emit(self, value, target, line, group):
            kind = built_string(value)
            if kind:
                out.append((line, kind, target, self._scope(), group))

        def visit_Assign(self, node):
            for t in node.targets:
                n = _name(t)
                if n:
                    assigned[node.lineno] = (self._scope(), n)
                if n and _SINK_NAME.search(n):
                    self._emit(node.value, n, node.lineno, True)
            self.generic_visit(node)

        def visit_AnnAssign(self, node):
            n = _name(node.target)
            if n:
                assigned[node.lineno] = (self._scope(), n)
            if node.value is not None and n and _SINK_NAME.search(n):
                self._emit(node.value, n, node.lineno, True)
            self.generic_visit(node)

        def visit_AugAssign(self, node):
            n = _name(node.target)
            if n and _SINK_NAME.search(n) and isinstance(node.op, ast.Add):
                if not _is_str_const(node.value):
                    out.append((node.lineno, "augassign", n, self._scope(), True))
            self.generic_visit(node)

        def visit_Return(self, node):
            if node.value is not None and funcs and _SINK_NAME.search(funcs[-1]):
                self._emit(node.value, f"return of {funcs[-1]}()", node.lineno, True)
            self.generic_visit(node)

        def visit_keyword(self, node):
            if node.arg and _SINK_NAME.search(node.arg):
                self._emit(node.value, f"{node.arg}=", node.value.lineno, False)
            self.generic_visit(node)

        def visit_Dict(self, node):
            # Only system messages: canary's own fix advice is to pass
            # untrusted text as a separate user message, so user / assistant
            # message content is the safe form, not a miss.
            roles = {
                v.value
                for k, v in zip(node.keys, node.values)
                if k is not None and _is_str_const(k) and k.value == "role" and _is_str_const(v)
            }
            if "system" in roles:
                for k, v in zip(node.keys, node.values):
                    if k is not None and _is_str_const(k) and k.value == "content":
                        self._emit(v, '"content" (system)', v.lineno, False)
            self.generic_visit(node)

    V().visit(tree)
    return out, assigned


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


def collect(work: Path, slugs: list[str]) -> list[dict]:
    det = PromptInjectionDetector()
    rows = []
    for slug in slugs:
        root = work / slug
        for path in python_files(root):
            src = path.read_text(encoding="utf-8", errors="ignore")
            try:
                tree = ast.parse(src)
            except SyntaxError:
                continue
            found, assigned = candidates(tree)
            flagged_lines = {
                f.line for f in det.scan_file(str(path), src) if f.rule_id == "CANARY-PI-001"
            }
            # Prompts canary already flags: the (function, variable) of each
            # flagged assignment. Further statements building the same
            # variable are the same prompt, not a separate miss.
            flagged = {assigned[n] for n in flagged_lines if n in assigned}
            lines = src.splitlines()
            groups: dict[tuple, dict] = {}
            for line, kind, target, scope, group in sorted(found):
                if line in flagged_lines or (group and (scope, target) in flagged):
                    continue
                key = (scope, target) if group else (line, kind, target)
                if key in groups:
                    groups[key]["lines"].append(line)
                    continue
                groups[key] = {
                    "repo": slug,
                    "rule_id": RULE,
                    "file": str(path.relative_to(root)),
                    "line": line,
                    "kind": kind,
                    "target": target,
                    "lines": [line],
                    "snippet": lines[line - 1].strip()[:160] if line <= len(lines) else "",
                    "label": "",
                    "note": "",
                }
            rows += groups.values()
    for r in rows:
        r["lines"] = " ".join(str(n) for n in r["lines"])
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--snapshots", default=str(HERE / "snapshots.txt"))
    ap.add_argument("--out", default=str(HERE / "results" / "recall_candidates.csv"))
    args = ap.parse_args()

    from review_labels import snapshots, verified_repos

    snaps = snapshots(Path(args.snapshots))
    problems = {k: v for k, v in verified_repos(Path(args.work), snaps).items() if v}
    if problems:
        for msg in problems.values():
            print(f"error: {msg}", file=sys.stderr)
        return 2

    rows = collect(Path(args.work), list(snaps))
    out = Path(args.out)
    old = []
    if out.exists():
        with out.open(newline="") as fh:
            old = list(csv.DictReader(fh))
    # Carry labels over: a row keeps the label of an old row at the same
    # place (repo, file, any of its lines).
    by_place = {}
    for r in old:
        for n in (r.get("lines") or r["line"]).split():
            by_place[(r["repo"], r["file"], n)] = r
    # A grouped prompt is TP if any of its old statement rows was TP.
    kept = set()
    for r in rows:
        prevs = []
        for n in r["lines"].split():
            prev = by_place.get((r["repo"], r["file"], n))
            if prev and (prev.get("label") or "").strip() and id(prev) not in kept:
                prevs.append(prev)
                kept.add(id(prev))
        if prevs:
            best = next((p for p in prevs if p["label"].strip().upper() == "TP"), prevs[0])
            r["label"], r["note"] = best["label"], best["note"]
    dropped = [r for r in old if (r.get("label") or "").strip() and id(r) not in kept]
    for r in dropped:
        print(f"note: labelled row no longer a candidate: {r['repo']}:{r['file']}:{r['line']}")
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    unlabelled = sum(1 for r in rows if not r["label"].strip())
    print(
        f"{len(rows)} candidate(s) not flagged by CANARY-PI-001 -> {out} "
        f"({unlabelled} unlabelled, {len(dropped)} labelled row(s) dropped)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
