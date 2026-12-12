"""Command-line entry point.

Usage:
    canary <path> [--format text|json|sarif] [--output FILE]
                  [--fail-on SEVERITY] [--min SEVERITY] [--baseline FILE]

Exit codes (so it slots into CI):
    0  no findings at or above --fail-on
    1  findings at or above --fail-on were present
    2  usage / runtime error
"""

from __future__ import annotations

import argparse
import os
import stat
import sys
import tempfile
from typing import Callable

from . import __version__
from .findings import Severity
from .report import render_json, render_sarif, render_terminal
from .scanner import Scanner

_SEVERITY_CHOICES = [s.name.lower() for s in Severity]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="canary",
        description="Static security scanner for LLM / AI-agent applications.",
    )
    p.add_argument("path", help="File or directory to scan.")
    p.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text). sarif = SARIF 2.1.0 for GitHub code scanning.",
    )
    p.add_argument(
        "-o",
        "--output",
        default=None,
        help="Write the report to this file instead of stdout.",
    )
    p.add_argument(
        "--baseline",
        default=None,
        help="Path to a previous JSON report. Findings already in it are "
        "treated as accepted and not reported (or counted for --fail-on).",
    )
    p.add_argument(
        "--include-tests",
        action="store_true",
        help="Also scan test directories and test files (skipped by default).",
    )
    p.add_argument("--version", action="version", version=f"canary {__version__}")
    p.add_argument(
        "--fail-on",
        choices=_SEVERITY_CHOICES,
        default="high",
        help="Exit non-zero if any finding is at or above this severity "
        "(default: high). Use for CI gating.",
    )
    p.add_argument(
        "--min",
        choices=_SEVERITY_CHOICES,
        default="info",
        help="Only report findings at or above this severity (default: info).",
    )
    return p


def _under(base: str, path: str) -> bool:
    try:
        return os.path.commonpath([base, path]) == base
    except ValueError:  # different drives on Windows
        return False


def _workspace() -> str:
    """The directory a scan is expected to stay in: $GITHUB_WORKSPACE in
    GitHub Actions (when it names a directory), else the current directory."""
    ws = os.environ.get("GITHUB_WORKSPACE")
    if ws and os.path.isdir(ws):
        return os.path.abspath(ws)
    return os.getcwd()


def _logical_cwd() -> str:
    """The current directory as the shell spelled it ($PWD), when that names
    the same directory; it keeps the links the caller went through."""
    pwd = os.environ.get("PWD")
    cwd = os.getcwd()
    if pwd and os.path.isabs(pwd):
        try:
            if os.path.samefile(pwd, cwd):
                return pwd
        except OSError:
            pass
    return cwd


def _same_or_inside(path: str, top: os.stat_result) -> bool:
    """True if `path` or one of its parents is the directory `top`, compared
    by device and inode so that case and aliases do not matter."""
    cur = path
    while True:
        try:
            st = os.stat(cur)
        except OSError:
            st = None
        if st is not None and (st.st_dev, st.st_ino) == (top.st_dev, top.st_ino):
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent


def _inside_workspace(workspace: str) -> Callable[[str], bool]:
    """A test for "this resolved path is in the workspace". By file identity
    when the workspace has a usable one; otherwise (it cannot be read, or the
    file system reports no inode numbers) by comparing resolved paths."""
    try:
        top = os.stat(workspace)
    except OSError:
        top = None
    if top is not None and top.st_ino:
        return lambda p: _same_or_inside(p, top)
    ws_real = os.path.realpath(workspace)
    return lambda p: _under(ws_real, p)


def _root_link_escapes(path: str, workspace: str) -> bool:
    """True if the directory `path` resolves outside `workspace` and, on the
    way, a symbolic link took it from inside the workspace to outside it.

    The path is followed one component at a time, as the caller spelled it
    (relative paths from the logical current directory). A step counts as a
    link when resolving it changes it; on Windows that also covers junctions
    (not tested in CI, which runs on Linux). A path that leaves the workspace without a link (an absolute
    path elsewhere, or `..`) is the caller's choice and is not refused.
    """
    if not os.path.isdir(path):
        return False
    inside = _inside_workspace(workspace)
    if inside(os.path.realpath(path)):
        return False
    spelled = path if os.path.isabs(path) else os.path.join(_logical_cwd(), path)
    if os.name == "nt":  # Windows applies `..` to the path as typed
        spelled = os.path.normpath(spelled)
    drive, rest = os.path.splitdrive(spelled)
    cur = drive + os.sep
    seps = os.sep + (os.altsep or "")
    for part in "".join(os.sep if c in seps else c for c in rest).split(os.sep):
        if part in ("", "."):
            continue
        step = os.path.join(cur, part)
        nxt = os.path.realpath(step)
        redirected = part != ".." and os.path.normcase(nxt) != os.path.normcase(step)
        if redirected and inside(cur) and not inside(nxt):
            return True
        cur = nxt
    return False


def _write_report(path: str, text: str) -> None:
    """Write the report at `path` without following links a checkout put there.

    Under the current directory (where a checked-out repository lives), the
    entry at `path` is replaced through a temporary file and an atomic rename:
    a symlink or hard link already there is replaced, never written through,
    and a symlinked directory on the way is refused. Outside the current
    directory the path was chosen by whoever runs canary: a symlink there is
    followed as usual (``-o /dev/stdout``), and a regular file is still
    replaced atomically. Character devices and pipes are written directly.
    """
    full = os.path.abspath(path)
    parent = os.path.dirname(full)
    cwd = os.path.abspath(os.getcwd())
    in_checkout = _under(cwd, full)

    if in_checkout:
        step = cwd
        rel = os.path.relpath(parent, cwd)
        for part in [] if rel == os.curdir else rel.split(os.sep):
            step = os.path.join(step, part)
            if os.path.islink(step):
                raise OSError(f"{step} is a symlink; refusing to write the report through it")
    elif os.path.islink(full):
        with open(full, "w", encoding="utf-8") as fh:  # chosen by the caller
            fh.write(text)
        return

    try:
        st = os.lstat(full)
    except OSError:
        st = None
    if (
        st is not None
        and (stat.S_ISCHR(st.st_mode) or stat.S_ISFIFO(st.st_mode))
        and not in_checkout
    ):
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(text)
        return

    if st is not None and stat.S_ISREG(st.st_mode):
        mode = stat.S_IMODE(st.st_mode)
    else:
        umask = os.umask(0)
        os.umask(umask)
        mode = 0o666 & ~umask
    fd, tmp = tempfile.mkstemp(prefix=".canary-report-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, full)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if not os.path.exists(args.path):
        print(f"canary: path not found: {args.path}", file=sys.stderr)
        return 2
    workspace = _workspace()
    if _root_link_escapes(args.path, workspace):
        print(
            f"canary: refusing to scan {args.path}: it leads outside the workspace "
            f"({workspace}) through a symbolic link. Scan the target directly if "
            "that is intended.",
            file=sys.stderr,
        )
        return 2

    min_sev = Severity.from_name(args.min)
    fail_sev = Severity.from_name(args.fail_on)

    result = Scanner(baseline=args.baseline, include_tests=args.include_tests).scan_path(args.path)
    # Apply the --min filter.
    result.findings = [f for f in result.findings if f.severity >= min_sev]

    if args.format == "json":
        out = render_json(result)
    elif args.format == "sarif":
        out = render_sarif(result, version=__version__)
    else:
        out = render_terminal(result)

    if args.output:
        try:
            _write_report(args.output, out + "\n")
        except OSError as exc:
            print(f"canary: cannot write report to {args.output}: {exc}", file=sys.stderr)
            return 2
        if args.format == "text":
            print(f"canary: report written to {args.output}", file=sys.stderr)
    else:
        print(out)

    worst = result.worst_severity()
    if worst is not None and worst >= fail_sev:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
