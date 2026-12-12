"""The scanner: walk a path, run every detector on every eligible file.

Kept deliberately simple. Binary files, vendored dependencies, and version
control directories are skipped. Each file is read once and handed to all
detectors, so adding a detector costs nothing here.
"""

from __future__ import annotations

import io
import json
import os
import re
import stat
from typing import Optional

# Importing the detectors package triggers registration of each detector.
from . import detectors  # noqa: F401  (side-effect import)
from .detectors import base
from .detectors.secrets import redact_secrets
from .findings import ScanResult

# Extensions worth scanning. LLM apps live mostly in these.
_SCANNABLE_EXT = {
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".java",
    ".env",
    ".yaml",
    ".yml",
    ".json",
    ".rb",
    ".go",
}

# Directories we never descend into.
_SKIP_DIRS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    "vendor",
    ".mypy_cache",
    ".tox",
    ".ruff_cache",
}

# Skipped unless --include-tests: test code legitimately contains fake keys,
# mocked model calls and logged fixtures. The v0.1 benchmark showed most
# false positives came from here.
_TEST_DIRS = {
    "tests",
    "test",
    "__tests__",
    "testing",
    "fixtures",
    "cassettes",
    "snapshots",
    "__snapshots__",
    "docs",
    "doc",
    ".github",
}
_TEST_FILE = re.compile(
    r"(^|[/\\])(test_[^/\\]*|[^/\\]*_test\.py|[^/\\]*\.(test|spec)\.[jt]sx?|conftest\.py)$"
)

_MAX_BYTES = 1_000_000  # skip files larger than ~1MB (likely data, not code)

# Inline suppression: `# canary: ignore CANARY-PI-001` or `# canary: ignore`
# (bare form silences every rule on that line). Works with // and # comments.
_SUPPRESS = re.compile(r"(?:#|//)\s*canary:\s*ignore(?:\s+([A-Z0-9\-, ]+))?", re.IGNORECASE)


_MAX_SNIPPET = 400  # characters of a source line shown in a finding


def _display_snippet(snippet: str) -> str:
    """The snippet as reported: credential-shaped values masked first, then
    cut to _MAX_SNIPPET characters so a very long line cannot swell the
    report. Masking runs before the cut so no partial key is left."""
    snippet = redact_secrets(snippet)
    if len(snippet) > _MAX_SNIPPET:
        snippet = snippet[:_MAX_SNIPPET] + "\u2026"
    return snippet


def _read_text(fpath: str) -> Optional[str]:
    """Return the text of a regular file of at most _MAX_BYTES, else None.

    Anything else (a FIFO, a device, a socket) is not read: the type is
    checked on the open descriptor, and the read is bounded, so a file that
    is not what its name says, or that grows, cannot block or exhaust the
    scan. The text is decoded as before: UTF-8, undecodable bytes dropped,
    universal newlines.
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    flags |= getattr(os, "O_BINARY", 0)
    fd = os.open(fpath, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_BYTES:
            return None
        chunks = []
        remaining = _MAX_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > _MAX_BYTES:
        return None
    with io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="ignore") as fh:
        return fh.read()


def _inside(root_real: str, target: str) -> bool:
    try:
        return os.path.commonpath([root_real, target]) == root_real
    except ValueError:  # different drives on Windows
        return False


class Scanner:
    def __init__(self, baseline: Optional[str] = None, include_tests: bool = False) -> None:
        self.detectors = base.all_detectors()
        self.include_tests = include_tests
        # A baseline is a previous JSON report; findings already in it are
        # considered accepted and are dropped from new results.
        self._baseline: set[tuple[str, str, str]] = set()
        if baseline:
            self._baseline = self._load_baseline(baseline)

    @staticmethod
    def _load_baseline(path: str) -> set[tuple[str, str, str]]:
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return set()
        keys = set()
        for f in data.get("findings", []):
            # Masking and the cut are idempotent, so a snippet from an older
            # report (masked less or not at all, or not cut) gives the same key.
            snippet = _display_snippet(f.get("snippet", ""))
            keys.add((f.get("rule_id", ""), f.get("file_path", ""), snippet))
        return keys

    def _is_baselined(self, finding) -> bool:
        if not self._baseline:
            return False
        # Keyed on snippet rather than line number so a baseline survives
        # unrelated edits above the finding.
        return (finding.rule_id, finding.file_path, finding.snippet) in self._baseline

    def scan_path(self, path: str) -> ScanResult:
        result = ScanResult()
        if os.path.isfile(path):
            if os.path.islink(path) and not self._file_link_allowed(path):
                result.skipped_symlinks += 1
                return result
            self._scan_one(path, result)
            return result
        # A symlinked file is read only if its target is inside the scanned
        # tree. Otherwise a pull request could add `a.py -> /outside/file` and
        # have its lines copied into the report. (Symlinked directories are
        # not followed: os.walk's default.)
        root_real = os.path.realpath(path)
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
            if not self.include_tests:
                dirs[:] = [d for d in dirs if d not in _TEST_DIRS]
            for name in files:
                fpath = os.path.join(root, name)
                if not self._selected(fpath):
                    continue
                if os.path.islink(fpath) and not self._link_allowed(root_real, fpath):
                    result.skipped_symlinks += 1
                    continue
                self._scan_one(fpath, result)
        return result

    def _selected(self, fpath: str) -> bool:
        """The file-name rules: test files and unscanned extensions are out."""
        if not self.include_tests and _TEST_FILE.search(fpath):
            return False
        ext = os.path.splitext(fpath)[1].lower()
        # .env has no "real" extension match above except by name
        return ext in _SCANNABLE_EXT or fpath.endswith(".env")

    def _file_link_allowed(self, fpath: str) -> bool:
        """A single-file scan path that is a symlink follows the same filters
        as one met in a directory walk: its target must not sit in a
        directory the walk skips (.git, node_modules, test directories unless
        --include-tests), counted from where the link and its target meet."""
        target = os.path.realpath(fpath)
        base = os.path.realpath(os.path.dirname(os.path.abspath(fpath)))
        try:
            common = os.path.commonpath([base, target])
        except ValueError:  # different drives on Windows
            return False
        return self._link_allowed(common, fpath)

    def _link_allowed(self, root_real: str, fpath: str) -> bool:
        """A symlinked file is read only if its target is inside the scanned
        tree and not inside a directory the walk itself would skip (.git,
        node_modules, and test directories unless --include-tests)."""
        target = os.path.realpath(fpath)
        if not _inside(root_real, target):
            return False
        skipped = _SKIP_DIRS if self.include_tests else _SKIP_DIRS | _TEST_DIRS
        parts = os.path.relpath(target, root_real).split(os.sep)
        if any(p in skipped for p in parts[:-1]):
            return False
        return self.include_tests or not _TEST_FILE.search(target)

    def _scan_one(self, fpath: str, result: ScanResult) -> None:
        if not self._selected(fpath):
            return
        try:
            content = _read_text(fpath)
        except (OSError, UnicodeError):
            return
        if content is None:
            return
        result.files_scanned += 1
        lines = content.splitlines()
        seen: set[tuple[str, int]] = set()
        for detector in self.detectors:
            try:
                for finding in detector.scan_file(fpath, content):
                    # One finding per rule and line: the report points at the
                    # line, and its size stays proportional to the file's.
                    key = (finding.rule_id, finding.line)
                    if key in seen:
                        continue
                    seen.add(key)
                    finding.snippet = _display_snippet(finding.snippet)
                    if self._suppressed(finding, lines):
                        result.suppressed += 1
                        continue
                    if self._is_baselined(finding):
                        result.suppressed += 1
                        continue
                    result.add(finding)
            except Exception:
                # A buggy detector must never abort the whole scan.
                continue

    @staticmethod
    def _suppressed(finding, lines: list[str]) -> bool:
        if finding.line <= 0 or finding.line > len(lines):
            return False
        m = _SUPPRESS.search(lines[finding.line - 1])
        if not m:
            return False
        rules = m.group(1)
        if not rules:
            return True
        wanted = {r.strip().upper() for r in rules.replace(",", " ").split()}
        return finding.rule_id.upper() in wanted
