"""The scanner: walk a path, run every detector on every eligible file.

Kept deliberately simple. Binary files, vendored dependencies, and version
control directories are skipped. Each file is read once and handed to all
detectors, so adding a detector costs nothing here.
"""

from __future__ import annotations

import bisect
import codecs
import io
import itertools
import json
import os
import re
import stat
import warnings
from typing import List, Optional, Pattern, Tuple

# Importing the detectors package triggers registration of each detector.
from . import detectors  # noqa: F401  (side-effect import)
from .detectors import base
from .detectors.base import source_lines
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

# How much text the variant readings of one file may add up to, with its
# decodings (see Scanner._scan_readings): four times the largest file read.
_READING_BUDGET = 4 * _MAX_BYTES


def _display_snippet(snippet: str) -> str:
    """The snippet as reported: credential-shaped values masked first, then
    cut to _MAX_SNIPPET characters so a very long line cannot swell the
    report. Masking runs before the cut so no partial key is left, and once
    more after it: the cut can end a word where a value then looks like a
    credential, and a snippet read back from a report should come out the
    same. (Masking itself is not always idempotent: in the rare snippet where
    it is not, a baseline entry fails to match and the finding shows again,
    rather than being hidden.)
    """
    snippet = redact_secrets(snippet)
    if len(snippet) > _MAX_SNIPPET:
        snippet = redact_secrets(snippet[:_MAX_SNIPPET] + "\u2026")
    return snippet


def _read_bytes(fpath: str) -> Optional[bytes]:
    """Return the bytes of a regular file of at most _MAX_BYTES, else None.

    Anything else (a FIFO, a device, a socket) is not read: the type is
    checked on the open descriptor, and the read is bounded, so a file that
    is not what its name says, or that grows, cannot block or exhaust the
    scan.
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
    return data


def _utf8_text(data: bytes) -> str:
    """The file as UTF-8: undecodable bytes dropped, \r\n and \r read as \n,
    and a byte order mark at the start left out (it is not part of the text,
    and Python's parser refuses it)."""
    with io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="ignore") as fh:
        text = fh.read()
    return text[1:] if text.startswith("\ufeff") else text


def _read_text(fpath: str) -> Optional[str]:
    """The UTF-8 text of a file the scanner would read, else None."""
    data = _read_bytes(fpath)
    return None if data is None else _utf8_text(data)


# A reading is one text to analyse for a file, with, when its lines are not
# the file's own, the file line each of its lines starts on.
Reading = Tuple[str, Optional[List[int]]]

_NEWLINE = re.compile("\r\n|\r")
_NEWLINE_BYTES = re.compile(rb"\r\n|\r")
_LINE_FEED = re.compile("\n")
_BACKSLASH_AT_THE_END = re.compile(r"\\\n*\Z")
_ANY_LINE_END = re.compile("\r\n|\r|\n")


def _readings(fpath: str, data: bytes) -> list[Reading]:
    """Every text to analyse for one file, decodings first (see _plan)."""
    return _plan(fpath, data)[0]


def _plan(fpath: str, data: bytes) -> tuple[list[Reading], int]:
    """Every text to analyse for one file, and how many of them, at the
    start of the list, are decodings. The findings of all of them are
    merged, so a reading can only add findings.

    The first is always the file as UTF-8, which is all canary read before
    0.2.1. A Python file gets more when Python itself may read it otherwise:

    - with a coding declaration (PEP 263) naming another encoding, the file
      decoded with it, the two ways Python does (see _decoded_as);
    - with a NUL character, raw or decoded, the ways Python treats one (see
      _nul_readings);
    - ending with a backslash, the text without it.

    The decodings are the UTF-8 text and the declared ones (at most four);
    the rest are variants of them. Python's handling of all this differs
    between versions and between running a script and importing a module,
    and is not all documented. So this does not pick the one right reading:
    it analyses the plausible ones.
    """
    python = fpath.lower().endswith(".py")
    decoded: list[Reading] = [(_utf8_text(data), None)]
    through_codec = False
    if python:
        for encoding, head_end in _declared_encodings(data):
            decoded.extend(_decoded_as(data, encoding, head_end))
        # Any name but an exact UTF-8 spelling ("utf8" too) makes Python 3.10
        # read the lines after the declaration through the codec.
        through_codec = any(name != "utf-8" for name, _ in _declarations(data))
    per_text: list[list[Reading]] = []
    for text, starts in decoded:
        variants = _nul_readings(text, through_codec) if python else [(text, None)]
        if python:
            # Python 3.9 to 3.11 import a module whose last line ends with a
            # backslash and \r\n; every parser refuses the text read here.
            for variant, glued in list(variants):
                if _BACKSLASH_AT_THE_END.search(variant):
                    longer = None if glued is None else glued + glued[-1:]
                    variants.append((_BACKSLASH_AT_THE_END.sub("\n", variant), longer))
        mapped = []
        for variant, glued in variants:
            if starts is not None and glued is not None:
                glued = [starts[min(line, len(starts)) - 1] for line in glued]
            mapped.append((variant, starts if glued is None else glued))
        per_text.append(mapped)
    # Each decoded text first, then their variants by rank.
    readings: list[Reading] = []
    seen: set[str] = set()
    decodings = 0
    for rank in range(max(len(variants) for variants in per_text)):
        for variants in per_text:
            if rank < len(variants) and variants[rank][0] not in seen:
                seen.add(variants[rank][0])
                readings.append(variants[rank])
        if rank == 0:
            decodings = len(readings)
    return readings, decodings


# PEP 263, as Python's tokenizer applies it to the raw bytes: a comment in
# one of the first two lines (the second only if the first is blank or a
# comment), lines ending at \r\n, \r or \n.
_CODING_LINE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_BLANK_OR_COMMENT = re.compile(rb"^[ \t\f]*(?:#.*)?$")
_FIRST_LINES = re.compile(rb"([^\r\n]*(?:\r\n|\r|\n)?)([^\r\n]*(?:\r\n|\r|\n)?)")
_NUL_TO_LINE_END = re.compile(rb"\x00[^\r\n]*(?:\r\n|\r|\n)?")


def _normal_name(name: str) -> str:
    """Python's shortcut for the two common encodings (get_normal_name in its
    tokenizer): the first 12 characters, lowercased and with _ read as -,
    decide. A name that is, or starts with, a UTF-8 or Latin-1 spelling
    followed by "-" is that encoding, whatever follows."""
    head = name[:12].lower().replace("_", "-")
    if head == "utf-8" or head.startswith("utf-8-"):
        return "utf-8"
    latin1 = ("latin-1", "iso-8859-1", "iso-latin-1")
    if head in latin1 or head.startswith(tuple(n + "-" for n in latin1)):
        return "iso-8859-1"
    return name


def _declarations(data: bytes) -> list[tuple[str, int]]:
    """The encoding names a coding declaration may give, settled as Python
    settles them (_normal_name), each with the offset where the line
    holding the declaration ends.

    With a NUL in the first lines, interpreters that still run the file
    disagree on where its lines are, so the declaration is looked for in the
    lines as written and in the lines glued at each NUL (see _nul_readings).
    A file that starts with a byte order mark is UTF-8 for Python whatever
    it declares.
    """
    if data.startswith(codecs.BOM_UTF8):
        return []
    found: list[tuple[str, int]] = []
    views = [data]
    if b"\x00" in data:
        views.append(_NUL_TO_LINE_END.sub(b"", data))
    for view in views:
        first, second = _FIRST_LINES.match(view).groups()
        m, end = _CODING_LINE.match(first), len(first)
        if m is None and _BLANK_OR_COMMENT.match(first.rstrip(b"\r\n")):
            m, end = _CODING_LINE.match(second), len(first) + len(second)
        if m is None:
            continue
        if view is not data:  # the glued lines are not at these offsets
            end = _end_of_second_line(data)
        found.append((_normal_name(m.group(1).decode("ascii")), end))
    return found


def _declared_encodings(data: bytes) -> list[tuple[str, int]]:
    """The encodings, other than UTF-8, that a coding declaration may make
    Python decode this source with, each with the offset where the line
    holding the declaration ends."""
    found: list[tuple[str, int]] = []
    for name, end in _declarations(data):
        if name == "utf-8":
            continue
        try:
            info = codecs.lookup(name)
        except LookupError:
            continue
        # Python refuses a codec that is not a text encoding.
        if not getattr(info, "_is_text_encoding", True) or info.name == "utf-8":
            continue
        if info.name not in [found_name for found_name, _ in found]:
            found.append((info.name, end))
    return found


def _end_of_second_line(data: bytes) -> int:
    first, second = _FIRST_LINES.match(data).groups()
    return len(first) + len(second)


def _decode_lines(
    pieces: list[bytes], first_line: int, encoding: str, line_end: Pattern[str]
) -> Optional[Reading]:
    """The raw lines `pieces` (file lines `first_line` and on) decoded with
    `encoding`, and the file line each line of the result starts on, a line
    of the result ending where `line_end` matches.

    Decoding is strict, as Python's; where that fails, which is where Python
    refuses the file, undecodable bytes are dropped instead, so the reading
    is not lost to an error of this emulation. The decoder is fed one raw
    line at a time only to know which raw line each character came from; a
    decoder that holds text back gives a line number that is slightly off.
    A long line is fed in parts of 8192 bytes, as Python feeds it, so that a
    codec that is slow on long input (punycode) stays linear.
    """
    parts: list[bytes] = []
    line_of_part: list[int] = []
    for number, piece in enumerate(pieces):
        for at in range(0, max(len(piece), 1), _SCRIPT_CHUNK):
            parts.append(piece[at : at + _SCRIPT_CHUNK])
            line_of_part.append(number)
    for errors in ("strict", "ignore"):
        try:
            with warnings.catch_warnings():
                # unicode_escape warns about escapes it does not know.
                warnings.simplefilter("ignore")
                decoder = codecs.getincrementaldecoder(encoding)(errors)
                chunks = [decoder.decode(part) for part in parts]
                chunks.append(decoder.decode(b"", True))
        except (LookupError, ValueError):
            continue
        break
    else:
        return None
    text = "".join(chunks)
    ends = list(itertools.accumulate(len(chunk) for chunk in chunks))
    line_of_part.append(line_of_part[-1] if line_of_part else 0)
    last = len(line_of_part) - 1
    starts = [first_line]
    for match in line_end.finditer(text):
        part = min(bisect.bisect_right(ends, match.end()), last)
        starts.append(first_line + line_of_part[part])
    return text, starts


_SCRIPT_CHUNK = 8192  # bytes a text file reads at a time


class _Bytes(io.RawIOBase):
    """An unbuffered file over bytes, so that the buffered reader on top of
    it reads the way it reads a script file."""

    def __init__(self, data: bytes) -> None:
        self._data, self._at = data, 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        n = min(len(buffer), len(self._data) - self._at)
        buffer[:n] = self._data[self._at : self._at + n]
        self._at += n
        return n


def _script_decode(data: bytes, encoding: str) -> Optional[str]:
    """`data` decoded the way Python decodes a script after its declaration:
    a text file opened on it (universal newlines) reads it in chunks of 8192
    bytes, and a codec whose result depends on where a chunk ends (an escape
    or a label cut in two) reads it as Python does."""
    for errors in ("strict", "ignore"):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                raw = io.BufferedReader(_Bytes(data), 4096)
                fh = io.TextIOWrapper(raw, encoding=encoding, errors=errors, newline=None)
                return "".join(iter(fh.readline, ""))
        except (LookupError, ValueError):
            continue
    return None


def _decoded_as(data: bytes, encoding: str, head_end: int) -> list[Reading]:
    """A Python source decoded with its declared encoding, the two ways
    Python does it.

    Imported or compiled, the whole file is decoded in one call, after \r\n
    and \r have been read as \n in the bytes, and a NUL the decoding
    produces ends the module. A carriage return the decoding produces is a
    plain character for Python 3.9 to 3.11; for 3.12 too, unless a line feed
    follows it, which makes the two one line end; for 3.13, a line end. Two
    readings cover this: one with a carriage return before a line feed
    dropped and any other read as a space, one with every carriage return
    read as a line end. Python refuses to compile a file with a NUL byte,
    and a module declared in punycode (the line end it appends is not valid
    punycode), so those get no such reading.

    Run as a script, the lines up to the declaration are read as they are.
    The rest is read through a text file that starts on the last byte of the
    declaration line, and its first line is thrown away. So nothing the
    declaration line sets up (a shift sequence, a trailing backslash) carries
    over, and the encoding need not even read ASCII as ASCII; line ends are
    recognised after decoding (see _script_decode).

    The map back to file lines comes from decoding one raw line at a time.
    Where that gives another number of lines, or where a codec holds text
    back (idna, until a dot), it is approximate, possibly by several lines.
    """
    readings: list[Reading] = []
    lines_in_file = _NEWLINE_BYTES.sub(b"\n", data).count(b"\n") + 1
    if b"\x00" not in data and encoding != "punycode":
        normalized = _NEWLINE_BYTES.sub(b"\n", data)
        whole = _decode(normalized, encoding)
        if whole is not None:
            whole = whole.split("\x00", 1)[0]
            pieces = normalized.splitlines(keepends=True)
            texts = [(whole.replace("\r\n", "\n").replace("\r", " "), _LINE_FEED)]
            if "\r" in whole:
                texts.append((_NEWLINE.sub("\n", whole), _ANY_LINE_END))
            for text, line_end in texts:
                count = text.count("\n") + 1
                mapped = _decode_lines(pieces, 1, encoding, line_end)
                # A decoded NUL cut the text: the map of its lines comes first.
                starts = mapped[1][:count] if mapped is not None else []
                readings.append((text, _fit(starts, count, 1, lines_in_file)))
    head = _utf8_text(data[:head_end])
    head_lines = head.count("\n") + (0 if head.endswith("\n") or not head else 1)
    start = max(head_end - 1, 0)
    rest = _script_decode(data[start:], encoding)
    if rest is None:
        return readings
    thrown_away, line_end, kept = rest.partition("\n")
    if not head.endswith("\n"):
        head += "\n"
    mapped = _decode_lines(
        data[start:].splitlines(keepends=True), head_lines, encoding, _ANY_LINE_END
    )
    starts = mapped[1][1:] if mapped is not None else []
    starts = _fit(starts, kept.count("\n") + 1, head_lines + 1, lines_in_file)
    head_starts = [min(line, lines_in_file) for line in range(1, head_lines + 1)]
    readings.append((head + kept, head_starts + starts))
    return readings


def _fit(starts: list[int], count: int, first: int, last: int) -> list[int]:
    """A map of `count` lines: `starts` if it has that many, else lines
    counted on from `first`; no line past `last`, the file's last."""
    if len(starts) != count:
        starts = [first + i for i in range(count)]
    return [min(line, last) for line in starts]


def _decode(data: bytes, encoding: str) -> Optional[str]:
    """`data` in `encoding` in one call: strictly, as Python decodes; if that
    fails, which is where Python refuses the file, with undecodable bytes
    dropped, so the reading is not lost to an emulation error."""
    for errors in ("strict", "ignore"):
        try:
            with warnings.catch_warnings():
                # unicode_escape warns about escapes it does not know.
                warnings.simplefilter("ignore")
                return codecs.decode(data, encoding, errors)
        except (LookupError, ValueError):
            continue
    return None


def _nul_readings(text: str, through_codec: bool = False) -> list[Reading]:
    """The readings of a Python text that holds a NUL character.

    Python's parser refuses a NUL, which would leave the file without its
    syntax-based checks, and Python 3.12 and later refuse to run or import a
    file with a NUL byte. But:

    - Python 3.9 and 3.10 run such a script: they drop everything from a NUL
      to the end of its line and glue the next line on. When the NUL is the
      first character of its line, 3.10 also drops the indentation of the
      glued line; 3.9 keeps it.
    - A NUL that only appears once the file is decoded (`+AAA-` in UTF-7)
      ends the source of an imported module there, on every version.

    - When the file has a coding declaration (`through_codec`), Python 3.10
      reads the lines that follow it through the codec, and there a NUL
      drops the rest of its line but not the line end; the first one or two
      lines, read before it knew the encoding, are glued as above.

    So the text is analysed with each NUL read as a space, which keeps every
    line where it is, then cut at its first NUL, glued as 3.9 does, glued as
    3.10 does after a declaration (first one or two lines only) and glued as
    3.10 does without one. That order is the order of the scan budget
    (Scanner._scan_readings): the readings most likely to matter come first.
    A glued line is reported at the file line it starts on.
    """
    if "\x00" not in text:
        return [(text, None)]
    readings = [
        (text.replace("\x00", " "), None),
        (text[: text.index("\x00")], None),
        _glued_at_nul(text, strip_at_column_0=False),
    ]
    if through_codec:
        readings += [_glued_in_head(text, head_lines=1), _glued_in_head(text, head_lines=2)]
    readings.append(_glued_at_nul(text, strip_at_column_0=True))
    return readings


_NUL_TO_LINE_END_TEXT = re.compile("\x00[^\n]*")


def _glued_in_head(text: str, head_lines: int) -> Reading:
    """`text` as Python 3.10 reads a script with a coding declaration: the
    first `head_lines` lines glued at a NUL the way 3.10 glues them (and the
    lines a glue started there pulls in), every later NUL dropping only the
    rest of its line."""
    lines: list[str] = []
    starts: list[int] = []
    pieces: list[str] = []
    nothing_kept = True
    first = 0
    for number, line in enumerate(text.split("\n"), start=1):
        if number > head_lines and not pieces:
            lines.append(_NUL_TO_LINE_END_TEXT.sub("", line))
            starts.append(number)
            continue
        if not pieces:
            first = number
        elif nothing_kept:
            line = line.lstrip(" \t\f")
        cut = line.find("\x00")
        if cut >= 0:
            pieces.append(line[:cut])
            nothing_kept = nothing_kept and cut == 0
            continue
        pieces.append(line)
        lines.append("".join(pieces))
        starts.append(first)
        pieces, nothing_kept = [], True
    if pieces:
        lines.append("".join(pieces))
        starts.append(first)
    return "\n".join(lines), starts


_BUFSIZ = 8192  # the size Python 3.9 and 3.10 grow their line buffer by


def _glued_at_nul(text: str, strip_at_column_0: bool) -> Reading:
    """`text` as Python 3.9 (or, with `strip_at_column_0`, 3.10) reads it
    when it runs a script.

    A line is read into a buffer in parts: the first as long as the buffer
    allows (8191 bytes at first), the next ones 8191 bytes each, the buffer
    growing to hold them and staying that size for the lines that follow.
    Each part is kept up to its first NUL, and the line goes on until a part
    ends with a line end that was kept. So a NUL usually takes the rest of
    its line and the line end with it, and on a long line only the rest of
    its part. This follows the tokenizer for statements that fit on a line;
    inside a string or brackets left open over several lines it manages its
    buffer differently, which is not modelled.
    """
    lines: list[str] = []
    starts: list[int] = []  # the file line each glued line starts on
    kept: list[bytes] = []  # what is kept of the lines being glued
    held = 0  # bytes kept so far of the line being read
    room = _BUFSIZ  # the size of the buffer
    nothing_kept = True
    first = 0
    numbered = list(enumerate(text.split("\n"), start=1))
    for number, line in numbered:
        if not kept:
            first = number
        elif strip_at_column_0 and nothing_kept:
            line = line.lstrip(" \t\f")
        raw = line.encode("utf-8", "surrogatepass")
        if number < len(numbered):
            raw += b"\n"
        at = 0
        ended = False
        while not ended and (at < len(raw) or not raw):
            if kept:  # the line goes on: the buffer grows by one more part
                room = max(room, held + _BUFSIZ)
                size = _BUFSIZ - 1
            else:
                size = room - 1
            part = raw[at : at + size]
            at += max(len(part), 1)
            cut = part.find(b"\x00")
            if cut >= 0:
                part = part[:cut]
            ended = cut < 0 and (part.endswith(b"\n") or at >= len(raw))
            nothing_kept = nothing_kept and not part
            kept.append(part)
            held += len(part)
        if ended:
            lines.append(b"".join(kept).decode("utf-8", "ignore").rstrip("\n"))
            starts.append(first)
            kept, held, nothing_kept = [], 0, True
    if kept:  # the file ends inside a line cut at a NUL
        lines.append(b"".join(kept).decode("utf-8", "ignore"))
        starts.append(first)
    return "\n".join(lines), starts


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
            # A snippet from an older report (masked less or not at all, or
            # not cut) gets the same treatment, and so the same key.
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
            data = _read_bytes(fpath)
        except OSError:
            return
        if data is None:
            return
        self._scan_data(fpath, data, result)

    def scan_source(self, name: str, data: bytes) -> ScanResult:
        """Scan `data` as the content of a file called `name`, without reading
        or writing any file: the same rules, readings and masking as a file of
        that name and content met on disk. `name` picks the language and the
        test-file rule only. Content over the file size limit is refused with
        ValueError (a file that size on disk is skipped)."""
        if len(data) > _MAX_BYTES:
            raise ValueError(f"content is {len(data)} bytes; the limit is {_MAX_BYTES}")
        result = ScanResult()
        if self._selected(name):
            self._scan_data(name, data, result)
        return result

    def _scan_data(self, fpath: str, data: bytes, result: ScanResult) -> None:
        result.files_scanned += 1
        with warnings.catch_warnings():
            # Parsing scanned code can warn (an invalid escape in a string).
            # That is about the scanned code, not about this scan: it must
            # neither reach the log nor, with warnings as errors, stop a rule.
            warnings.simplefilter("ignore")
            readings, decodings = _plan(fpath, data)
            self._scan_readings(fpath, readings, decodings, result)

    def _scan_readings(
        self, fpath: str, readings: list[Reading], decodings: int, result: ScanResult
    ) -> None:
        seen: set[tuple] = set()
        last_line = len(source_lines(readings[0][0]))
        # Every decoding is analysed (at most four). The variants share what
        # is left of a budget of _READING_BUDGET characters for the file: a
        # variant that does not fit is skipped, and the file is counted as
        # partly analysed.
        budget = _READING_BUDGET - sum(len(text) for text, _ in readings[:decodings])
        skipped = False
        for index, (text, starts) in enumerate(readings):
            if index >= decodings:
                if len(text) > budget:
                    skipped = True
                    continue
                budget -= len(text)
            self._analyse(fpath, text, starts, last_line, seen, result)
        if skipped:
            result.partly_analysed += 1

    def _analyse(
        self,
        fpath: str,
        text: str,
        starts: Optional[List[int]],
        last_line: int,
        seen: set,
        result: ScanResult,
    ) -> None:
        """Run every detector on one reading; findings go to `result` at the
        file line they map to, once per rule and line across readings."""
        lines = source_lines(text)
        for detector in self.detectors:
            try:
                for finding in detector.scan_file(fpath, text):
                    own_line = finding.line  # in this reading
                    if starts and own_line > 0:
                        finding.line = starts[min(own_line, len(starts)) - 1]
                    finding.line = min(finding.line, last_line)
                    # One finding per rule and line: the report points at the
                    # line, and its size stays proportional to the file's.
                    # This also merges the readings of one file.
                    key: tuple = (finding.rule_id, finding.line)
                    if finding.line <= 0:  # not about one line
                        key += (finding.snippet,)
                    if key in seen:
                        continue
                    seen.add(key)
                    finding.snippet = _display_snippet(finding.snippet)
                    if self._suppressed(finding.rule_id, own_line, lines):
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
    def _suppressed(rule_id: str, line: int, lines: list[str]) -> bool:
        if line <= 0 or line > len(lines):
            return False
        m = _SUPPRESS.search(lines[line - 1])
        if not m:
            return False
        rules = m.group(1)
        if not rules:
            return True
        wanted = {r.strip().upper() for r in rules.replace(",", " ").split()}
        return rule_id.upper() in wanted
