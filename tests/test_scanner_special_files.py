"""The scanner reads regular files only, and never more than its size limit.

A FIFO or a device can carry a scannable name (`a.py`). Opening a FIFO for
reading waits for a writer, and a device such as /dev/zero never ends, so
reading either would hang the scan or exhaust memory. The scans that could
hang run in a child process with a timeout and a memory cap, so a regression
fails the test instead of stalling the suite.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

import canary.scanner as scanner_mod
from canary.scanner import Scanner, _read_text

ROOT = Path(__file__).resolve().parents[1]

_CHILD = textwrap.dedent(
    """
    import sys
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    except (ImportError, ValueError, OSError):
        pass
    from canary.scanner import Scanner
    from canary.findings import ScanResult
    mode, path = sys.argv[1], sys.argv[2]
    s = Scanner()
    if mode == "dir":
        r = s.scan_path(path)
    else:
        r = ScanResult()
        s._scan_one(path, r)
    print(r.files_scanned)
    """
)


def _scan_in_child(mode: str, path: Path) -> int:
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    proc = subprocess.run(
        [sys.executable, "-c", _CHILD, mode, str(path)],
        capture_output=True,
        text=True,
        timeout=20,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    return int(proc.stdout.strip())


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_fifo_with_a_scannable_name_is_skipped(tmp_path):
    os.mkfifo(tmp_path / "a.py")
    (tmp_path / "b.py").write_text("x = 1\n")
    assert _scan_in_child("dir", tmp_path) == 1


@pytest.mark.skipif(not os.path.exists("/dev/zero"), reason="needs /dev/zero")
def test_device_is_not_read(tmp_path):
    # A directory scan already refuses links that leave the tree; this checks
    # the read itself, the last line of defence.
    link = tmp_path / "zero.py"
    link.symlink_to("/dev/zero")
    assert _scan_in_child("one", link) == 0


def test_size_limit_is_unchanged(tmp_path):
    limit = scanner_mod._MAX_BYTES
    (tmp_path / "at_limit.py").write_bytes(b"#" * limit)
    (tmp_path / "over_limit.py").write_bytes(b"#" * (limit + 1))
    result = Scanner().scan_path(str(tmp_path))
    assert result.files_scanned == 1


def test_read_is_bounded_even_if_size_is_misreported(tmp_path, monkeypatch):
    # A file that grows after it was measured: report a small size, keep
    # more bytes on disk, and check the read still stops at the limit.
    path = tmp_path / "big.py"
    path.write_bytes(b"#" * (scanner_mod._MAX_BYTES + 10))
    real_fstat = os.fstat

    class _Small:
        def __init__(self, st):
            self.st_mode = st.st_mode
            self.st_size = 0

    real_read = os.read
    read_total = []

    def counting_read(fd, n):
        chunk = real_read(fd, n)
        read_total.append(len(chunk))
        return chunk

    monkeypatch.setattr(scanner_mod.os, "fstat", lambda fd: _Small(real_fstat(fd)))
    monkeypatch.setattr(scanner_mod.os, "read", counting_read)
    assert _read_text(str(path)) is None
    assert sum(read_total) == scanner_mod._MAX_BYTES + 1


@pytest.mark.parametrize(
    "data",
    [
        b"a = 1\r\nb = 2\r\n",
        b"a = 1\rb = 2\r",
        b"ok \xff\xfe bad bytes\n",
        "café ‮ text\n".encode(),
        b"",
        b"a = 1\x1ab = 2\r\n",
    ],
)
def test_text_is_decoded_as_before(tmp_path, data):
    path = tmp_path / "f.py"
    path.write_bytes(data)
    with open(path, encoding="utf-8", errors="ignore") as fh:
        expected = fh.read()
    assert _read_text(str(path)) == expected
