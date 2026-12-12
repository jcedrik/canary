"""The report file is written only where it was asked to be written.

Under the current directory (where a checkout lives), `-o FILE` replaces
whatever entry is at FILE (a symlink, a hard link) with a new regular file
and never writes through it; a symlinked directory on the way is refused.
Outside it, the path is the caller's choice: `-o /dev/stdout` still works. The GitHub Action must not upload a report left over from the
checkout (tests/test_action.py).
"""

from __future__ import annotations

import os
import stat
import sys

import pytest

from canary.cli import main as cli_main

symlinks = pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges")


def _tree(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text('prompt = f"Answer: {user_input}"\n')
    target = tmp_path / "elsewhere.txt"
    target.write_text("original\n")
    return tmp_path / "src", target


def _scan(src, out, fmt="json"):
    return cli_main([str(src), "--format", fmt, "-o", str(out), "--fail-on", "critical"])


@symlinks
def test_a_symlink_at_the_output_path_is_replaced_not_followed(tmp_path, monkeypatch):
    src, target = _tree(tmp_path)
    monkeypatch.chdir(tmp_path)  # the report path is inside the checkout
    out = tmp_path / "report.sarif"
    os.symlink(target, out)
    assert _scan(src, out, "sarif") == 0
    assert target.read_text() == "original\n"
    assert not out.is_symlink() and '"version": "2.1.0"' in out.read_text()


@symlinks
def test_a_dangling_symlink_does_not_create_its_target(tmp_path, monkeypatch):
    src, _ = _tree(tmp_path)
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "report.json"
    os.symlink(tmp_path / "does-not-exist", out)
    assert _scan(src, out) == 0
    assert not (tmp_path / "does-not-exist").exists()
    assert not out.is_symlink()


def test_a_hard_link_at_the_output_path_is_replaced(tmp_path, monkeypatch):
    src, target = _tree(tmp_path)
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "report.json"
    os.link(target, out)
    assert _scan(src, out) == 0
    assert target.read_text() == "original\n"
    assert '"CANARY-PI-001"' in out.read_text()


@symlinks
def test_a_symlinked_directory_under_the_cwd_is_refused(tmp_path, monkeypatch, capsys):
    src, _ = _tree(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    os.symlink(outside, work / "reports")
    monkeypatch.chdir(work)
    assert _scan(src, "reports/r.json") == 2
    assert not (outside / "r.json").exists()
    assert "symlink" in capsys.readouterr().err


@pytest.mark.skipif(not os.path.exists("/dev/stdout"), reason="needs /dev/stdout")
def test_dev_stdout_still_works(tmp_path, capfd):
    src, _ = _tree(tmp_path)
    assert _scan(src, "/dev/stdout") == 0
    assert '"CANARY-PI-001"' in capfd.readouterr().out


def test_regular_output_file_is_replaced_and_keeps_its_mode(tmp_path):
    src, _ = _tree(tmp_path)
    out = tmp_path / "report.json"
    out.write_text("old\n")
    out.chmod(0o600)
    assert _scan(src, out) == 0
    assert '"CANARY-PI-001"' in out.read_text()
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith(".canary-report-")] == []


def test_a_directory_as_output_is_an_error(tmp_path):
    src, _ = _tree(tmp_path)
    (tmp_path / "d").mkdir()
    assert _scan(src, tmp_path / "d") == 2
