"""The report file is written only where it was asked to be written.

`-o FILE` must create or replace FILE itself, never a file that FILE points
to, and the GitHub Action must not upload a report file left over from the
checkout when the scan does not produce one.
"""

from __future__ import annotations

import os
import sys

import pytest

from canary.cli import main as cli_main

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges")


def _tree(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text('prompt = f"Answer: {user_input}"\n')
    target = tmp_path / "elsewhere.txt"
    target.write_text("original\n")
    return tmp_path / "src", target


def test_output_path_that_is_a_symlink_is_refused(tmp_path, capsys):
    src, target = _tree(tmp_path)
    out = tmp_path / "report.sarif"
    os.symlink(target, out)
    code = cli_main([str(src), "--format", "sarif", "-o", str(out), "--fail-on", "critical"])
    assert code == 2
    assert target.read_text() == "original\n"
    assert "symlink" in capsys.readouterr().err


def test_dangling_symlink_output_is_refused(tmp_path):
    src, _ = _tree(tmp_path)
    out = tmp_path / "report.sarif"
    os.symlink(tmp_path / "does-not-exist", out)
    assert cli_main([str(src), "--format", "json", "-o", str(out), "--fail-on", "critical"]) == 2
    assert not (tmp_path / "does-not-exist").exists()


def test_regular_output_file_is_written_and_replaced(tmp_path):
    src, _ = _tree(tmp_path)
    out = tmp_path / "report.json"
    out.write_text("old\n")
    assert cli_main([str(src), "--format", "json", "-o", str(out), "--fail-on", "critical"]) == 0
    assert '"CANARY-PI-001"' in out.read_text()
    assert not out.is_symlink()
