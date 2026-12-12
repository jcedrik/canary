"""A symlink must not make canary read a file outside the scanned tree.

A pull request can add `innocent.py -> /home/runner/...` (or any path outside
the checkout). canary used to open it and copy matching lines into the
report and the SARIF upload. Files are now read only if their real path is
inside the real path of the scanned directory; a symlink pointing outside is
skipped and counted.
"""

from __future__ import annotations

import json
import os
import sys

import pytest

from canary.cli import main as cli_main
from canary.scanner import Scanner

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="symlinks need privileges on Windows"
)

LEAK = 'logger.info("login %s", password)  # outside the scanned tree\n'


def _tree(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text(LEAK)
    repo = tmp_path / "repo"
    repo.mkdir()
    return outside, repo


def test_symlink_to_a_file_outside_the_root_is_not_read(tmp_path):
    outside, repo = _tree(tmp_path)
    os.symlink(outside / "secret.py", repo / "innocent.py")
    result = Scanner().scan_path(str(repo))
    assert result.findings == []
    assert result.files_scanned == 0
    assert result.skipped_symlinks == 1


def test_relative_symlink_escaping_the_root_is_not_read(tmp_path):
    outside, repo = _tree(tmp_path)
    (repo / "sub").mkdir()
    os.symlink(os.path.join("..", "..", "outside", "secret.py"), repo / "sub" / "a.py")
    assert Scanner().scan_path(str(repo)).findings == []


def test_symlink_inside_the_root_is_still_read(tmp_path):
    _, repo = _tree(tmp_path)
    (repo / "real.py").write_text(LEAK)
    os.symlink(repo / "real.py", repo / "alias.py")
    result = Scanner().scan_path(str(repo))
    assert len(result.findings) == 2
    assert result.skipped_symlinks == 0


def test_scan_root_given_through_a_symlink_still_works(tmp_path):
    _, repo = _tree(tmp_path)
    (repo / "real.py").write_text(LEAK)
    os.symlink(repo, tmp_path / "repo-link")
    assert len(Scanner().scan_path(str(tmp_path / "repo-link")).findings) == 1


def test_skipped_symlinks_are_reported(tmp_path, capsys):
    outside, repo = _tree(tmp_path)
    os.symlink(outside / "secret.py", repo / "innocent.py")
    cli_main([str(repo), "--format", "json", "--fail-on", "critical"])
    report = json.loads(capsys.readouterr().out)
    assert report["skipped_symlinks"] == 1
    assert "login" not in json.dumps(report)


def test_text_report_mentions_skipped_symlinks_even_without_findings(tmp_path, capsys):
    outside, repo = _tree(tmp_path)
    os.symlink(outside / "secret.py", repo / "innocent.py")
    cli_main([str(repo), "--fail-on", "critical"])
    out = capsys.readouterr().out
    assert "skipped 1 symlink(s) pointing outside the tree" in out
    assert "login" not in out
