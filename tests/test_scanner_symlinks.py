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
    result = Scanner().scan_path(str(repo))
    assert result.findings == [] and result.skipped_symlinks == 1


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
    assert "skipped 1 symlink(s) to files outside the tree or in skipped directories" in out
    assert "login" not in out


def test_symlink_chain_escaping_the_root_is_not_read(tmp_path):
    outside, repo = _tree(tmp_path)
    os.symlink(outside / "secret.py", repo / "hop.py")
    os.symlink(repo / "hop.py", repo / "a.py")
    result = Scanner().scan_path(str(repo))
    assert result.findings == [] and result.skipped_symlinks == 2


def test_sibling_directory_with_the_same_prefix_is_outside(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    sibling = tmp_path / "repo2"
    sibling.mkdir()
    (sibling / "secret.py").write_text(LEAK)
    os.symlink(sibling / "secret.py", repo / "a.py")
    result = Scanner().scan_path(str(repo))
    assert result.findings == [] and result.skipped_symlinks == 1


def test_in_tree_alias_is_read_when_the_root_is_given_through_a_symlink(tmp_path):
    _, repo = _tree(tmp_path)
    (repo / "real.py").write_text(LEAK)
    os.symlink(repo / "real.py", repo / "alias.py")
    os.symlink(repo, tmp_path / "repo-link")
    result = Scanner().scan_path(str(tmp_path / "repo-link"))
    assert len(result.findings) == 2 and result.skipped_symlinks == 0


@pytest.mark.parametrize("suffix", ["/", "/sub/.."])
def test_root_spelled_with_slash_or_dotdot(tmp_path, suffix):
    outside, repo = _tree(tmp_path)
    (repo / "sub").mkdir()
    os.symlink(outside / "secret.py", repo / "a.py")
    result = Scanner().scan_path(str(repo) + suffix)
    assert result.findings == [] and result.skipped_symlinks == 1


@pytest.mark.parametrize("skipped_dir", [".git", "node_modules", "tests"])
def test_symlink_into_a_directory_the_walk_skips_is_not_read(tmp_path, skipped_dir):
    _, repo = _tree(tmp_path)
    (repo / skipped_dir).mkdir()
    (repo / skipped_dir / "config.py").write_text(LEAK)
    os.symlink(repo / skipped_dir / "config.py", repo / "cfg.py")
    result = Scanner().scan_path(str(repo))
    assert result.findings == [] and result.skipped_symlinks == 1


def test_symlink_into_tests_is_read_with_include_tests(tmp_path):
    _, repo = _tree(tmp_path)
    (repo / "tests").mkdir()
    (repo / "tests" / "helper.py").write_text(LEAK)
    os.symlink(repo / "tests" / "helper.py", repo / "cfg.py")
    result = Scanner(include_tests=True).scan_path(str(repo))
    assert len(result.findings) == 2 and result.skipped_symlinks == 0


def test_escaping_link_that_would_not_be_read_anyway_is_not_counted(tmp_path):
    outside, repo = _tree(tmp_path)
    os.symlink(outside / "secret.py", repo / "README.md")
    assert Scanner().scan_path(str(repo)).skipped_symlinks == 0
