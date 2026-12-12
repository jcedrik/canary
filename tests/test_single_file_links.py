"""A single-file scan path that is a symlink follows the same filters as a
symlink met while walking a directory: its target may not sit in a
directory the walk skips. A target elsewhere in the tree is read as before.
"""

from __future__ import annotations

import json
import os

import pytest

from canary.cli import main
from canary.scanner import Scanner

pytestmark = pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")


@pytest.fixture
def tree(tmp_path):
    for d in (".git", "node_modules/pkg", "tests", "lib", "src"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / ".git" / "config").write_text("x = 1\n")
    (tmp_path / "node_modules" / "pkg" / "m.py").write_text("x = 1\n")
    (tmp_path / "tests" / "t.py").write_text("x = 1\n")
    (tmp_path / "lib" / "a.py").write_text("x = 1\n")
    return tmp_path


def _scan(path, include_tests=False):
    r = Scanner(include_tests=include_tests).scan_path(str(path))
    return r.files_scanned, r.skipped_symlinks


@pytest.mark.parametrize(
    "target",
    [".git/config", "node_modules/pkg/m.py", "tests/t.py"],
)
def test_link_into_a_skipped_directory_is_not_read(tree, target):
    link = tree / "src" / "x.py"
    link.symlink_to(tree / target)
    assert _scan(link) == (0, 1)


def test_include_tests_allows_a_link_into_tests(tree):
    link = tree / "src" / "x.py"
    link.symlink_to(tree / "tests" / "t.py")
    assert _scan(link, include_tests=True) == (1, 0)


@pytest.mark.parametrize("target", ["lib/a.py", "src/b.py"])
def test_link_to_a_file_elsewhere_in_the_tree_is_read(tree, target):
    (tree / "src" / "b.py").write_text("x = 1\n")
    link = tree / "src" / "x.py"
    link.symlink_to(os.path.relpath(tree / target, tree / "src"))
    assert _scan(link) == (1, 0)


def test_regular_file_is_read(tree):
    assert _scan(tree / "lib" / "a.py") == (1, 0)


def test_directory_walk_and_single_file_agree(tree):
    link = tree / "src" / "x.py"
    link.symlink_to(tree / ".git" / "config")
    walk = Scanner().scan_path(str(tree / "src"))
    assert walk.skipped_symlinks == 1
    assert _scan(link) == (0, 1)


@pytest.mark.parametrize("parent", ["tests", "build", "docs"])
@pytest.mark.parametrize("nested", [True, False])
def test_repo_under_a_directory_with_a_skipped_name_still_works(tmp_path, parent, nested):
    # nested: <parent>/repo/{src,lib}; flat: the repo root itself is <parent>.
    repo = tmp_path / parent / "repo" if nested else tmp_path / parent
    (repo / "lib").mkdir(parents=True)
    (repo / "src").mkdir()
    (repo / "lib" / "a.py").write_text("x = 1\n")
    link = repo / "src" / "x.py"
    link.symlink_to(os.path.join("..", "lib", "a.py"))
    assert _scan(link) == (1, 0)
    # The same repo reached through a symlinked ancestor.
    alias = tmp_path / "alias"
    alias.symlink_to(repo, target_is_directory=True)
    assert _scan(alias / "src" / "x.py") == (1, 0)


def test_cli_reports_a_skipped_single_file_link(tree, capsys, monkeypatch):
    monkeypatch.chdir(tree)
    monkeypatch.delenv("GITHUB_WORKSPACE", raising=False)
    (tree / "src" / "x.py").symlink_to(tree / ".git" / "config")
    assert main(["src/x.py", "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert (report["files_scanned"], report["skipped_symlinks"]) == (0, 1)
    main(["src/x.py"])
    assert "skipped 1 symlink(s) to files outside the tree or in skipped directories" in (
        capsys.readouterr().out
    )
