"""A single-file scan path that is a symlink follows the same filters as a
symlink met while walking a directory: its target may not sit in a
directory the walk skips. A target elsewhere in the tree is read as before.
"""

from __future__ import annotations

import os

import pytest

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
