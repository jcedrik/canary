"""A scan root reached through a symbolic link must stay in the workspace.

The workspace is $GITHUB_WORKSPACE when set (GitHub Actions), else the
current directory. A directory named inside it that resolves outside it is
refused with exit code 2 and a clear message. A link that stays inside, and
a path the caller names outside the workspace, are scanned as before.
"""

from __future__ import annotations

import json
import os

import pytest

from canary.cli import main

pytestmark = pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")


@pytest.fixture
def layout(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    for d in (ws / "src", outside / "sub"):
        d.mkdir(parents=True)
        (d / "a.py").write_text("x = 1\n")
    monkeypatch.chdir(ws)
    monkeypatch.delenv("GITHUB_WORKSPACE", raising=False)
    return ws, outside


def _files_scanned(capsys) -> int:
    return json.loads(capsys.readouterr().out)["files_scanned"]


def _refused(capsys, path: str) -> None:
    err = capsys.readouterr().err
    assert f"refusing to scan {path}" in err
    assert "symbolic link" in err and "outside the workspace" in err


@pytest.mark.parametrize("arg", ["out", "out/", "out/sub", "out/sub/.."])
def test_link_leading_outside_is_refused(layout, capsys, arg):
    ws, outside = layout
    (ws / "out").symlink_to(outside, target_is_directory=True)
    assert main([arg, "--format", "json"]) == 2
    _refused(capsys, arg)


def test_absolute_path_through_the_link_is_refused(layout, capsys):
    ws, outside = layout
    (ws / "out").symlink_to(outside, target_is_directory=True)
    arg = str(ws / "out")
    assert main([arg, "--format", "json"]) == 2
    _refused(capsys, arg)


def test_link_inside_the_workspace_is_scanned(layout, capsys):
    ws, _ = layout
    (ws / "alias").symlink_to(ws / "src", target_is_directory=True)
    assert main(["alias", "--format", "json"]) == 0
    assert _files_scanned(capsys) == 1


def test_path_named_outside_the_workspace_is_scanned(layout, capsys):
    _, outside = layout
    assert main([str(outside / "sub"), "--format", "json"]) == 0
    assert _files_scanned(capsys) == 1


def test_github_workspace_sets_the_boundary(layout, capsys, monkeypatch, tmp_path):
    ws, outside = layout
    (ws / "out").symlink_to(outside, target_is_directory=True)
    # The workspace is the whole tmp dir: the link stays inside it.
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))
    assert main(["out", "--format", "json"]) == 0
    assert _files_scanned(capsys) == 1
    # The workspace is ws/src: the link now leads outside it.
    monkeypatch.setenv("GITHUB_WORKSPACE", str(ws / "src"))
    monkeypatch.chdir(ws / "src")
    (ws / "src" / "up").symlink_to(ws, target_is_directory=True)
    assert main(["up", "--format", "json"]) == 2
    _refused(capsys, "up")


def test_workspace_reached_through_a_link(layout, capsys, monkeypatch, tmp_path):
    ws, _ = layout
    ws_alias = tmp_path / "ws_alias"
    ws_alias.symlink_to(ws, target_is_directory=True)
    monkeypatch.setenv("GITHUB_WORKSPACE", str(ws_alias))
    assert main([str(ws_alias / "src"), "--format", "json"]) == 0
    assert _files_scanned(capsys) == 1


def test_escape_is_refused_when_the_workspace_is_named_through_a_link(
    layout, capsys, monkeypatch, tmp_path
):
    ws, outside = layout
    ws_alias = tmp_path / "ws_alias"
    ws_alias.symlink_to(ws, target_is_directory=True)
    (ws / "out").symlink_to(outside, target_is_directory=True)
    monkeypatch.setenv("GITHUB_WORKSPACE", str(ws_alias))
    # The current directory is the real ws, so "out" is named by its real path.
    assert main(["out", "--format", "json"]) == 2
    _refused(capsys, "out")
