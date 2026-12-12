"""A scan root reached through a symbolic link must stay in the workspace.

The workspace is $GITHUB_WORKSPACE when set (GitHub Actions), else the
current directory. A directory or file named inside it that resolves outside
it through a link is refused with exit code 2 and a clear message. A link that stays inside, and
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
    monkeypatch.delenv("PWD", raising=False)
    return ws, outside


def _files_scanned(capsys) -> int:
    return json.loads(capsys.readouterr().out)["files_scanned"]


def _refused(capsys, path: str, workspace=None) -> None:
    err = capsys.readouterr().err
    if workspace is None:
        assert f"canary: refusing to scan {path}: it leads outside the workspace (" in err
        assert ") through a symbolic link. Scan the target directly if that is intended." in err
    else:
        assert err == (
            f"canary: refusing to scan {path}: it leads outside the workspace "
            f"({workspace}) through a symbolic link. Scan the target directly if "
            "that is intended.\n"
        )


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


def test_message_names_the_absolute_workspace(layout, capsys):
    ws, outside = layout
    (ws / "out").symlink_to(outside, target_is_directory=True)
    assert main(["out", "--format", "json"]) == 2
    _refused(capsys, "out", workspace=os.getcwd())


def test_workspace_link_named_as_the_workspace_is_refused(layout, capsys, monkeypatch, tmp_path):
    # $GITHUB_WORKSPACE itself is a link, and the path is named through it.
    ws, outside = layout
    ws_alias = tmp_path / "ws_alias"
    ws_alias.symlink_to(ws, target_is_directory=True)
    (ws / "out").symlink_to(outside, target_is_directory=True)
    monkeypatch.setenv("GITHUB_WORKSPACE", str(ws_alias))
    arg = str(ws_alias / "out")
    assert main([arg, "--format", "json"]) == 2
    _refused(capsys, arg)


def test_path_named_through_another_alias_is_refused(layout, capsys, monkeypatch, tmp_path):
    # The workspace is named by its real path, the scan path through an alias.
    ws, outside = layout
    ws_alias = tmp_path / "ws_alias"
    ws_alias.symlink_to(ws, target_is_directory=True)
    (ws / "out").symlink_to(outside, target_is_directory=True)
    monkeypatch.setenv("GITHUB_WORKSPACE", str(ws))
    arg = str(ws_alias / "out" / "sub")
    assert main([arg, "--format", "json"]) == 2
    _refused(capsys, arg)


def test_current_directory_entered_through_the_link_is_refused(layout, capsys, monkeypatch):
    ws, outside = layout
    (ws / "out").symlink_to(outside, target_is_directory=True)
    monkeypatch.setenv("GITHUB_WORKSPACE", str(ws))
    monkeypatch.chdir(ws / "out")
    monkeypatch.setenv("PWD", str(ws / "out"))  # as a shell sets it after `cd out`
    assert main([".", "--format", "json"]) == 2
    _refused(capsys, ".")


def test_paths_from_an_aliased_current_directory_are_refused(layout, capsys, monkeypatch, tmp_path):
    ws, outside = layout
    ws_alias = tmp_path / "ws_alias"
    ws_alias.symlink_to(ws, target_is_directory=True)
    (ws / "out").symlink_to(outside, target_is_directory=True)
    monkeypatch.chdir(ws_alias)
    monkeypatch.setenv("PWD", str(ws_alias))
    assert main(["out", "--format", "json"]) == 2
    _refused(capsys, "out")
    assert main([str(ws_alias / "out"), "--format", "json"]) == 2


def test_leaving_the_workspace_without_a_link_is_scanned(layout, capsys):
    # `..` from the workspace root goes outside it, but not through a link.
    assert main(["..", "--format", "json"]) == 0
    assert _files_scanned(capsys) == 2


def test_missing_github_workspace_falls_back_to_the_current_directory(
    layout, capsys, monkeypatch, tmp_path
):
    ws, outside = layout
    (ws / "out").symlink_to(outside, target_is_directory=True)
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path / "missing"))
    assert main(["out", "--format", "json"]) == 2
    _refused(capsys, "out", workspace=os.getcwd())


def test_link_outside_the_workspace_named_by_the_caller_is_scanned(layout, capsys, tmp_path):
    # Like /tmp -> /private/tmp on macOS: a link that is not in the workspace.
    _, outside = layout
    (tmp_path / "elsewhere").symlink_to(outside, target_is_directory=True)
    assert main([str(tmp_path / "elsewhere" / "sub"), "--format", "json"]) == 0
    assert _files_scanned(capsys) == 1


def test_relative_github_workspace_is_shown_as_an_absolute_path(layout, capsys, monkeypatch):
    ws, outside = layout
    (ws / "out").symlink_to(outside, target_is_directory=True)
    monkeypatch.setenv("GITHUB_WORKSPACE", ".")
    assert main(["out", "--format", "json"]) == 2
    _refused(capsys, "out", workspace=os.getcwd())


def test_link_that_leaves_and_comes_back_inside_is_scanned(layout, capsys):
    ws, outside = layout
    (ws / "out").symlink_to(outside, target_is_directory=True)
    (outside / "back").symlink_to(ws / "src", target_is_directory=True)
    assert main(["out/back", "--format", "json"]) == 0
    assert _files_scanned(capsys) == 1


def test_inside_link_then_dotdot_out_is_scanned(layout, capsys):
    # The link stays inside; leaving happens through `..`, not the link.
    ws, _ = layout
    (ws / "alias").symlink_to(ws / "src", target_is_directory=True)
    assert main(["alias/../..", "--format", "json"]) == 0
    assert _files_scanned(capsys) == 2


def test_relative_and_chained_link_targets_are_refused(layout, capsys):
    ws, _ = layout
    (ws / "out").symlink_to(os.path.join("..", "outside"), target_is_directory=True)
    (ws / "chain").symlink_to("out", target_is_directory=True)
    for arg in ("out", "chain", "chain/sub", "../ws/out", "src/../out"):
        assert main([arg, "--format", "json"]) == 2, arg
        _refused(capsys, arg)


@pytest.mark.parametrize("pwd", ["src", "."])
def test_pwd_that_is_not_the_current_directory_is_ignored(layout, capsys, monkeypatch, pwd):
    # A stale or relative $PWD must not become the base for relative paths.
    ws, outside = layout
    (ws / "out").symlink_to(outside, target_is_directory=True)
    monkeypatch.setenv("PWD", str(ws / pwd) if pwd == "src" else pwd)
    assert main(["out", "--format", "json"]) == 2
    _refused(capsys, "out")


def test_containment_is_by_identity_not_spelling(layout, tmp_path):
    # An alias spelling of the workspace (as a bind mount or a different
    # letter case would give) is still inside it.
    import canary.cli as cli

    ws, outside = layout
    ws_alias = tmp_path / "ws_alias"
    ws_alias.symlink_to(ws, target_is_directory=True)
    top = os.stat(ws)
    assert cli._same_or_inside(str(ws_alias / "src"), top)
    assert cli._same_or_inside(str(ws_alias / "src" / "missing"), top)
    assert not cli._same_or_inside(str(outside / "sub"), top)


@pytest.mark.parametrize("failure", ["no inode", "unreadable"])
def test_containment_falls_back_to_paths(layout, monkeypatch, failure):
    import canary.cli as cli

    ws, outside = layout
    real_stat = os.stat

    def fake_stat(p, *a, **k):
        if os.path.realpath(p) != os.path.realpath(ws):
            return real_stat(p, *a, **k)
        if failure == "unreadable":
            raise PermissionError(p)
        st = real_stat(p, *a, **k)
        return os.stat_result((st.st_mode, 0) + tuple(st)[2:])

    monkeypatch.setattr(cli.os, "stat", fake_stat)
    inside = cli._inside_workspace(str(ws))
    monkeypatch.undo()
    assert inside(os.path.realpath(ws / "src"))
    assert not inside(os.path.realpath(outside / "sub"))


# Single-file scan paths follow the same rule.


def test_file_link_leading_outside_is_refused(layout, capsys):
    ws, outside = layout
    (ws / "f.py").symlink_to(outside / "sub" / "a.py")
    assert main(["f.py", "--format", "json"]) == 2
    _refused(capsys, "f.py", workspace=os.getcwd())


def test_file_reached_through_a_directory_link_is_refused(layout, capsys):
    ws, outside = layout
    (ws / "out").symlink_to(outside, target_is_directory=True)
    for arg in ("out/sub/a.py", str(ws / "out" / "sub" / "a.py")):
        assert main([arg, "--format", "json"]) == 2, arg
        _refused(capsys, arg)


def test_file_link_with_a_relative_target_is_refused(layout, capsys):
    ws, _ = layout
    (ws / "f.py").symlink_to(os.path.join("..", "outside", "sub", "a.py"))
    assert main(["f.py", "--format", "json"]) == 2
    _refused(capsys, "f.py")


def test_file_link_inside_the_workspace_is_scanned(layout, capsys):
    ws, _ = layout
    (ws / "f.py").symlink_to(ws / "src" / "a.py")
    assert main(["f.py", "--format", "json"]) == 0
    assert _files_scanned(capsys) == 1


def test_regular_file_is_scanned(layout, capsys):
    assert main(["src/a.py", "--format", "json"]) == 0
    assert _files_scanned(capsys) == 1


def test_file_named_outside_the_workspace_is_scanned(layout, capsys):
    _, outside = layout
    assert main([str(outside / "sub" / "a.py"), "--format", "json"]) == 0
    assert _files_scanned(capsys) == 1


def test_file_link_to_a_link_leading_outside_is_refused(layout, capsys):
    ws, outside = layout
    (ws / "f.py").symlink_to(outside / "sub" / "a.py")
    (ws / "chain.py").symlink_to("f.py")
    assert main(["chain.py", "--format", "json"]) == 2
    _refused(capsys, "chain.py")


def test_file_link_that_leaves_and_comes_back_is_scanned(layout, capsys):
    ws, outside = layout
    (outside / "back.py").symlink_to(ws / "src" / "a.py")
    (ws / "f.py").symlink_to(outside / "back.py")
    assert main(["f.py", "--format", "json"]) == 0
    assert _files_scanned(capsys) == 1
