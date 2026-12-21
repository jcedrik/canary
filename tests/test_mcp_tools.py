"""The MCP tools' logic (canary/mcp_tools.py), without the MCP SDK.

These run on every Python canary supports. tests/test_mcp_server.py talks to
the real server over stdio when the SDK is installed.
"""

from __future__ import annotations

import json
import os
import re
import socket
import sys
from pathlib import Path

import pytest

from canary import mcp_tools, rules
from canary.cli import main as cli_main
from canary.mcp_tools import ToolInputError

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = "examples/vulnerable_app/app.py"
FAKE_KEY = "sk-" + "proj-" + "Ab3Cd4Ef5G" * 4


_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def worst_first(findings: list) -> list:
    """The CLI's findings in the order the tools list them: worst first,
    file order within a severity."""
    return sorted(findings, key=lambda f: _RANK[f["severity"]], reverse=True)


def _cli_json(capsys, *args: str) -> dict:
    """The CLI's JSON report, findings in the tools' order."""
    capsys.readouterr()
    cli_main([*args, "--format", "json"])
    report = json.loads(capsys.readouterr().out)
    report["findings"] = worst_first(report["findings"])
    return report


def _without_note(report: dict) -> dict:
    return {k: v for k, v in report.items() if k != "note"}


# ---- scan_code ---------------------------------------------------------------


def test_scan_code_gives_the_cli_report_for_the_same_file(capsys, monkeypatch):
    monkeypatch.chdir(ROOT)
    code = (ROOT / EXAMPLE).read_text(encoding="utf-8")
    report = mcp_tools.scan_code(code, EXAMPLE)
    cli = _cli_json(capsys, EXAMPLE)
    assert report["total_findings"] == 5
    assert _without_note(report) == cli


def test_scan_code_applies_min_severity_as_the_cli_does(capsys, monkeypatch):
    monkeypatch.chdir(ROOT)
    code = (ROOT / EXAMPLE).read_text(encoding="utf-8")
    report = mcp_tools.scan_code(code, EXAMPLE, min_severity="high")
    assert _without_note(report) == _cli_json(capsys, EXAMPLE, "--min", "high")
    assert {f["severity"] for f in report["findings"]} == {"High", "Critical"}


def test_scan_code_masks_secrets():
    report = mcp_tools.scan_code(f'OPENAI_API_KEY = "{FAKE_KEY}"\n', "cfg.py")
    assert report["counts_by_rule"] == {"CANARY-SEC-001": 1}
    assert FAKE_KEY not in json.dumps(report)


def test_scan_code_reads_and_writes_no_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "agent.py").write_text('prompt = f"Answer: {user_input}"\n')
    report = mcp_tools.scan_code("x = 1\n", "agent.py")
    assert report["files_scanned"] == 1 and report["findings"] == []
    assert sorted(os.listdir(tmp_path)) == ["agent.py"]


def test_code_scanned_through_the_tools_is_never_executed(tmp_path):
    marker = tmp_path / "EXECUTED"
    code = (
        f'open({str(marker)!r}, "w").write("x")\n'
        f'__import__("os").system("touch {marker}2")\n'
        'prompt = f"Answer: {user_input}"\n'
    )
    assert mcp_tools.scan_code(code, "a.py")["counts_by_rule"] == {"CANARY-PI-001": 1}
    (tmp_path / "a.py").write_text(code)
    assert mcp_tools.scan_path("a.py", str(tmp_path))["counts_by_rule"] == {"CANARY-PI-001": 1}
    assert not marker.exists() and not (tmp_path / "EXECUTED2").exists()


def test_oversize_code_is_refused():
    limit = mcp_tools.MAX_CODE_BYTES
    with pytest.raises(ToolInputError, match="larger than"):
        mcp_tools.scan_code("#" * (limit + 1), "a.py")
    # Under the limit in characters, over it in UTF-8 bytes.
    with pytest.raises(ToolInputError, match="the limit is"):
        mcp_tools.scan_code("\u00e9" * (limit // 2 + 1), "a.py")


def test_code_at_the_size_limit_is_scanned():
    code = "# " + "x" * (mcp_tools.MAX_CODE_BYTES - 3) + "\n"
    assert len(code.encode()) == mcp_tools.MAX_CODE_BYTES
    assert mcp_tools.scan_code(code, "a.py")["files_scanned"] == 1


@pytest.mark.parametrize(
    "filename, message",
    [
        ("", "non-empty"),
        ("notes.txt", "scanned extension"),
        ("a\x00.py", "control"),
        ("a\n.py", "control"),
        ("a\u202e.py", "control"),
        ("x" * 300 + ".py", "longer than"),
    ],
)
def test_bad_filenames_are_refused(filename, message):
    with pytest.raises(ToolInputError, match=message):
        mcp_tools.scan_code("x = 1\n", filename)


def test_bad_min_severity_is_refused():
    with pytest.raises(ToolInputError, match="min_severity"):
        mcp_tools.scan_code("x = 1\n", "a.py", min_severity="urgent")


def test_a_test_file_name_is_skipped_unless_asked_as_in_the_cli():
    code = 'prompt = f"Answer: {user_input}"\n'
    skipped = mcp_tools.scan_code(code, "test_agent.py")
    assert skipped["files_scanned"] == 0 and "include_tests" in skipped["skipped"]
    scanned = mcp_tools.scan_code(code, "test_agent.py", include_tests=True)
    assert scanned["counts_by_rule"] == {"CANARY-PI-001": 1} and "skipped" not in scanned


def test_findings_listed_are_capped_and_the_counts_are_not():
    n = mcp_tools.MAX_FINDINGS + 50
    code = "".join(f'prompt{i} = f"x {{user_input}}"\n' for i in range(n))
    report = mcp_tools.scan_code(code, "many.py")
    assert report["total_findings"] == n == report["counts_by_rule"]["CANARY-PI-001"]
    assert len(report["findings"]) == mcp_tools.MAX_FINDINGS
    assert report["findings_omitted"] == 50


# ---- scan_path ---------------------------------------------------------------


def test_scan_path_gives_the_cli_report_with_paths_relative_to_the_root(capsys, monkeypatch):
    monkeypatch.chdir(ROOT)
    report = mcp_tools.scan_path("examples/vulnerable_app", str(ROOT))
    assert _without_note(report) == _cli_json(capsys, "examples/vulnerable_app")
    monkeypatch.chdir(ROOT / "examples")
    elsewhere = mcp_tools.scan_path(str(ROOT / "examples" / "vulnerable_app"), str(ROOT))
    assert [f["file_path"] for f in elsewhere["findings"]] == [EXAMPLE] * 5


@pytest.fixture
def workspace(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text('logger.info("login %s", password)\n')
    root = tmp_path / "ws"
    root.mkdir()
    (root / "app.py").write_text('prompt = f"Answer: {user_input}"\n')
    return root, outside


@pytest.mark.parametrize("path", ["..", "../outside", "../outside/secret.py", "../nothing_here"])
def test_paths_that_leave_the_root_are_refused(workspace, path):
    root, _ = workspace
    with pytest.raises(ToolInputError, match="outside the workspace"):
        mcp_tools.scan_path(path, str(root))


def test_absolute_paths_outside_the_root_are_refused(workspace):
    root, outside = workspace
    for path in (str(outside), str(outside / "secret.py"), str(outside / "missing.py"), "/"):
        with pytest.raises(ToolInputError, match="outside the workspace"):
            mcp_tools.scan_path(path, str(root))


def test_the_refusal_does_not_say_whether_an_outside_path_exists(workspace):
    root, outside = workspace
    messages = set()
    for path in (outside / "secret.py", outside / "missing.py"):
        with pytest.raises(ToolInputError) as err:
            mcp_tools.scan_path(str(path), str(root))
        messages.add(str(err.value))
    assert len(messages) == 1


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_links_that_leave_the_root_are_refused(workspace):
    root, outside = workspace
    os.symlink(outside, root / "linked_dir")
    os.symlink(outside / "secret.py", root / "linked.py")
    for path in ("linked_dir", "linked_dir/secret.py", "linked.py"):
        with pytest.raises(ToolInputError, match="outside the workspace"):
            mcp_tools.scan_path(path, str(root))
    # Scanning the root itself does not follow them either (scanner rules).
    report = mcp_tools.scan_path(".", str(root))
    assert report["counts_by_rule"] == {"CANARY-PI-001": 1}
    assert report["skipped_symlinks"] == 1


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_a_root_reached_through_a_link_still_works(workspace, tmp_path):
    root, _ = workspace
    os.symlink(root, tmp_path / "ws_link")
    report = mcp_tools.scan_path("app.py", str(tmp_path / "ws_link"))
    assert report["counts_by_rule"] == {"CANARY-PI-001": 1}
    assert report["findings"][0]["file_path"] == "app.py"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a FIFO")
def test_only_regular_files_and_directories_are_scanned(workspace):
    root, _ = workspace
    os.mkfifo(root / "pipe.py")
    with pytest.raises(ToolInputError, match="neither a regular file nor a directory"):
        mcp_tools.scan_path("pipe.py", str(root))


def test_missing_and_malformed_paths_are_refused(workspace):
    root, _ = workspace
    with pytest.raises(ToolInputError, match="not found"):
        mcp_tools.scan_path("missing.py", str(root))
    with pytest.raises(ToolInputError, match="non-empty"):
        mcp_tools.scan_path("", str(root))
    with pytest.raises(ToolInputError, match="control"):
        mcp_tools.scan_path("app.py\x00", str(root))
    with pytest.raises(ToolInputError, match="longer than"):
        mcp_tools.scan_path("a/" * 3000, str(root))


# ---- rules -------------------------------------------------------------------


def test_list_rules_lists_the_catalog():
    listed = mcp_tools.list_rules()["rules"]
    assert [r["id"] for r in listed] == rules.rule_ids()
    for rule in listed:
        assert set(rule) >= {"id", "title", "severity", "owasp", "owasp_title", "cwe", "why", "fix"}
    json.dumps(listed)  # plain JSON


def test_explain_rule():
    rule = mcp_tools.explain_rule("canary-ea-001")
    assert (rule["owasp"], rule["cwe"], rule["severity"]) == ("LLM06", "CWE-78", "High")
    with pytest.raises(ToolInputError, match="known ids: CANARY-PI-001"):
        mcp_tools.explain_rule("CANARY-NOPE-001")
    with pytest.raises(ToolInputError):
        mcp_tools.explain_rule("x" * 100)


# ---- no network --------------------------------------------------------------


def test_the_tools_work_without_network(monkeypatch, workspace):
    def no_network(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket.socket, "connect_ex", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    root, _ = workspace
    assert mcp_tools.scan_code('prompt = f"Answer: {user_input}"\n', "a.py")["total_findings"] == 1
    assert mcp_tools.scan_path(".", str(root))["total_findings"] == 1
    assert mcp_tools.list_rules()["rules"]
    assert mcp_tools.explain_rule("CANARY-PI-001")["owasp"] == "LLM01"


def test_the_readme_states_the_limits_the_code_applies():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    section = readme[readme.index("## Use from a coding agent (MCP)") : readme.index("## Example")]
    assert f"over {mcp_tools.MAX_CODE_BYTES:,} bytes" in section
    assert f"at most {mcp_tools.MAX_FINDINGS} findings" in section
    for tool in ("scan_code", "scan_path", "list_rules", "explain_rule"):
        assert f"| `{tool}` |" in section
    doc = (ROOT / "docs" / "THREAT_MODEL.md").read_text(encoding="utf-8")
    first, last = re.search(r"rows `(TM-M\d+)` to `(TM-M\d+)`", section).groups()
    for n in range(int(first[4:]), int(last[4:]) + 1):
        assert f"| TM-M{n} |" in doc
    assert f"| TM-M{int(last[4:]) + 1} |" not in doc


# ---- review fixes: ordering, text checks, display paths, budgets -------------


def test_the_cap_keeps_the_worst_findings():
    n = mcp_tools.MAX_FINDINGS + 50
    code = "".join(f'prompt{i} = f"x {{user_input}}"\n' for i in range(n))
    code += f'OPENAI_API_KEY = "{FAKE_KEY}"\n'  # the last line, the only Critical
    report = mcp_tools.scan_code(code, "many.py")
    assert report["total_findings"] == n + 1
    assert len(report["findings"]) == mcp_tools.MAX_FINDINGS
    assert report["findings"][0]["rule_id"] == "CANARY-SEC-001"
    assert report["findings"][0]["severity"] == "Critical"
    # Stable: within a severity, file order.
    lines = [f["line"] for f in report["findings"][1:]]
    assert lines == sorted(lines)


@pytest.mark.parametrize("path", ["\\\\host\\share\\x.py", "//host/share/x.py", "\\/host/x.py"])
def test_unc_and_double_slash_paths_are_refused_before_any_resolution(workspace, monkeypatch, path):
    root, _ = workspace
    calls = []
    real_realpath, real_stat = os.path.realpath, os.stat

    def realpath_spy(p, *args, **kwargs):
        if "host" in str(p):  # the root itself may be resolved: the server chose it
            calls.append(("realpath", p))
        return real_realpath(p, *args, **kwargs)

    def stat_spy(p, *args, **kwargs):
        if "host" in str(p):
            calls.append(("stat", p))
        return real_stat(p, *args, **kwargs)

    monkeypatch.setattr(os.path, "realpath", realpath_spy)
    monkeypatch.setattr(os, "stat", stat_spy)
    with pytest.raises(ToolInputError, match="outside the workspace"):
        mcp_tools.scan_path(path, str(root))
    monkeypatch.undo()
    assert calls == []


@pytest.mark.parametrize(
    "path, expected",
    [
        ("src\\a.py", "C:\\ws\\src\\a.py"),
        ("C:\\ws\\a.py", "C:\\ws\\a.py"),
        ("c:\\WS\\a.py", "c:\\WS\\a.py"),  # Windows paths ignore case
        ("D:\\ws\\a.py", None),  # another drive
        ("C:a.py", None),  # relative to C:'s current directory
        ("D:a.py", None),
        ("\\a.py", None),  # the root of the current drive
        ("\\\\host\\share\\a.py", None),
        ("//host/share/a.py", None),
        ("..\\a.py", None),
        ("src\\..\\..\\a.py", None),
    ],
)
def test_the_text_check_on_windows_paths(monkeypatch, path, expected):
    import ntpath
    import types

    fake_os = types.SimpleNamespace(name="nt", path=ntpath, sep="\\")
    monkeypatch.setattr(mcp_tools, "os", fake_os)
    got = mcp_tools._lexically_inside(path, "C:\\ws")
    if expected is None:
        assert got is None
    else:
        assert got is not None and ntpath.normcase(got) == ntpath.normcase(expected)


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_file_paths_are_never_absolute_host_paths(workspace, tmp_path):
    root, _ = workspace
    os.symlink(root, tmp_path / "ws_link")
    # The root spelled through a link, the path through the real directory.
    report = mcp_tools.scan_path(str(root / "app.py"), str(tmp_path / "ws_link"))
    assert [f["file_path"] for f in report["findings"]] == ["app.py"]
    assert mcp_tools._display_path("/elsewhere/deep/x.py", str(root)) == "x.py"


def _tree(root: Path, files: int) -> None:
    for i in range(files):
        (root / f"m{i:02}.py").write_text(f'prompt = f"Answer {i}: {{user_input}}"\n')


def test_scan_path_stops_at_the_file_budget(tmp_path, monkeypatch):
    _tree(tmp_path, 10)
    full = mcp_tools.scan_path(".", str(tmp_path))
    assert full["files_scanned"] == 10 and "truncated" not in full
    monkeypatch.setattr(mcp_tools, "MAX_FILES", 3)
    report = mcp_tools.scan_path(".", str(tmp_path))
    assert report["truncated"] is True
    assert "file budget" in report["truncated_reason"]
    assert report["files_scanned"] == 3 and report["total_findings"] == 3


def test_scan_path_stops_at_the_time_budget(tmp_path, monkeypatch):
    _tree(tmp_path, 10)
    monkeypatch.setattr(mcp_tools, "MAX_SECONDS", -1.0)
    report = mcp_tools.scan_path(".", str(tmp_path))
    assert report["truncated"] is True
    assert "time budget" in report["truncated_reason"]
    assert report["files_scanned"] == 0


def test_the_budgets_are_the_documented_ones():
    assert (mcp_tools.MAX_FILES, mcp_tools.MAX_SECONDS) == (20_000, 60.0)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "after 20,000 files or 60 seconds" in readme
