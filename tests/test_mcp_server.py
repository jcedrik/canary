"""canary-mcp, the MCP server (canary/mcp_server.py).

Without the MCP SDK, canary-mcp must say how to install it. With it, the
server is started as a coding agent starts it (a subprocess speaking
JSON-RPC over stdio) with every network call blocked, and asked to list and
call its tools. The JSON-RPC messages are written by hand rather than with
the SDK's client, so the test is the same for both SDK major versions.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from canary import mcp_server, mcp_tools
from canary.cli import main as cli_main
from tests.test_mcp_tools import worst_first

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = "examples/vulnerable_app/app.py"

_SDK_MODULES = [
    "mcp",
    "mcp.server",
    "mcp.server.mcpserver",
    "mcp.server.mcpserver.exceptions",
    "mcp.server.fastmcp",
    "mcp.server.fastmcp.exceptions",
    "mcp.types",
]


def test_without_the_extra_canary_mcp_says_how_to_install_it(monkeypatch, capsys):
    for name in _SDK_MODULES:
        monkeypatch.setitem(sys.modules, name, None)  # import fails
    assert mcp_server.main([]) == 2
    err = capsys.readouterr().err
    assert 'pip install "canary-sast[mcp]"' in err and "Python 3.10" in err


def test_a_root_that_is_not_a_directory_is_refused(tmp_path, capsys):
    assert mcp_server.main(["--root", str(tmp_path / "missing")]) == 2
    assert "not a directory" in capsys.readouterr().err


def test_the_entry_point_is_declared():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'canary-mcp = "canary.mcp_server:cli"' in pyproject
    assert "mcp = [\"mcp>=1.23.0,<3; python_version >= '3.10'\"]" in pyproject


# ---- the real server, over stdio ---------------------------------------------

# Run the server with every way of opening a network connection replaced by
# one that fails loudly: the scan must not need any.
_BLOCK_NETWORK_AND_RUN = """
import socket, sys
def no_network(*args, **kwargs):
    raise OSError("network access attempted")
socket.socket.connect = no_network
socket.socket.connect_ex = no_network
socket.create_connection = no_network
socket.getaddrinfo = no_network
from canary.mcp_server import cli
cli()
"""


class Server:
    def __init__(self, root: Path, prelude: str = "") -> None:
        script = prelude + _BLOCK_NETWORK_AND_RUN
        self.proc = subprocess.Popen(
            [sys.executable, "-c", script, "--root", str(root)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(root),
            text=True,
            encoding="utf-8",
        )
        self._id = 0
        init = self.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "canary-tests", "version": "0"},
            },
        )
        assert init["result"]["serverInfo"]["name"] == "canary", init
        self.notify("notifications/initialized")

    def notify(self, method: str) -> None:
        self._send({"jsonrpc": "2.0", "method": method})

    def _send(self, message: dict) -> None:
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        message = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            message["params"] = params
        self._send(message)
        while True:
            line = self.proc.stdout.readline()
            assert line, self.proc.stderr.read()
            reply = json.loads(line)  # stdout carries JSON-RPC only
            if reply.get("id") == self._id:
                return reply

    def call(self, tool: str, **arguments) -> dict:
        return self.request("tools/call", {"name": tool, "arguments": arguments})["result"]

    def close(self) -> str:
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=30)
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
        err = self.proc.stderr.read()
        self.proc.stdout.close()
        self.proc.stderr.close()
        return err


def _structured(result: dict) -> dict:
    assert not result.get("isError"), result
    data = result.get("structuredContent")
    text = json.loads(result["content"][0]["text"])
    if data is not None:
        assert data == text
    return text


@pytest.fixture(scope="module")
def server():
    pytest.importorskip("mcp", reason="needs the mcp extra")
    srv = Server(ROOT)
    yield srv
    err = srv.close()
    assert "network access attempted" not in err


def test_the_server_lists_four_read_only_tools(server):
    tools = server.request("tools/list")["result"]["tools"]
    assert sorted(t["name"] for t in tools) == [
        "explain_rule",
        "list_rules",
        "scan_code",
        "scan_path",
    ]
    for tool in tools:
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["destructiveHint"] is False
        assert tool["annotations"]["openWorldHint"] is False
        assert tool["description"]
    scan_path = next(t for t in tools if t["name"] == "scan_path")
    budgets = f"{mcp_tools.MAX_FILES:,} files or {mcp_tools.MAX_SECONDS:g} seconds"
    assert budgets in " ".join(scan_path["description"].split())
    scan_code = next(t for t in tools if t["name"] == "scan_code")
    assert sorted(scan_code["inputSchema"]["required"]) == ["code", "filename"]


def test_scan_code_over_mcp_gives_the_cli_findings(server, capsys, monkeypatch):
    monkeypatch.chdir(ROOT)
    code = (ROOT / EXAMPLE).read_text(encoding="utf-8")
    report = _structured(server.call("scan_code", code=code, filename=EXAMPLE))
    capsys.readouterr()
    cli_main([EXAMPLE, "--format", "json"])
    cli = json.loads(capsys.readouterr().out)
    assert report["findings"] == worst_first(cli["findings"])
    assert [f["severity"] for f in report["findings"]] == [
        "Critical",
        "High",
        "High",
        "Medium",
        "Low",
    ]
    assert report["counts_by_rule"] == cli["counts_by_rule"]
    assert report["total_findings"] == 5


def test_scan_path_over_mcp(server):
    report = _structured(server.call("scan_path", path="examples/vulnerable_app"))
    assert report["files_scanned"] == 1
    assert {f["file_path"] for f in report["findings"]} == {EXAMPLE}


def test_path_escape_is_refused_over_mcp(server):
    for path in ("..", "/", "../../etc/passwd"):
        result = server.call("scan_path", path=path)
        assert result["isError"] is True
        assert "outside the workspace" in result["content"][0]["text"]


def test_oversize_code_is_refused_over_mcp(server):
    result = server.call("scan_code", code="#" * (mcp_tools.MAX_CODE_BYTES + 1), filename="big.py")
    assert result["isError"] is True
    assert "larger than" in result["content"][0]["text"]


def test_rules_over_mcp(server):
    rules = _structured(server.call("list_rules"))["rules"]
    assert len(rules) == 11
    rule = _structured(server.call("explain_rule", rule_id="CANARY-PI-001"))
    assert (rule["owasp"], rule["cwe"]) == ("LLM01", "CWE-94")
    bad = server.call("explain_rule", rule_id="nope")
    assert bad["isError"] is True and "known ids" in bad["content"][0]["text"]


# ---- review fixes: errors, default root, a scan does not block the server ----


class _ToolError(Exception):
    pass


def test_an_unexpected_error_is_reported_without_its_details(capsys):
    def crash():
        raise RuntimeError("detail that must not reach the caller: /home/someone/secret.py")

    with pytest.raises(_ToolError) as err:
        mcp_server.guarded(_ToolError, crash)
    assert str(err.value) == mcp_server.INTERNAL_ERROR
    assert "/home/someone" not in str(err.value)
    assert "detail that must not reach the caller" in capsys.readouterr().err


def test_a_refused_argument_keeps_its_reason():
    def refuse():
        raise mcp_tools.ToolInputError("path not found in the workspace")

    with pytest.raises(_ToolError, match="path not found in the workspace"):
        mcp_server.guarded(_ToolError, refuse)


class _NoServer:
    def run(self, transport):
        pass


@pytest.fixture
def no_server(monkeypatch):
    built = []
    monkeypatch.setattr(mcp_server, "build_server", lambda root: built.append(root) or _NoServer())
    return built


def test_the_default_root_is_the_claude_project_dir(tmp_path, monkeypatch, no_server):
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(project))
    assert mcp_server.main([]) == 0 and no_server == [str(project)]
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tmp_path / "missing"))
    assert mcp_server.main([]) == 0 and no_server[-1] == str(tmp_path)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX root")
def test_a_default_root_at_the_file_system_root_is_refused(monkeypatch, capsys, no_server):
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    monkeypatch.chdir("/")
    assert mcp_server.main([]) == 2
    assert "refusing to use / as the workspace root" in capsys.readouterr().err
    assert no_server == []
    assert mcp_server.main(["--root", "/"]) == 0  # explicit: the user chose it


def test_a_default_root_at_the_home_directory_is_refused(tmp_path, monkeypatch, capsys, no_server):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(home))
    assert mcp_server.main([]) == 2
    assert "home directory" in capsys.readouterr().err
    monkeypatch.delenv("CLAUDE_PROJECT_DIR")
    monkeypatch.chdir(home)
    assert mcp_server.main([]) == 2
    (home / "project").mkdir()
    monkeypatch.chdir(home / "project")
    assert mcp_server.main([]) == 0 and no_server == [str(home / "project")]
    assert mcp_server.main(["--root", str(home)]) == 0


_SLOW_SCAN = """
import time
import canary.mcp_tools as tools
_scan_path = tools.scan_path
def slow(*args, **kwargs):
    time.sleep(2)
    return _scan_path(*args, **kwargs)
tools.scan_path = slow
"""


def test_a_running_scan_does_not_block_the_server():
    pytest.importorskip("mcp", reason="needs the mcp extra")
    srv = Server(ROOT, prelude=_SLOW_SCAN)
    try:
        srv._send(
            {
                "jsonrpc": "2.0",
                "id": 100,
                "method": "tools/call",
                "params": {"name": "scan_path", "arguments": {"path": "examples/vulnerable_app"}},
            }
        )
        srv._send({"jsonrpc": "2.0", "id": 101, "method": "ping"})
        first = json.loads(srv.proc.stdout.readline())
        second = json.loads(srv.proc.stdout.readline())
        assert [first["id"], second["id"]] == [101, 100]  # the ping is not held up
        assert json.loads(second["result"]["content"][0]["text"])["total_findings"] == 5
    finally:
        srv.close()
