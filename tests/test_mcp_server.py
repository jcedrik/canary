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
    assert "mcp = [\"mcp>=1.21.2,<3; python_version >= '3.10'\"]" in pyproject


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
    def __init__(self, root: Path) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-c", _BLOCK_NETWORK_AND_RUN, "--root", str(root)],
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
    scan_code = next(t for t in tools if t["name"] == "scan_code")
    assert sorted(scan_code["inputSchema"]["required"]) == ["code", "filename"]


def test_scan_code_over_mcp_gives_the_cli_findings(server, capsys, monkeypatch):
    monkeypatch.chdir(ROOT)
    code = (ROOT / EXAMPLE).read_text(encoding="utf-8")
    report = _structured(server.call("scan_code", code=code, filename=EXAMPLE))
    capsys.readouterr()
    cli_main([EXAMPLE, "--format", "json"])
    cli = json.loads(capsys.readouterr().out)
    assert report["findings"] == cli["findings"]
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
