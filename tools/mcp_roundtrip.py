#!/usr/bin/env python3
"""Start canary-mcp as a coding agent does and time tool calls over stdio.

    pip install -e ".[mcp]"
    python tools/mcp_roundtrip.py            # 20 calls of each scan tool
    python tools/mcp_roundtrip.py --calls 50

The server runs from the repository root, as a subprocess speaking JSON-RPC
over stdio. Each call scans the bundled vulnerable example
(examples/vulnerable_app): `scan_path` on the directory, `scan_code` on the
content of app.py. Printed per tool: the findings returned, then the minimum
and median wall time of one call, measured from writing the request to
reading the reply. Server start-up is not included.
"""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = "examples/vulnerable_app/app.py"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--calls", type=int, default=20)
    args = parser.parse_args()

    proc = subprocess.Popen(
        [sys.executable, "-m", "canary.mcp_server", "--root", str(ROOT)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        cwd=str(ROOT),
        text=True,
        encoding="utf-8",
    )
    ids = iter(range(1, 1_000_000))

    def request(method: str, params: dict) -> dict:
        rid = next(ids)
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}) + "\n"
        )
        proc.stdin.flush()
        while True:
            reply = json.loads(proc.stdout.readline())
            if reply.get("id") == rid:
                return reply

    request(
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "mcp_roundtrip", "version": "0"},
        },
    )
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
    proc.stdin.flush()

    code = (ROOT / EXAMPLE).read_text(encoding="utf-8")
    calls = {
        "scan_path": {"path": "examples/vulnerable_app"},
        "scan_code": {"code": code, "filename": EXAMPLE},
    }
    try:
        for tool, arguments in calls.items():
            times = []
            findings = None
            for _ in range(args.calls):
                start = time.perf_counter()
                reply = request("tools/call", {"name": tool, "arguments": arguments})
                times.append((time.perf_counter() - start) * 1000)
                result = reply["result"]
                if result.get("isError"):
                    print(f"{tool}: error: {result['content'][0]['text']}", file=sys.stderr)
                    return 1
                findings = json.loads(result["content"][0]["text"])["total_findings"]
            print(
                f"{tool}: {findings} findings, {args.calls} calls, "
                f"min {min(times):.1f} ms, median {statistics.median(times):.1f} ms"
            )
    finally:
        proc.stdin.close()
        proc.wait(timeout=30)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
