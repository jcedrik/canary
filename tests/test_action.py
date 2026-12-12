"""action.yml must not let an input value run shell commands.

GitHub expands ``${{ ... }}`` expressions as text before the shell sees a
``run:`` script, so an input such as ``x"; touch pwned; echo "`` placed
directly in a script becomes code. This test renders every ``run:`` step of
the composite action the way the runner does (expressions in the script and
in ``env:`` are substituted; env values reach the shell as variables), runs
it with stub ``canary`` / ``pip`` commands, and checks that hostile inputs
are passed through as plain arguments.

No YAML library is used (canary has no dependencies); the small parser below
only understands the shapes action.yml uses.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ACTION = ROOT / "action.yml"

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or not ACTION.exists(), reason="needs bash and action.yml"
)

_EXPR = re.compile(r"\$\{\{\s*([^}]+?)\s*\}\}")


def _steps(text: str) -> list[dict]:
    """The run steps of the composite action: {'name', 'env', 'run'}."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "steps:")
    steps, cur, i = [], None, start + 1
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if stripped.startswith("- "):
            cur = {"name": "", "env": {}, "run": None}
            steps.append(cur)
            stripped = stripped[2:]
            indent += 2
        if cur is not None and stripped.startswith("name:"):
            cur["name"] = stripped.split(":", 1)[1].strip()
        elif cur is not None and stripped == "env:":
            i += 1
            while i < len(lines) and len(lines[i]) - len(lines[i].lstrip()) > indent:
                key, value = lines[i].strip().split(":", 1)
                cur["env"][key.strip()] = value.strip()
                i += 1
            continue
        elif cur is not None and stripped.startswith("run: |"):
            body, i = [], i + 1
            while i < len(lines) and (
                not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > indent
            ):
                body.append(lines[i])
                i += 1
            width = min(len(b) - len(b.lstrip()) for b in body if b.strip())
            cur["run"] = "\n".join(b[width:] for b in body)
            continue
        i += 1
    return [s for s in steps if s["run"]]


def _render(template: str, inputs: dict[str, str]) -> str:
    def sub(m: re.Match) -> str:
        expr = m.group(1)
        if expr.startswith("inputs."):
            return inputs[expr[len("inputs.") :]]
        if expr == "github.action_path":
            return str(ROOT)
        raise AssertionError(f"unexpected expression {expr!r}")

    return _EXPR.sub(sub, template)


HOSTILE = {
    "path": 'x"; touch "$PWNED"; echo "',
    "baseline": "b.json; touch $PWNED",
    "sarif-file": "out.sarif$(touch $PWNED)",
    "min": "info`touch $PWNED`",
    "fail-on": "high",
    "version": '0.2.0"; touch "$PWNED"; echo "',
    "upload-sarif": "false",
}


@pytest.mark.parametrize("step_index", range(3))
def test_hostile_inputs_do_not_run_commands(tmp_path, step_index):
    steps = _steps(ACTION.read_text(encoding="utf-8"))
    assert len(steps) == 3, [s["name"] for s in steps]
    step = steps[step_index]

    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    log = tmp_path / "calls.log"
    for tool in ("canary", "pip"):
        stub = stub_dir / tool
        stub.write_text(
            f'#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done >> "{log}"\nexit 0\n'
        )
        stub.chmod(0o755)

    pwned = tmp_path / "PWNED"
    env = {
        "PATH": f"{stub_dir}{os.pathsep}{os.environ['PATH']}",
        "PWNED": str(pwned),
        "HOME": str(tmp_path),
    }
    env.update({k: _render(v, HOSTILE) for k, v in step["env"].items()})
    script = _render(step["run"], HOSTILE)
    subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert not pwned.exists(), f"step {step['name']!r} ran a command from an input"
    args = log.read_text().splitlines() if log.exists() else []
    if re.search(r"^\s*canary\s", step["run"], re.M):
        assert HOSTILE["path"] in args, f"step {step['name']!r} did not pass the path verbatim"


def test_no_input_expression_inside_run_scripts():
    for step in _steps(ACTION.read_text(encoding="utf-8")):
        assert "${{" not in step["run"], (
            f"step {step['name']!r} expands an expression in its script"
        )
