"""action.yml must not let an input value run shell commands or add options.

GitHub expands ``${{ ... }}`` expressions as text before the shell sees a
``run:`` script, so an input such as ``x"; touch pwned; echo "`` placed
directly in a script becomes code. These tests render every ``run:`` step of
the composite action the way the runner does (expressions in the script and
in ``env:`` are substituted; env values reach the shell as variables), run it
with stub ``canary`` / ``pip`` commands, and check, for every input and every
hostile payload, that nothing runs and that the value reaches the tool as one
argument in the expected place.

No YAML library is used (canary has no dependencies); the parser below only
understands the shapes action.yml uses and fails on any other ``run:`` form.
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
_RUN = re.compile(r"^(\s*)(?:- )?run:(.*)$")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _steps(text: str) -> list[dict]:
    """The run steps of the composite action: {'name', 'env', 'run'}."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "steps:")
    steps, cur, i = [], None, start + 1
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        indent = _indent(line)
        if stripped.startswith("- "):
            cur = {"name": "", "env": {}, "run": None}
            steps.append(cur)
            stripped = stripped[2:]
            indent += 2
        if cur is not None and stripped.startswith("name:"):
            cur["name"] = stripped.split(":", 1)[1].strip()
        elif cur is not None and stripped == "env:":
            i += 1
            while i < len(lines) and _indent(lines[i]) > indent:
                key, value = lines[i].strip().split(":", 1)
                cur["env"][key.strip()] = value.strip()
                i += 1
            continue
        elif cur is not None and stripped.startswith("run:"):
            style = stripped[len("run:") :].strip()
            assert style == "|", f"unsupported run: form {style!r} in step {cur['name']!r}"
            body, i = [], i + 1
            while i < len(lines) and (not lines[i].strip() or _indent(lines[i]) > indent):
                body.append(lines[i])
                i += 1
            width = min(_indent(b) for b in body if b.strip())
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


DEFAULTS = {
    "path": "src",
    "baseline": "",
    "sarif-file": "canary.sarif",
    "min": "info",
    "fail-on": "high",
    "version": "0.2.0",
    "upload-sarif": "true",
}
PAYLOADS = [
    'x"; touch "$PWNED"; echo "',
    "x$(touch $PWNED)",
    "x`touch $PWNED`",
    "x; touch $PWNED",
    "x\ntouch $PWNED",
    "-o /tmp/clobbered --version",
    "a b *",
]
SHELL_INPUTS = ["path", "baseline", "sarif-file", "min", "fail-on", "version"]


def _run_step(tmp_path: Path, step: dict, inputs: dict, canary_exit: int = 0):
    tmp_path.mkdir(parents=True, exist_ok=True)
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir(exist_ok=True)
    log = tmp_path / "calls.log"
    for tool, code in (("canary", canary_exit), ("pip", 0)):
        stub = stub_dir / tool
        stub.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\036" "{tool}" "$@" >> "{log}"\n'
            f'printf "\\035" >> "{log}"\n'
            # like canary, write the report named by --output=
            'for a in "$@"; do case "$a" in --output=*) '
            'printf "fresh" > "${a#--output=}";; esac; done\n'
            f"exit {code}\n"
        )
        stub.chmod(0o755)
    pwned = tmp_path / "PWNED"
    env = {
        "PATH": f"{stub_dir}{os.pathsep}{os.environ['PATH']}",
        "PWNED": str(pwned),
        "HOME": str(tmp_path),
        "GITHUB_ACTION_PATH": str(ROOT),
    }
    env.update({k: _render(v, inputs) for k, v in step["env"].items()})
    proc = subprocess.run(
        [
            "bash",
            "--noprofile",
            "--norc",
            "-e",
            "-o",
            "pipefail",
            "-c",
            _render(step["run"], inputs),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    calls = []
    if log.exists():
        for record in log.read_text().split("\035"):
            if record:
                calls.append(record.split("\036")[:-1])
    return proc, calls, pwned


def _step(name_prefix: str) -> dict:
    steps = _steps(ACTION.read_text(encoding="utf-8"))
    assert [s["name"].split()[0] for s in steps] == ["Install", "Scan", "Gate"]
    return next(s for s in steps if s["name"].startswith(name_prefix))


@pytest.mark.parametrize("payload", PAYLOADS)
@pytest.mark.parametrize("field", SHELL_INPUTS)
@pytest.mark.parametrize("step_name", ["Install", "Scan", "Gate"])
def test_hostile_input_is_one_argument_and_runs_nothing(tmp_path, step_name, field, payload):
    inputs = dict(DEFAULTS, **{field: payload})
    _, calls, pwned = _run_step(tmp_path, _step(step_name), inputs)
    assert not pwned.exists(), f"{step_name}: {field}={payload!r} ran a command"
    if step_name == "Install":
        assert calls == [["pip", "install", "-q", f"canary-sast=={inputs['version']}"]], calls
        return
    assert len(calls) == 1, calls
    call = calls[0]
    assert call[0] == "canary"
    args = call[1:]
    assert args[-2:] == ["--", inputs["path"]], args
    opts = args[:-2]
    assert f"--min={inputs['min']}" in opts
    assert f"--fail-on={inputs['fail-on']}" in opts
    if inputs["baseline"]:
        assert f"--baseline={inputs['baseline']}" in opts
    else:
        assert not any(o.startswith("--baseline") for o in opts)
    if step_name == "Scan":
        assert f"--output={inputs['sarif-file']}" in opts
        assert "--format=sarif" in opts
    assert all(o.startswith("--") and "=" in o for o in opts), opts


def test_version_source_installs_from_the_action_path(tmp_path):
    _, calls, _ = _run_step(tmp_path, _step("Install"), dict(DEFAULTS, version="source"))
    assert calls == [["pip", "install", "-q", str(ROOT)]]


def test_scan_stops_on_errors_but_not_on_findings(tmp_path):
    err, _, _ = _run_step(tmp_path / "e", _step("Scan"), DEFAULTS, canary_exit=2)
    assert err.returncode == 2


def test_scan_never_fails_and_gate_propagates_the_exit_code(tmp_path):
    scan, _, _ = _run_step(tmp_path / "s", _step("Scan"), DEFAULTS, canary_exit=1)
    gate, _, _ = _run_step(tmp_path / "g", _step("Gate"), DEFAULTS, canary_exit=1)
    ok, _, _ = _run_step(tmp_path / "o", _step("Gate"), DEFAULTS, canary_exit=0)
    assert scan.returncode == 0
    assert gate.returncode == 1
    assert ok.returncode == 0


def test_no_expression_inside_any_run_script():
    """Every ${{ }} in action.yml sits in env:, with:, if: or outputs, never in
    a run: line or block, whatever its YAML style."""
    lines = ACTION.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        m = _RUN.match(lines[i])
        if m:
            assert "${{" not in m.group(2), f"line {i + 1}: expression in run:"
            base = len(m.group(1)) + (2 if lines[i].lstrip().startswith("- ") else 0)
            i += 1
            while i < len(lines) and (not lines[i].strip() or _indent(lines[i]) > base):
                assert "${{" not in lines[i], f"line {i + 1}: expression inside a run: script"
                i += 1
            continue
        i += 1


def test_scan_replaces_a_report_left_in_the_checkout(tmp_path):
    """A report already in the checkout is removed before the scan, and the
    report canary writes in this run is the one left for the upload."""
    stale = tmp_path / "canary.sarif"
    stale.write_text('{"runs": []}')
    _run_step(tmp_path, _step("Scan"), DEFAULTS)
    assert stale.read_text() == "fresh"


def test_scan_removes_a_symlinked_report_without_touching_its_target(tmp_path):
    target = tmp_path / "target.txt"
    target.write_text("keep\n")
    link = tmp_path / "canary.sarif"
    link.symlink_to(target)
    _run_step(tmp_path, _step("Scan"), DEFAULTS)
    assert target.read_text() == "keep\n"
    assert not link.is_symlink() and link.read_text() == "fresh"
