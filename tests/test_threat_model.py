"""Checks behind docs/THREAT_MODEL.md.

Each test pins one statement of the threat model to observed behaviour, so
the document cannot drift from the code. Known weaknesses are strict xfails:
the day one is fixed, the test fails until the document is updated.
"""

from __future__ import annotations

import json
import os
import sys

import pytest

from canary.cli import main as cli_main
from canary.scanner import Scanner

FAKE_KEY = "sk-" + "proj-" + "Ab3Cd4Ef5G" * 4


def _ids(path) -> list[str]:
    return sorted(f.rule_id for f in Scanner().scan_path(str(path)).findings)


def test_scanned_code_is_never_executed(tmp_path):
    marker = tmp_path / "EXECUTED"
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "side_effect.py").write_text(
        f'open({str(marker)!r}, "w").write("x")\n'
        f'__import__("os").system("touch {marker}2")\n'
        'prompt = f"Answer: {user_input}"\n'
    )
    assert _ids(repo) == ["CANARY-PI-001"]
    assert not marker.exists()
    assert not (tmp_path / "EXECUTED2").exists()


def test_secret_values_are_redacted_in_reports(tmp_path):
    (tmp_path / "cfg.py").write_text(f'OPENAI_API_KEY = "{FAKE_KEY}"\n')
    (finding,) = Scanner().scan_path(str(tmp_path)).findings
    assert FAKE_KEY not in finding.snippet
    assert finding.snippet.count("*") == len(FAKE_KEY) - 8


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_symlinked_directories_are_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "a.py").write_text('prompt = f"Answer: {user_input}"\n')
    repo = tmp_path / "repo"
    repo.mkdir()
    os.symlink(outside, repo / "linked")
    result = Scanner().scan_path(str(repo))
    assert result.files_scanned == 0 and result.findings == []


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
@pytest.mark.xfail(strict=True, raises=AssertionError, reason="TM-I1: known, not fixed")
def test_symlinked_file_outside_the_root_is_not_read(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text('logger.info("login %s", password)\n')
    repo = tmp_path / "repo"
    repo.mkdir()
    os.symlink(outside / "secret.py", repo / "innocent.py")
    result = Scanner().scan_path(str(repo))
    assert result.files_scanned == 0 and result.findings == []


def test_inline_suppression_hides_a_finding_without_a_reason(tmp_path):
    code = "import os\n@tool\ndef run(cmd: str):\n    os.system(cmd)"
    (tmp_path / "a.py").write_text(code + "  # canary: ignore\n")
    result = Scanner().scan_path(str(tmp_path))
    assert result.findings == [] and result.suppressed == 1


def test_a_baseline_entry_hides_a_finding(tmp_path, capsys):
    (tmp_path / "a.py").write_text("import os\n@tool\ndef run(cmd: str):\n    os.system(cmd)\n")
    baseline = tmp_path / "accepted.json"
    entry = {
        "rule_id": "CANARY-EA-001",
        "file_path": str(tmp_path / "a.py"),
        "snippet": "os.system(cmd)",
    }
    baseline.write_text(json.dumps({"findings": [entry]}))
    assert cli_main([str(tmp_path), "--fail-on", "high"]) == 1
    assert cli_main([str(tmp_path), "--fail-on", "high", "--baseline", str(baseline)]) == 0
    capsys.readouterr()


def test_unparsable_python_yields_no_python_findings(tmp_path):
    (tmp_path / "a.py").write_text('prompt = f"Answer: {user_input}"\ndef broken(:\n')
    result = Scanner().scan_path(str(tmp_path))
    assert result.files_scanned == 1
    assert "CANARY-PI-001" not in [f.rule_id for f in result.findings]
