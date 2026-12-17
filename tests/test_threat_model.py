"""Checks behind docs/THREAT_MODEL.md.

Each test pins one statement of the threat model to observed behaviour, so
the document cannot drift from the code. A weakness that is known and not
fixed is pinned as it behaves today: the day it is fixed, its test fails and
the document has to change with it.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import pytest

from canary.cli import main as cli_main
from canary.detectors.base import Detector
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


def test_ignore_inside_a_string_also_suppresses(tmp_path):
    (tmp_path / "a.py").write_text(
        "def f(user_input):\n"
        '    prompt = f"Summarize: {user_input}"; s = "# canary: ignore"\n'
        "    return prompt\n"
    )
    result = Scanner().scan_path(str(tmp_path))
    assert result.findings == [] and result.suppressed == 1


def test_one_baseline_entry_hides_every_identical_line(tmp_path):
    body = '    prompt = f"Summarize: {user_input}"\n    return prompt\n'
    (tmp_path / "a.py").write_text("def f(user_input):\n" + body + "def g(user_input):\n" + body)
    first, second = Scanner().scan_path(str(tmp_path)).findings
    assert (first.line, second.line) == (2, 5)
    baseline = tmp_path / "accepted.json"
    entry = {"rule_id": first.rule_id, "file_path": first.file_path, "snippet": first.snippet}
    baseline.write_text(json.dumps({"findings": [entry]}))
    result = Scanner(baseline=str(baseline)).scan_path(str(tmp_path))
    assert result.findings == [] and result.suppressed == 2


def test_a_check_that_crashes_looks_like_no_finding(tmp_path):
    class Crashing(Detector):
        name = "crashing"

        def scan_file(self, file_path, content):
            raise RuntimeError("a bug in a detector")

    (tmp_path / "a.py").write_text('def f(user_input):\n    prompt = f"Summarize: {user_input}"\n')
    scanner = Scanner()
    scanner.detectors.insert(0, Crashing())
    result = scanner.scan_path(str(tmp_path))
    # The other checks still run, and nothing in the result says one failed.
    assert [f.rule_id for f in result.findings] == ["CANARY-PI-001"]
    assert result.files_scanned == 1 and "errors" not in result.to_dict()


def test_a_file_over_the_size_limit_is_skipped_without_a_count(tmp_path):
    (tmp_path / "a.py").write_text(
        'def f(user_input):\n    prompt = f"Summarize: {user_input}"\n    return prompt\n'
        "# " + "x" * 1_000_000 + "\n"
    )
    result = Scanner().scan_path(str(tmp_path))
    assert result.files_scanned == 0 and result.findings == []
    assert set(result.to_dict()) == {
        "files_scanned",
        "total_findings",
        "suppressed",
        "skipped_symlinks",
        "partly_analysed",
        "counts_by_severity",
        "counts_by_rule",
        "counts_by_owasp",
        "findings",
    }


# ---- the document itself ---------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "THREAT_MODEL.md").read_text(encoding="utf-8")


def test_every_test_and_file_the_document_names_exists():
    for path in set(re.findall(r"`((?:tests|tools|bench|canary|\.github)/[\w./-]+\.\w+)`", DOC)):
        assert (ROOT / path).exists(), path
    defined = set()
    for source in (ROOT / "tests").glob("test_*.py"):
        defined.update(re.findall(r"^def (test_\w+)", source.read_text(encoding="utf-8"), re.M))
    named = set(re.findall(r"`(test_\w+)`", DOC))
    assert named and named <= defined, sorted(named - defined)


def test_the_documents_counts_are_the_readmes():
    # The README's counts are pinned to the code by tests/test_recall_readme.py
    # and tests/test_review_labels.py; this document must give the same ones.
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    bypasses = re.search(r"\*\*(\d+) such rewrites\*\*", readme).group(1)
    assert f"{bypasses} known bypasses" in DOC
    confirmed, labelled = re.search(r"\*\*(\d+) of (\d+) have been confirmed", readme).groups()
    assert f"{confirmed} of {labelled} confirmed" in DOC
    assert f"`canary-sast=={__import__('canary').__version__}`" in DOC


def test_the_document_lists_every_python_reading_case():
    from tests.python_reading_cases import CASES

    assert f"of these {len(CASES)} files" in DOC
    for name in CASES:
        assert f"| `{name}` |" in DOC, name
