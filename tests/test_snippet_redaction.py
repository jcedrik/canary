"""No report echoes a full credential, whichever rule produced the finding.

The keys below are fake and are assembled at run time, so this file holds
no credential-shaped literal.
"""

from __future__ import annotations

import json

from canary.cli import main
from canary.detectors.secrets import redact_secrets
from canary.scanner import Scanner

OPENAI = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWx12"
ANTHROPIC = "sk-" + "ant-" + "ZyXwVuTsRqPoNmLkJiHgFe98"
OPENAI_2 = "sk-" + "proj-" + "QqWwEeRrTtYyUuIiOoPpAaSs34"
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
GOOGLE = "AIza" + "Sy" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
GENERIC = "Zx9" + "Yw8Vu7Ts6Rq5Po4Nm3"
KEYS = (OPENAI, ANTHROPIC, AWS, OPENAI_2, GOOGLE, GENERIC)

SOURCE = f'''import logging
logger = logging.getLogger(__name__)
def f(user, user_input):
    k = "{OPENAI}"; k2 = "{ANTHROPIC}"; k3 = "{AWS}"
    logger.info(f"user {{user.email}} key {OPENAI}")
    prompt = f"Use {OPENAI} to answer {{user_input}}"
    pair = ("{OPENAI}", "{OPENAI_2}")
    g = "{GOOGLE}"; password = "{GENERIC}"
'''


def _findings(tmp_path):
    (tmp_path / "a.py").write_text(SOURCE)
    return Scanner().scan_path(str(tmp_path)).findings


def test_every_key_on_a_secrets_line_is_masked(tmp_path):
    line4 = [f for f in _findings(tmp_path) if f.line == 4]
    assert [f.rule_id for f in line4] == ["CANARY-SEC-001"]
    for key in KEYS:
        assert key not in line4[0].snippet
    assert "sk-p" in line4[0].snippet and "Wx12" in line4[0].snippet


def test_other_rules_do_not_echo_a_key(tmp_path):
    findings = _findings(tmp_path)
    rules = {f.rule_id for f in findings}
    assert {"CANARY-PII-001", "CANARY-PI-001", "CANARY-SEC-001"} <= rules
    for f in findings:
        for key in KEYS:
            assert key not in f.snippet, f.rule_id


def test_no_output_format_contains_a_key(tmp_path, capsys, monkeypatch):
    (tmp_path / "a.py").write_text(SOURCE)
    monkeypatch.chdir(tmp_path)
    for fmt in ("text", "json", "sarif"):
        main([".", "--format", fmt])
        out = capsys.readouterr().out
        if fmt != "text":
            json.loads(out)
        for key in KEYS:
            assert key not in out, fmt


def test_masking_keeps_the_ends_and_the_length():
    masked = redact_secrets(f"a = '{OPENAI}'")
    assert masked == "a = '" + OPENAI[:4] + "*" * (len(OPENAI) - 8) + OPENAI[-4:] + "'"
    assert redact_secrets("nothing to hide") == "nothing to hide"


def test_same_kind_twice_google_and_generic_are_masked(tmp_path):
    by_line = {f.line: f for f in _findings(tmp_path)}
    assert OPENAI not in by_line[7].snippet and OPENAI_2 not in by_line[7].snippet
    assert GOOGLE not in by_line[8].snippet and GENERIC not in by_line[8].snippet


def _baseline_round_trip(tmp_path, capsys, monkeypatch, edit=None):
    (tmp_path / "a.py").write_text(SOURCE)
    monkeypatch.chdir(tmp_path)
    main([".", "--format", "json"])
    report = json.loads(capsys.readouterr().out)
    assert report["findings"]
    if edit:
        edit(report)
    (tmp_path / "base.json").write_text(json.dumps(report))
    main([".", "--format", "json", "--baseline", "base.json"])
    return json.loads(capsys.readouterr().out)


def test_baseline_round_trip_hides_every_finding(tmp_path, capsys, monkeypatch):
    assert _baseline_round_trip(tmp_path, capsys, monkeypatch)["findings"] == []


def test_baseline_from_an_older_unmasked_report_still_matches(tmp_path, capsys, monkeypatch):
    lines = SOURCE.splitlines()

    def unmask(report):
        # An older report: snippets as the raw source line.
        for f in report["findings"]:
            f["snippet"] = lines[f["line"] - 1].strip()

    assert _baseline_round_trip(tmp_path, capsys, monkeypatch, unmask)["findings"] == []
