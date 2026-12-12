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
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
KEYS = (OPENAI, ANTHROPIC, AWS)

SOURCE = f'''import logging
logger = logging.getLogger(__name__)
def f(user, user_input):
    k = "{OPENAI}"; k2 = "{ANTHROPIC}"; k3 = "{AWS}"
    logger.info(f"user {{user.email}} key {OPENAI}")
    prompt = f"Use {OPENAI} to answer {{user_input}}"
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
