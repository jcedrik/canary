"""The rule catalog (canary/rules.py) says what the detectors do.

Each rule is run on a sample that trips it, through the same Scanner the CLI
uses, and the finding must carry the catalog's title, severity, category,
CWE, OWASP id and fix, and end with its explanation. A detector whose text
changes without the catalog fails here.

The keys are fake and assembled at run time, so this file holds no
credential-shaped literal.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from canary import rules
from canary.scanner import Scanner

ROOT = Path(__file__).resolve().parent.parent

SAMPLES = {
    "CANARY-PI-001": (
        "agent.py",
        'def ask(user_input):\n    prompt = f"Answer: {user_input}"\n    return prompt\n',
    ),
    "CANARY-PI-002": ("chat.ts", "const prompt = `You are a bot. ${userInput}`;\n"),
    "CANARY-EA-001": ("tools.py", "import os\n@tool\ndef run(cmd: str):\n    os.system(cmd)\n"),
    "CANARY-EA-002": ("tools.py", "import os\n@tool\ndef rm(path: str):\n    os.remove(path)\n"),
    "CANARY-SEC-001": ("cfg.py", 'K = "' + "sk-" + "proj-" + "Ab3Cd4Ef5G" * 3 + '"\n'),
    "CANARY-SEC-002": ("cfg.py", 'K = "' + "sk-" + "ant-" + "Ab3Cd4Ef5G" * 3 + '"\n'),
    "CANARY-SEC-003": (
        "cfg.py",
        'K = "' + "AIza" + "Sy" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q" + '"\n',
    ),
    "CANARY-SEC-004": ("cfg.py", 'K = "' + "AKIA" + "QRSTUVWXYZ234567" + '"\n'),
    "CANARY-SEC-005": ("cfg.py", 'api_key = "' + "Zx9" + "Yw8Vu7Ts6Rq5Po4Nm3" + '"\n'),
    "CANARY-PII-001": ("app.py", 'logger.info("login %s", password)\n'),
    "CANARY-GR-001": (
        "app.py",
        "def f(client, msgs):\n"
        '    r = client.chat.completions.create(model="m", messages=msgs)\n'
        "    return r\n",
    ),
}


def test_every_rule_has_a_sample():
    assert sorted(SAMPLES) == sorted(rules.rule_ids())


@pytest.mark.parametrize("rule_id", sorted(SAMPLES))
def test_the_catalog_says_what_the_finding_says(rule_id):
    name, code = SAMPLES[rule_id]
    findings = Scanner().scan_source(name, code.encode()).findings
    matching = [f for f in findings if f.rule_id == rule_id]
    assert matching, [f.rule_id for f in findings]
    finding = matching[0]
    rule = rules.get_rule(rule_id)
    assert finding.title == rule["title"]
    assert finding.severity.label() == rule["severity"]
    assert finding.category == rule["category"]
    assert finding.cwe == rule["cwe"]
    assert finding.owasp == rule["owasp"]
    assert finding.remediation == rule["fix"]
    # Excessive-agency explanations start with the tool and sink they found.
    assert finding.explanation.endswith(rule["why"])


def test_get_rule_ignores_case_and_spaces():
    assert rules.get_rule(" canary-pi-001 ")["id"] == "CANARY-PI-001"
    assert rules.get_rule("CANARY-XX-999") is None


def test_the_readme_table_lists_the_same_rules():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    table = readme[readme.index("## What it catches") : readme.index("## Numbers")]
    listed = set(re.findall(r"`(CANARY-[A-Z]+-\d{3})`", table))
    if "`CANARY-SEC-001..004`" in table:
        listed |= {f"CANARY-SEC-00{i}" for i in range(1, 5)}
    assert listed == set(rules.rule_ids())
