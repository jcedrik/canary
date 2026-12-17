"""One version number, written in four places that must agree."""

from __future__ import annotations

import json
import re
from pathlib import Path

import canary
from canary.findings import ScanResult
from canary.report import render_sarif

ROOT = Path(__file__).resolve().parent.parent


def test_the_four_places_agree():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    action = (ROOT / "action.yml").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    declared = re.search(r'^version = "([^"]+)"$', pyproject, re.M).group(1)
    installed_by_the_action = re.search(
        r"^  version:\n(?:    .*\n)*?    default: \"([^\"]+)\"$", action, re.M
    ).group(1)
    latest_release = re.search(r"^## (\d+\.\d+\.\d+) ", changelog, re.M).group(1)
    assert declared == canary.__version__ == installed_by_the_action == latest_release


def test_sarif_carries_the_package_version():
    driver = json.loads(render_sarif(ScanResult()))["runs"][0]["tool"]["driver"]
    assert driver["version"] == canary.__version__
