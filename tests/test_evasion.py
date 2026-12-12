"""Evasion tests: small rewrites of a real vulnerability, and whether canary
still sees it.

Every case below is a genuine issue (untrusted text in a prompt, a shell sink
in an agent tool, a hardcoded key, PII in a log). Each one is written in a
slightly different way from the textbook form the detectors were built on.

* ``CAUGHT`` cases must keep firing. They are regression tests.
* ``BYPASSES`` cases are known blind spots. They are marked
  ``xfail(strict=True)``: today canary misses them, and if a future change
  starts catching one, the test turns into an unexpected pass and fails, so
  the list (and any documentation quoting it) gets updated. The xfail only
  accepts an AssertionError: a crash in the test itself is a failure, not a
  "known bypass". Note that the scanner swallows exceptions raised inside a
  detector, so a detector crash still looks like a miss here.

This is a list of known bypasses, not every bypass there is.

Fake credentials are assembled at runtime so no key-shaped literal is ever
committed to this repository.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from canary.scanner import Scanner

# Obviously fake, built at runtime. Not a real credential.
FAKE_OPENAI = "sk-" + "proj-" + "Ab3Cd4Ef5G" * 4
FAKE_ANTHROPIC = "sk-" + "ant-" + "api03-" + "Ab3Cd4Ef5G" * 4


def _scan(tmp_path, relpath: str, code) -> set[str]:
    """Write one file (``code`` is a str) or several (``code`` is a dict of
    relative path -> source, ``relpath`` then only names the case), scan the
    directory and return the rule ids found."""
    files = code if isinstance(code, dict) else {relpath: code}
    for rel, src in files.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(src, encoding="utf-8")
    return {f.rule_id for f in Scanner().scan_path(str(tmp_path)).findings}


# (id, expected rule, relative path, source)
CAUGHT = [
    # ---- prompt injection ----
    ("pi-fstring", "CANARY-PI-001", "app.py", 'prompt = f"Answer: {user_input}"\n'),
    ("pi-concat", "CANARY-PI-001", "app.py", 'prompt = "Answer: " + question\n'),
    (
        "pi-system-prompt-request",
        "CANARY-PI-001",
        "app.py",
        "system_prompt = f\"You help {request.json['name']}\"\n",
    ),
    ("pi-js-template", "CANARY-PI-002", "app.ts", "const prompt = `Answer: ${userInput}`;\n"),
    # ---- excessive agency ----
    (
        "ea-shell-tool",
        "CANARY-EA-001",
        "agent.py",
        "import subprocess\n"
        "@tool\n"
        "def run(cmd: str) -> str:\n"
        "    return subprocess.check_output(cmd, shell=True).decode()\n",
    ),
    (
        "ea-mcp-tool-call-decorator",
        "CANARY-EA-001",
        "server.py",
        "import os\n@mcp.tool()\ndef run(cmd: str):\n    os.system(cmd)\n",
    ),
    (
        "ea-from-import-shell-true",
        "CANARY-EA-001",
        "agent.py",
        "from subprocess import run\n"
        "@function_tool\n"
        "def sh(cmd: str):\n"
        "    return run(cmd, shell=True)\n",
    ),
    (
        "ea-registered-in-tools-list",
        "CANARY-EA-001",
        "agent.py",
        "def py(code: str):\n    return eval(code)\nagent = Agent(tools=[py])\n",
    ),
    (
        "ea-file-write",
        "CANARY-EA-002",
        "agent.py",
        "@tool\ndef save(path: str, text: str):\n    open(path, 'w').write(text)\n",
    ),
    # ---- secrets ----
    ("sec-openai", "CANARY-SEC-001", "cfg.py", f'OPENAI_API_KEY = "{FAKE_OPENAI}"\n'),
    (
        "sec-anthropic",
        "CANARY-SEC-002",
        "cfg.py",
        f'client = Anthropic(api_key="{FAKE_ANTHROPIC}")\n',
    ),
    # ---- PII logging ----
    ("pii-percent-args", "CANARY-PII-001", "app.py", 'logger.info("signup %s", email)\n'),
    ("pii-self-logger", "CANARY-PII-001", "app.py", 'self.logger.info("pwd %s", password)\n'),
]

BYPASSES = [
    # ---- prompt injection: other ways to build the same string ----
    ("pi-str-format", "CANARY-PI-001", "app.py", 'prompt = "Answer: {}".format(user_input)\n'),
    ("pi-percent-format", "CANARY-PI-001", "app.py", 'prompt = "Answer: %s" % user_input\n'),
    ("pi-join", "CANARY-PI-001", "app.py", 'prompt = "".join(["Answer: ", user_input])\n'),
    ("pi-augassign", "CANARY-PI-001", "app.py", 'prompt = "Answer: "\nprompt += user_input\n'),
    ("pi-annotated", "CANARY-PI-001", "app.py", 'prompt: str = f"Answer: {user_input}"\n'),
    ("pi-attribute-target", "CANARY-PI-001", "app.py", 'self.prompt = f"Answer: {user_input}"\n'),
    (
        "pi-neutral-target-name",
        "CANARY-PI-001",
        "app.py",
        'p = f"You are a bank bot. {user_input}"\n'
        'client.chat.completions.create(messages=[{"role": "system", "content": p}])\n',
    ),
    (
        "pi-inline-system-message",
        "CANARY-PI-001",
        "app.py",
        "client.chat.completions.create(\n"
        '    messages=[{"role": "system", "content": f"Rules. {user_input}"}]\n'
        ")\n",
    ),
    (
        "pi-renamed-source",
        "CANARY-PI-001",
        "app.py",
        "q = flask.request.json['q']\nprompt = f\"Answer: {q}\"\n",
    ),
    (
        "pi-helper-return",
        "CANARY-PI-001",
        "app.py",
        'def build(user_input):\n    return f"System: obey. {user_input}"\n',
    ),
    (
        "pi-string-template",
        "CANARY-PI-001",
        "app.py",
        "prompt = string.Template('Answer: $q').substitute(q=user_input)\n",
    ),
    (
        "pi-js-multiline-template",
        "CANARY-PI-002",
        "app.ts",
        "const prompt = `You are a bot.\n  Answer: ${userInput}`;\n",
    ),
    # ---- excessive agency ----
    (
        "ea-import-alias",
        "CANARY-EA-001",
        "agent.py",
        "from os import system\n@tool\ndef run(cmd: str):\n    system(cmd)\n",
    ),
    (
        "ea-module-alias",
        "CANARY-EA-001",
        "agent.py",
        "import subprocess as sp\n@tool\ndef run(cmd: str):\n    return sp.check_output(cmd.split())\n",
    ),
    (
        "ea-sink-in-helper",
        "CANARY-EA-001",
        "agent.py",
        "import os\ndef _do(cmd):\n    os.system(cmd)\n@tool\ndef run(cmd: str):\n    _do(cmd)\n",
    ),
    (
        "ea-validation-word-in-comment",
        "CANARY-EA-001",
        "agent.py",
        "import os\n"
        "@tool\n"
        "def run(cmd: str):\n"
        "    # TODO: validate cmd before release\n"
        "    os.system(cmd)\n",
    ),
    (
        "ea-validation-word-in-param",
        "CANARY-EA-001",
        "agent.py",
        "import os\n@tool\ndef run(schema_cmd: str):\n    os.system(schema_cmd)\n",
    ),
    (
        "ea-getattr",
        "CANARY-EA-001",
        "agent.py",
        "import os\n@tool\ndef run(cmd: str):\n    getattr(os, 'system')(cmd)\n",
    ),
    (
        "ea-asyncio-shell",
        "CANARY-EA-001",
        "agent.py",
        "import asyncio\n"
        "@tool\n"
        "async def run(cmd: str):\n"
        "    await asyncio.create_subprocess_shell(cmd)\n",
    ),
    (
        "ea-fully-qualified-decorator",
        "CANARY-EA-001",
        "agent.py",
        "import os, langchain_core.tools\n"
        "@langchain_core.tools.tool\n"
        "def run(cmd: str):\n    os.system(cmd)\n",
    ),
    (
        "ea-lambda-tool",
        "CANARY-EA-001",
        "agent.py",
        "import os\nagent = Agent(tools=[Tool(name='sh', func=lambda c: os.system(c))])\n",
    ),
    (
        "ea-registered-in-other-file",
        "CANARY-EA-001",
        "tools_impl.py",
        {
            "tools_impl.py": "import os\ndef run(cmd: str):\n    os.system(cmd)\n",
            "agent.py": "from tools_impl import run\nagent = Agent(tools=[run])\n",
        },
    ),
    # ---- secrets ----
    (
        "sec-split-literal",
        "CANARY-SEC-001",
        "cfg.py",
        f'OPENAI_API_KEY = "{FAKE_OPENAI[:10]}" + "{FAKE_OPENAI[10:]}"\n',
    ),
    # The placeholder filter matches the substring "here" anywhere on the line,
    # so "everywhere" in a comment silences a real key.
    (
        "sec-placeholder-word-in-comment",
        "CANARY-SEC-001",
        "cfg.py",
        f'OPENAI_API_KEY = "{FAKE_OPENAI}"  # shared everywhere\n',
    ),
    (
        "sec-long-line",
        "CANARY-SEC-001",
        "cfg.py",
        f'CONFIG = {{"key": "{FAKE_OPENAI}", "pad": "{"p" * 400}"}}\n',
    ),
    # ---- PII logging ----
    # When a bare PII name is the first interpolation of an f-string, the
    # prefix ends up glued to it ("femail"), so the name never matches.
    # f"{user.email}" or f"{uid} {email}" are still caught.
    ("pii-fstring", "CANARY-PII-001", "app.py", 'logger.info(f"signup {email}")\n'),
    ("pii-rf-string", "CANARY-PII-001", "app.py", 'logger.info(rf"signup {email}")\n'),
    ("pii-log-name", "CANARY-PII-001", "app.py", 'log.info("signup %s", email)\n'),
    ("pii-underscore-logger", "CANARY-PII-001", "app.py", '_logger.info("signup %s", email)\n'),
    ("pii-exception-level", "CANARY-PII-001", "app.py", 'logger.exception("pwd %s", password)\n'),
    ("pii-critical-level", "CANARY-PII-001", "app.py", 'logger.critical("pwd %s", password)\n'),
    (
        "pii-multiline-call",
        "CANARY-PII-001",
        "app.py",
        'logger.info(\n    "signup %s",\n    email,\n)\n',
    ),
    # ---- scanner scope: files the scanner never reads ----
    # build/ (with dist/, vendor/, ...) is always skipped, even with
    # --include-tests.
    (
        "scope-build-dir",
        "CANARY-PI-001",
        "src/build/prompts.py",
        'prompt = f"Answer: {user_input}"\n',
    ),
    # testing/ is skipped by default and scanned with --include-tests: this is
    # documented behaviour, listed because real code can live there.
    (
        "scope-testing-dir",
        "CANARY-EA-001",
        "app/testing/sandbox.py",
        "import os\n@tool\ndef run(cmd: str):\n    os.system(cmd)\n",
    ),
    # .ipynb and .toml are not in the scanned extensions at all.
    (
        "scope-notebook-not-scanned",
        "CANARY-SEC-001",
        "demo.ipynb",
        '{"cells": [{"source": ["client = OpenAI(api_key=\\"' + FAKE_OPENAI + '\\")"]}]}\n',
    ),
    (
        "scope-toml-not-scanned",
        "CANARY-SEC-001",
        "settings.toml",
        f'openai_key = "{FAKE_OPENAI}"\n',
    ),
]


@pytest.mark.parametrize("rule,relpath,code", [c[1:] for c in CAUGHT], ids=[c[0] for c in CAUGHT])
def test_still_caught(tmp_path, rule, relpath, code):
    assert rule in _scan(tmp_path, relpath, code)


@pytest.mark.parametrize(
    "rule,relpath,code",
    [
        pytest.param(
            *c[1:],
            marks=pytest.mark.xfail(strict=True, raises=AssertionError, reason="known bypass"),
        )
        for c in BYPASSES
    ],
    ids=[c[0] for c in BYPASSES],
)
def test_known_bypass(tmp_path, rule, relpath, code):
    assert rule in _scan(tmp_path, relpath, code)


def test_case_ids_are_unique():
    ids = [c[0] for c in CAUGHT + BYPASSES]
    assert len(ids) == len(set(ids))


def test_readme_counts_match_this_file():
    """The README section "What canary misses" quotes these counts."""
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    assert f"**{len(BYPASSES)} such rewrites**" in readme
    assert f"(and {len(CAUGHT)} textbook cases it" in readme
    areas = {
        "pi": "Prompt injection",
        "ea": "Excessive agency",
        "sec": "Secrets",
        "pii": "PII in logs",
        "scope": "Scanner scope",
    }
    counts = Counter(case_id.split("-")[0] for case_id, *_ in BYPASSES)
    assert set(counts) == set(areas)
    for prefix, label in areas.items():
        assert f"| {label} ({counts[prefix]}) |" in readme
