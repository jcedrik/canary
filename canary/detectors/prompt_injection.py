"""Prompt injection detector.

The core LLM-app risk: untrusted user input flowing straight into a prompt
string with no separation. We do two things:

1. A lightweight AST pass over Python files to catch f-strings / concatenation
   that build a prompt out of variables, when those variables trace back to
   common request-input sources (request.json, input(), argv, etc.).
2. A regex fallback for non-Python files (JS/TS) where we can't cheaply parse,
   looking for template literals that interpolate into a prompt-ish variable.

This is intentionally conservative: it flags patterns, explains the risk, and
points at parameterization. False positives are tuned down by requiring the
sink to look prompt-related (variable/key named prompt, message, system, etc.).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from typing import Optional

from ..findings import Finding, Severity
from .base import Detector, numbered_lines, register, source_lines

# Names that suggest a value is destined for an LLM prompt. Deliberately
# narrow: "message" alone matched error strings and UI text in the v0.1
# benchmark, which produced far more noise than signal.
_PROMPT_HINTS = re.compile(
    r"(prompt|instruction|system_?(message|msg|text)|persona|template)",
    re.IGNORECASE,
)

# Names of interpolated values that look like they carry untrusted input.
# A prompt that interpolates `today` or `model_name` is not injection; one
# that interpolates `user_input`, `question` or `request.json[...]` is.
_INPUT_HINTS = re.compile(
    r"(user|input|query|question|request|req\b|body|text|content|message|msg|prompt|"
    r"document|doc\b|docs|data|payload|args|form|comment|review|email|"
    r"transcript|history|context|memor|search|result|page|html|file|upload)",
    re.IGNORECASE,
)


# A word that contains one of the keywords, then optional spaces and = or :.
# Anchored at a word start, with the keyword checked by a lookahead, so each
# word is read a bounded number of times: the previous form (an optional
# keyword, then \s*\w*...\w* from any position) backtracked quadratically on
# long lines. It matches the same lines: the keyword was optional, and the
# identifier before [=:] is always a whole word.
_JS_PROMPT_TARGET = re.compile(
    r"\b(?=\w*(?:prompt|instruction|systemMessage|systemText|template))\w+\s*[=:]",
    re.IGNORECASE,
)


def _first_template_interpolation(line: str) -> Optional[str]:
    r"""The group re.search(r"`[^`]*\$\{([^}]+)\}[^`]*`", line) would capture,
    found in time linear in the line's length.

    For each opening backtick, from the left, try each "${" before the next
    backtick from the right; it matches when a "}" follows with at least one
    character in between and a backtick follows that "}".
    """
    if "${" not in line:
        return None
    n = len(line)
    next_close = [n] * (n + 1)  # first "}" at or after i
    next_tick = [n] * (n + 1)  # first backtick at or after i
    for i in range(n - 1, -1, -1):
        next_close[i] = i if line[i] == "}" else next_close[i + 1]
        next_tick[i] = i if line[i] == "`" else next_tick[i + 1]
    a = next_tick[0]
    while a < n:
        b = next_tick[a + 1]
        k = line.rfind("${", a + 1, b)
        while k != -1:
            c = next_close[k + 2]
            if c < n and c > k + 2 and next_tick[c + 1] < n:
                return line[k + 2 : c]
            k = line.rfind("${", a + 1, k + 1)
        a = b
    return None


_JS_SYSTEM_ROLE = re.compile(r"role\s*:\s*['\"]system['\"]", re.IGNORECASE)


@register
class PromptInjectionDetector(Detector):
    name = "prompt-injection"
    category = "Prompt Injection"

    def scan_file(self, file_path: str, content: str) -> Iterable[Finding]:
        if file_path.lower().endswith(".py"):
            yield from self._scan_python(file_path, content)
        elif file_path.lower().endswith((".js", ".ts", ".jsx", ".tsx")):
            yield from self._scan_js_like(file_path, content)

    # ---- Python: AST-based ----
    def _scan_python(self, file_path: str, content: str) -> Iterable[Finding]:
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return  # don't crash on a file we can't parse
        lines = source_lines(content)

        for node in ast.walk(tree):
            # Assignment where target name looks prompt-related and value
            # mixes a literal with a variable (f-string or + concatenation).
            if isinstance(node, ast.Assign):
                target_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
                if not any(_PROMPT_HINTS.search(n) for n in target_names):
                    continue
                if self._value_mixes_input(node.value) and self._interpolates_input(node.value):
                    line = node.lineno
                    snippet = lines[line - 1].strip() if line - 1 < len(lines) else ""
                    yield Finding(
                        rule_id="CANARY-PI-001",
                        title="User input concatenated directly into a prompt",
                        severity=Severity.HIGH,
                        file_path=file_path,
                        line=line,
                        snippet=snippet,
                        explanation=(
                            "A prompt is built by interpolating a variable into "
                            "a template. If that variable contains untrusted "
                            "user input, an attacker can override your "
                            "instructions (prompt injection)."
                        ),
                        remediation=(
                            "Keep the system instruction in a separate message "
                            "from user content. Pass user text as its own "
                            "'user' role message rather than splicing it into "
                            "the system prompt, and validate/escape it first."
                        ),
                        category=self.category,
                        cwe="CWE-94",
                    )

    def _value_mixes_input(self, value: ast.AST) -> bool:
        """True if value is an f-string with interpolation or a + concat
        that includes a non-constant (i.e. a variable)."""
        if isinstance(value, ast.JoinedStr):  # f-string
            return any(isinstance(v, ast.FormattedValue) for v in value.values)
        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add):
            return self._contains_name(value)
        return False

    def _contains_name(self, node: ast.AST) -> bool:
        return any(isinstance(n, ast.Name) for n in ast.walk(node))

    def _interpolates_input(self, value: ast.AST) -> bool:
        """True if at least one interpolated expression looks like untrusted
        input, by name (user_input, question, request.json, ...)."""
        for n in ast.walk(value):
            if isinstance(n, ast.Name) and n.id.isupper():
                continue  # SYSTEM_PROMPT, TEMPLATE: a constant, not input
            if isinstance(n, ast.Name) and _INPUT_HINTS.search(n.id):
                return True
            if isinstance(n, ast.Attribute) and _INPUT_HINTS.search(n.attr):
                return True
            if isinstance(n, ast.Call):
                name = getattr(n.func, "id", None) or getattr(n.func, "attr", "")
                if name in {"input", "get", "getenv"} or _INPUT_HINTS.search(name or ""):
                    return True
        return False

    # ---- JS/TS: regex-based ----
    def _scan_js_like(self, file_path: str, content: str) -> Iterable[Finding]:
        for i, line in numbered_lines(file_path, content):
            stripped = line.lstrip()
            if stripped.startswith(("//", "*", "/*")):
                continue
            # The *target* must be prompt-like: `const prompt = ...`,
            # `systemPrompt: ...`, `role: "system", content: ...`.
            if not (_JS_PROMPT_TARGET.search(line) or _JS_SYSTEM_ROLE.search(line)):
                continue
            # template literal with interpolation: `...${...}...`
            interpolated = _first_template_interpolation(line)
            if interpolated is not None and _INPUT_HINTS.search(interpolated):
                yield Finding(
                    rule_id="CANARY-PI-002",
                    title="Template literal interpolated into a prompt",
                    severity=Severity.MEDIUM,
                    file_path=file_path,
                    line=i,
                    snippet=line.strip(),
                    explanation=(
                        "A prompt-related string uses template interpolation. "
                        "If the interpolated value is user-controlled, this is "
                        "a prompt injection vector."
                    ),
                    remediation=(
                        "Separate system instructions from user content using "
                        "the messages array (role-based). Never build a single "
                        "prompt string from untrusted input."
                    ),
                    category=self.category,
                    cwe="CWE-94",
                )
