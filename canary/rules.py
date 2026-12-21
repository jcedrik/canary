"""The rule catalog: what each rule id means, without running a scan.

The detectors build their findings themselves; this table restates, per
rule, the title, severity, category, CWE, explanation and fix they put in a
finding, so that a client (the MCP server's list_rules and explain_rule) can
describe a rule before any finding exists. tests/test_rules.py runs every
rule on a sample and checks that the finding says what this table says, so
the two cannot drift apart.
"""

from __future__ import annotations

from typing import Optional

from .findings import OWASP_BY_RULE, OWASP_LLM_TOP10, Severity

_PYTHON = ["Python (.py)"]
_JS = ["JavaScript / TypeScript (.js, .jsx, .ts, .tsx)"]
_ALL = ["every scanned file type"]
_CODE = ["every scanned file type except .json, .yaml, .yml"]
_CODE_NO_ENV = ["every scanned file type except .json, .yaml, .yml, .env"]

_SECRET_WHY = (
    "A credential appears to be committed directly in the "
    "code. Anyone with repo access (or a leaked clone) can "
    "use it, and it stays in git history even after removal."
)
_SECRET_FIX = (
    "Move the secret to an environment variable or a secret "
    "manager, rotate the exposed key immediately, and purge "
    "it from git history (git filter-repo / BFG)."
)


def _secret(rule_id: str, label: str, severity: Severity, how: str) -> dict:
    return {
        "id": rule_id,
        "title": f"{label} hardcoded in source",
        "severity": severity,
        "category": "Exposed Secrets",
        "cwe": "CWE-798",
        "languages": _ALL,
        "how": how,
        "why": _SECRET_WHY,
        "fix": _SECRET_FIX,
    }


_RULES: list[dict] = [
    {
        "id": "CANARY-PI-001",
        "title": "User input concatenated directly into a prompt",
        "severity": Severity.HIGH,
        "category": "Prompt Injection",
        "cwe": "CWE-94",
        "languages": _PYTHON,
        "how": "AST: prompt-like target, input-like interpolation",
        "why": (
            "A prompt is built by interpolating a variable into "
            "a template. If that variable contains untrusted "
            "user input, an attacker can override your "
            "instructions (prompt injection)."
        ),
        "fix": (
            "Keep the system instruction in a separate message "
            "from user content. Pass user text as its own "
            "'user' role message rather than splicing it into "
            "the system prompt, and validate/escape it first."
        ),
    },
    {
        "id": "CANARY-PI-002",
        "title": "Template literal interpolated into a prompt",
        "severity": Severity.MEDIUM,
        "category": "Prompt Injection",
        "cwe": "CWE-94",
        "languages": _JS,
        "how": "pattern",
        "why": (
            "A prompt-related string uses template interpolation. "
            "If the interpolated value is user-controlled, this is "
            "a prompt injection vector."
        ),
        "fix": (
            "Separate system instructions from user content using "
            "the messages array (role-based). Never build a single "
            "prompt string from untrusted input."
        ),
    },
    {
        "id": "CANARY-EA-001",
        "title": "Agent tool executes shell or eval with model-controlled input",
        "severity": Severity.HIGH,
        "category": "Excessive Agency (agent tools)",
        "cwe": "CWE-78",
        "languages": _PYTHON,
        "how": "AST: decorated or registered tool functions",
        "why": (
            "The model can call this tool with arbitrary arguments. "
            "A prompt-injected model therefore gets arbitrary code "
            "or command execution on the host."
        ),
        "fix": (
            "Never pass model output to a shell. Use an allowlist of "
            "commands with fixed argument shapes, validate every "
            "argument against a schema, and require human "
            "confirmation for destructive actions."
        ),
    },
    {
        "id": "CANARY-EA-002",
        "title": "Agent tool writes files or runs raw SQL without validation",
        "severity": Severity.MEDIUM,
        "category": "Excessive Agency (agent tools)",
        "cwe": "CWE-22",
        "languages": _PYTHON,
        "how": "AST",
        "why": (
            "This tool performs a side effect (filesystem write, "
            "delete, or database statement) on arguments the model "
            "controls. Path traversal and SQL injection become "
            "reachable through the prompt."
        ),
        "fix": (
            "Constrain paths to a sandbox directory (resolve and "
            "check relative_to), use parameterized queries, and "
            "scope the tool to the minimum capability it needs."
        ),
    },
    _secret("CANARY-SEC-001", "OpenAI API key", Severity.CRITICAL, "anchored pattern"),
    _secret("CANARY-SEC-002", "Anthropic API key", Severity.CRITICAL, "anchored pattern"),
    _secret("CANARY-SEC-003", "Google / GCP API key", Severity.CRITICAL, "anchored pattern"),
    _secret("CANARY-SEC-004", "AWS access key id", Severity.CRITICAL, "anchored pattern"),
    _secret("CANARY-SEC-005", "Generic bearer/secret assignment", Severity.HIGH, "pattern"),
    {
        "id": "CANARY-PII-001",
        "title": "Possible sensitive data written to logs",
        "severity": Severity.MEDIUM,
        "category": "PII / Sensitive Data Logging",
        "cwe": "CWE-532",
        "languages": _CODE,
        "how": "identifiers inside the log call",
        "why": (
            "A logging statement references what looks like personal "
            "data or raw model input/output. Logs are often shipped to "
            "third parties and retained long-term, so this can leak "
            "PII and violate Law 25 / GDPR."
        ),
        "fix": (
            "Redact or hash sensitive fields before logging. Log "
            "identifiers and metadata, never raw user content, "
            "credentials, or full prompts/responses."
        ),
    },
    {
        "id": "CANARY-GR-001",
        "title": "LLM call with no visible output guardrail",
        "severity": Severity.LOW,
        "category": "Missing Output Guardrails",
        "cwe": "CWE-20",
        "languages": _CODE_NO_ENV,
        "how": "windowed heuristic (advisory)",
        "why": (
            "A model is invoked but there is no nearby moderation, "
            "schema validation, or output filtering. Raw model output "
            "can contain injected instructions, unsafe content, or "
            "malformed data that downstream code trusts."
        ),
        "fix": (
            "Validate the model's output before using it: enforce a "
            "schema (e.g. Pydantic), run a moderation/safety check, and "
            "constrain it to an allowlist of expected actions."
        ),
    },
]


def _public(rule: dict) -> dict:
    owasp = OWASP_BY_RULE[rule["id"].rsplit("-", 1)[0]]
    out = dict(rule)
    out["severity"] = rule["severity"].label()
    out["owasp"] = owasp
    out["owasp_title"] = OWASP_LLM_TOP10[owasp]
    out["languages"] = list(rule["languages"])
    return out


def all_rules() -> list[dict]:
    """Every rule, as plain JSON-ready dictionaries, in rule id order."""
    return [_public(r) for r in _RULES]


def get_rule(rule_id: str) -> Optional[dict]:
    """One rule by id, case-insensitive, or None."""
    wanted = rule_id.strip().upper()
    for rule in _RULES:
        if rule["id"] == wanted:
            return _public(rule)
    return None


def rule_ids() -> list[str]:
    return [r["id"] for r in _RULES]
