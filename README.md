# canary

[![CI](https://github.com/jcedrik/canary/actions/workflows/ci.yml/badge.svg)](https://github.com/jcedrik/canary/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/canary-sast.svg)](https://pypi.org/project/canary-sast/)
[![Python](https://img.shields.io/pypi/pyversions/canary-sast.svg)](https://pypi.org/project/canary-sast/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)

Static security scanner for **LLM and AI-agent code**. Reads your source, never
runs a model, finds the failure modes classic SAST does not know about, and
fails the build.

```
canary ./my-app --fail-on high
```

```mermaid
flowchart LR
    A[Source tree] --> B[Scanner<br/>walks files, skips tests/vendored]
    B --> C1[Prompt injection<br/>Python AST + JS/TS]
    B --> C2[Excessive agency<br/>Python AST: agent & MCP tools]
    B --> C3[Exposed secrets<br/>anchored provider patterns]
    B --> C4[Guardrails / PII logging<br/>windowed heuristics]
    C1 & C2 & C3 & C4 --> D[Findings<br/>rule id, CWE, OWASP LLM Top 10]
    D --> E1[text]
    D --> E2[JSON]
    D --> E3[SARIF 2.1.0<br/>GitHub code scanning]
    D --> F{{exit 1 at or above --fail-on}}
```

## What it catches

| Rule | Category | OWASP LLM Top 10 | Severity | How |
|---|---|---|---|---|
| `CANARY-PI-001` | Untrusted input spliced into a prompt (Python) | LLM01 Prompt Injection | High | AST: prompt-like target, input-like interpolation |
| `CANARY-PI-002` | Same, in JS/TS template literals | LLM01 | Medium | pattern |
| `CANARY-EA-001` | Agent/MCP tool runs shell, `eval`, `exec` on model-controlled args | LLM06 Excessive Agency | High | AST: decorated or registered tool functions |
| `CANARY-EA-002` | Agent/MCP tool writes files or raw SQL without validation | LLM06 | Medium | AST |
| `CANARY-SEC-001..004` | OpenAI / Anthropic / Google / AWS keys in source | LLM02 Sensitive Information Disclosure | Critical | anchored patterns, value redacted in the report |
| `CANARY-SEC-005` | Generic `api_key = "..."` assignment | LLM02 | High | pattern |
| `CANARY-PII-001` | Personal data or credentials written to logs | LLM02 | Medium | identifiers inside the log call |
| `CANARY-GR-001` | Model call with no visible output validation | LLM05 Improper Output Handling | Low (advisory) | windowed heuristic |

Every finding carries a stable rule id, a CWE, the OWASP LLM Top 10 category,
a plain-language *why* and a concrete *fix*.

## Numbers

Measured on ten public LLM application repositories (Google ADK samples,
openai-agents-python, anthropic-cookbook, vanna, crewAI examples,
chat-langchain, Chainlit cookbook, pydantic-ai, mem0, open_deep_research),
4,525 files, every reviewed finding read in context (first-pass labels, see below). Full tables and the
per-finding labels are in [`bench/RESULTS.md`](bench/RESULTS.md) and
[`bench/results/labels.csv`](bench/results/labels.csv).

| | v0.1.0 | v0.2.0 |
|---|---:|---:|
| Findings on the same 10 repos | 2,230 | 222 |
| … in files 0.2.0 skips by default (test files and directories, docs, `.github`) | 834 | not read |
| … in files both versions read | 1,396 | 222 |
| `CANARY-PI-001` precision (reviewed) | not measured | 31 / 33 = **94 %** |
| `CANARY-PII-001` precision (reviewed) | not measured | 2 / 3 |
| `CANARY-GR-001` precision (sample of 37) | not measured | 9 / 37 = 24 %, hence downgraded to Low |
| `CANARY-SEC-005` reviewed true positives | not measured | 0 / 2 |
| Throughput | | ~140 files/s, 33 s for all ten repos |

What this says, honestly: the prompt-injection and excessive-agency rules are
the ones to gate a build on. The guardrail rule is a hint. The generic secret
rule finds mostly fixtures; the provider-specific ones (`SEC-001..004`) are
the ones that matter and they produced zero false positives after anchoring.
Recall is discussed under [What canary misses](#what-canary-misses).

About the labels: the 77 reviewed findings were labelled in a first pass with
assistant help, and **0 of 77 have been confirmed by the maintainer yet**. The
precision figures above rest on those first-pass labels until
`python bench/review_labels.py --work DIR` has been run on them; `bench/RESULTS.md`
shows the confirmed count per rule.

## What canary misses

canary matches shapes, not data flow. Rewrite a real issue into a shape it
does not know and it goes quiet. [`tests/test_evasion.py`](tests/test_evasion.py)
holds **36 such rewrites** that canary misses today (and 13 textbook cases it
still catches). It is a list of known bypasses, not every bypass there is. Each
miss is a strict `xfail`: the day a change catches one, CI fails until the
list is updated.

| Area | Missed when the code ... | Example |
|---|---|---|
| Prompt injection (12) | builds the string with `.format()`, `%`, `join`, `+=`, `string.Template` | `prompt = "Answer: {}".format(user_input)` |
| | assigns to an attribute, an annotated name, or a neutral name | `self.prompt = f"...{user_input}"`, `p = f"...{user_input}"` |
| | puts the f-string straight into the messages list | `{"role": "system", "content": f"Rules. {user_input}"}` |
| | renames the input first, or returns the f-string from a helper without assigning it to a prompt-like name | `q = request.json["q"]; prompt = f"{q}"` |
| | (JS/TS) opens the template literal on one line and interpolates on the next | `` const prompt = `You are a bot. `` then `${userInput}` on the next line |
| Excessive agency (10) | imports the sink under another name | `from os import system`, `import subprocess as sp` |
| | calls the sink from a helper, `getattr`, a lambda, or `asyncio.create_subprocess_shell` | `def _do(c): os.system(c)` called by the tool |
| | registers the tool in another file, or with a decorator path canary does not list | `@langchain_core.tools.tool` |
| | has a validation-sounding word anywhere in the function, signature, docstring or comments included | `# TODO: validate cmd` silences the rule |
| Secrets (3) | splits the key across two literals | a real key written as `"sk-proj-" + "<rest>"` |
| | has a placeholder word on the line, even inside another word (**a bug**: `here` matches `everywhere`) | a real key followed by `# shared everywhere` |
| | sits on a line over 400 characters | a key inside a long config dict |
| PII in logs (7) | puts a bare PII name first in an f-string (**a bug**: the prefix sticks to the name; `f`, `F` and `rf` alike) | `logger.info(f"signup {email}")` |
| | logs through `log.` or `_logger.`, at `exception` or `critical` level, or over several lines | `_logger.info("signup %s", email)` |
| Scanner scope (4) | sits under `build/` or `testing/` when canary walks a parent directory (`testing/` is scanned with `--include-tests`; passing the directory itself scans it) | `canary .` skips `src/build/prompts.py` |
| | lives in a `.ipynb` notebook or a `.toml` file, which are never read | `client = OpenAI(api_key="sk-...")` in a notebook |

What these rewrites have in common: no taint tracking across statements,
functions or files, no alias resolution, and keyword heuristics that a
comment can satisfy. Use canary as a fast first gate next to a data-flow
tool, not instead of one.

### Recall

`python bench/recall.py` prints three figures, from strongest to weakest
evidence:

| Evidence | Recall | What it is |
|---|---|---|
| Confirmed labels | **not measurable with confirmed labels** | The headline figure. No label has been confirmed by the maintainer yet (0 of 77 labelled findings, 222 findings in total; 0 of 163 candidate misses). |
| Synthetic evasion suite (49 cases) | 13 / 49 = 27% | `tests/test_evasion.py`: 13 textbook cases caught, 36 bypasses missed. A synthetic suite built to evade canary, **not real code**: the ratio depends only on how many bypasses were written, so it shows where the blind spots are, not how often they occur. `python -m pytest tests/test_evasion.py -q -k "still_caught or known_bypass"` → `13 passed, 2 deselected, 36 xfailed`. |
| Unconfirmed assistant labels, `CANARY-PI-001` only | 31 / 92 = 34% | **Unconfirmed.** Found: the 31 PI-001 findings labelled TP in the first pass. Missed: 61 of the 163 candidate prompts that `bench/recall_candidates.py` lists on the benchmark snapshots and PI-001 does not flag, labelled TP by an assistant. |

How the candidate prompts are counted: one row per prompt (every statement
building the same variable or return value in one function); a prompt
canary already flags is left out entirely; user and assistant chat-message
content is left out, because that is canary's own recommended fix. The net is
a heuristic in its own right (string-built prompts assigned to prompt-like
names, returns, keyword arguments, system messages), so the figure is recall
against that net, not against every real issue; prompts assembled by other
means (template engines, helper classes) are outside it.

The candidates and their labels are in
[`bench/results/recall_candidates.csv`](bench/results/recall_candidates.csv),
in the same format as `labels.csv`, so the maintainer confirms them with
`python bench/review_labels.py --labels bench/results/recall_candidates.csv --work DIR`.
`python bench/recall_candidates.py --work DIR` regenerates the list from the
checkouts in `bench/snapshots.txt` and keeps existing labels.

## Install

```bash
pip install canary-sast
```

Or from source:

```bash
git clone https://github.com/jcedrik/canary.git
cd canary
pip install -e .
```

The CLI is `canary`. Zero runtime dependencies, standard library only.

## Usage

```bash
canary ./my-app                       # human-readable report
canary ./my-app --format json         # machine-readable
canary ./my-app --format sarif -o canary.sarif   # GitHub code scanning
canary ./my-app --min medium --fail-on high      # gate the build
canary ./my-app --baseline accepted.json         # fail only on new findings
canary ./my-app --include-tests                  # also scan tests/ and fixtures
```

| Flag | Default | Description |
|---|---|---|
| `--format` | `text` | `text`, `json` or `sarif` |
| `-o`, `--output` | stdout | write the report to a file |
| `--min` | `info` | only report findings at or above this severity |
| `--fail-on` | `high` | exit 1 if any finding meets this severity |
| `--baseline` | none | JSON report whose findings are considered accepted |
| `--include-tests` | off | scan test dirs, fixtures, cassettes and docs too |

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` usage error.
A scan path, directory or file, that leads from inside the workspace
(`$GITHUB_WORKSPACE` when it names a directory, else the current directory) to
outside it through a symbolic link is refused with exit code `2`; name the
target directly if that is intended. The path is checked as typed, from the
shell's `$PWD`; a current directory that a program entered through a link (for
example a CI step's working directory) is not detected.

Inline suppression, when a finding is accepted on purpose:

```python
prompt = f"Summarize: {document}"  # canary: ignore CANARY-PI-001
```

## Use in CI

As a reusable Action (scans, uploads SARIF to the Security tab, then gates):

```yaml
jobs:
  canary:
    runs-on: ubuntu-latest
    permissions:  # only this job can write code-scanning results
      contents: read
      security-events: write
      actions: read  # only needed in private repositories
    steps:
      - uses: actions/checkout@v4
      - uses: jcedrik/canary@v0.2
        with:
          path: .
          fail-on: high
```

Or by hand:

```yaml
- run: pip install canary-sast && rm -f -- canary.sarif && (canary . --format sarif -o canary.sarif || [ $? -eq 1 ])
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: canary.sarif }
- run: canary . --fail-on high
```

## Use from a coding agent (MCP)

`canary-mcp` runs canary as a [Model Context Protocol](https://modelcontextprotocol.io)
server over stdio, so a coding agent (Claude Code, Cursor, VS Code and any
other MCP client) can scan the code it writes while it writes it. Not on PyPI
yet: install from a clone until the next release.

```bash
pip install -e ".[mcp]"   # Python 3.10+; adds the MCP SDK, core canary stays dependency-free
```

| Tool | What it does |
|---|---|
| `scan_code` | Scans a code string. A `filename` (`agent.py`, `src/chat.ts`) picks the language; no file is read or written |
| `scan_path` | Scans a file or directory under the workspace root |
| `list_rules` | Every rule with its severity, OWASP LLM Top 10 id and CWE |
| `explain_rule` | One rule: what it detects, why it matters, how to fix it |

A scan returns the CLI's JSON report (`canary --format json`): the same
findings, rule ids, severities and masked snippets, listed worst first.
`include_tests` and `min_severity` work like `--include-tests` and `--min`.

Claude Code:

```bash
claude mcp add --transport stdio canary -- canary-mcp
```

or, shared with the team, in `.mcp.json` at the project root:

```json
{
  "mcpServers": {
    "canary": { "command": "canary-mcp", "args": ["--root", "${CLAUDE_PROJECT_DIR:-.}"] }
  }
}
```

Cursor, in `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "canary": { "type": "stdio", "command": "canary-mcp", "args": ["--root", "${workspaceFolder}"] }
  }
}
```

VS Code, in `.vscode/mcp.json`:

```json
{
  "servers": {
    "canary": { "type": "stdio", "command": "canary-mcp", "args": ["--root", "${workspaceFolder}"] }
  }
}
```

If `canary-mcp` lives in a virtual environment, give its full path as
`command`. Without `--root`, the root is `$CLAUDE_PROJECT_DIR` when it names a
directory (Claude Code sets it), else the directory the client starts the
server in; a default root that is `/` or your home directory is refused, so
pass `--root` there.

The caller of these tools is a model, and a prompt injection can steer a
model, so the server is stricter than the CLI:

- **Read-only.** Every tool is marked `readOnlyHint`; nothing is executed,
  imported or written.
- **Confined to the workspace.** `scan_path` refuses any path that leaves
  `--root`: first as text (`..`, another drive, a `\\host` or `//host`
  network path, never resolved), then once links are resolved, before it even
  checks whether the path exists. Only regular files and directories are
  scanned, and links inside them follow the CLI's rules.
- **Bounded.** `scan_code` refuses code over 1,000,000 bytes, the largest file
  the scanner reads. `scan_path` stops after 20,000 files or 60 seconds and
  marks the report `truncated`. One call lists at most 200 findings, worst
  first; the counts cover all of them. Scans run in a worker thread, one at a
  time, so the server keeps answering while one runs.
- **Errors say little.** A refused argument comes back with its reason; any
  other error only as "internal error while scanning", with the details in
  the server's log.
- **No network.** stdio only, no listener; the tests run the server with
  every socket connection blocked.
- **Results are data.** Snippets and file names come from the scanned code,
  and the server tells the agent to read them as data, not instructions.

Without the extra, `canary-mcp` exits with code `2` and prints the `pip`
command to run. What can still go wrong is in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) (rows `TM-M1` to `TM-M6`).

## Example

The bundled [`examples/vulnerable_app`](examples/vulnerable_app/app.py) trips
every rule family:

```
canary — scanned 1 file(s)
High: 2  Critical: 1  Medium: 1  Low: 1
OWASP LLM Top 10: LLM01: 1  LLM02: 2  LLM05: 1  LLM06: 1

[CRITICAL] OpenAI API key hardcoded in source  (CANARY-SEC-001)
   examples/vulnerable_app/app.py:15
   > openai.api_key = "sk-p******************************************3456"
   ...
[HIGH] Agent tool executes shell or eval with model-controlled input  (CANARY-EA-001)
   examples/vulnerable_app/app.py:49
   > return subprocess.check_output(cmd, shell=True).decode()
   why: Tool `run_command` calls `subprocess.check_output`. The model can call this tool with arbitrary arguments ...
   fix: Never pass model output to a shell. Use an allowlist of commands ...
   ref: CWE-78 / LLM06
```

![canary scan output](docs/scan-output.png)

## Where canary sits

[garak](https://github.com/NVIDIA/garak) and [promptfoo](https://github.com/promptfoo/promptfoo)
are **dynamic**: they attack a running model with adversarial prompts.
[llm-guard](https://github.com/protectai/llm-guard) and NeMo Guardrails are
**runtime**: they filter inputs and outputs in production. canary is
**static**: it reads the source before anything runs, in CI, in under a
second for most repos. They are complementary. canary tells you that a tool
function hands `cmd` to a shell; garak tells you whether your deployed model
can be talked into calling it.

## Compared with Semgrep

Same files, same commits (`bench/snapshots.txt`), Semgrep 1.189.0 with
local rules from semgrep/semgrep-rules at `8eb1ac1e`: `llm` is its
`ai/ai-best-practices` pack, `classic` is `python/` + `generic/secrets/`.
Generated by `python bench/semgrep_compare.py --work DIR --rules SEMGREP_RULES_DIR`;
full tables, rules and timings in [`bench/SEMGREP.md`](bench/SEMGREP.md).

<!-- semgrep-families:start -->
| Family | canary | Semgrep `llm` | Semgrep `classic` |
|---|---:|---:|---:|
| PI | 35 | 5 | 0 |
| EA | 0 | 10 | 334 |
| SEC | 2 | 0 | 1 |
| PII | 3 | 0 | 5 |
| GR | 182 | 128 | 0 |
| OTHER | 0 | 249 | 1324 |
| **All** | **222** | **392** | **1664** |
<!-- semgrep-families:end -->

What the counts say, and what they do not:

- The tools barely overlap outside the guardrail family. On prompt injection,
  canary's 35 findings and Semgrep's 5 share no location. Semgrep's are from
  rules about other attack paths (`mcp-tool-poisoning-generic`, a rule for
  instructions hidden in MCP tool descriptions, and
  `mcp-unsanitized-return-python`, for tool output returned unsanitized); its
  `*-user-input-in-system-prompt` rules, whose sources are web request objects
  only (Flask/Django `request`, Express `req`), fire 0 times here.
- Semgrep's execution-sink rules (SQL, subprocess, pickle, ...) fire whether or
  not the call is inside an agent tool; canary's agent-tool rules only look
  inside functions exposed as tools, and found none on these repositories.
- None of the Semgrep findings are labelled, so this section says nothing
  about which tool is right more often: it is counts and overlaps only.

## How it works

The scanner walks the tree once, skipping vendored code and (by default) test
directories, and hands each file to every detector. Python detectors parse
the file into an AST, so `CANARY-PI-001` knows the difference between
`prompt = f"...{user_input}"` and `prompt = "..."`, and `CANARY-EA-001` knows
which functions are decorated as tools or passed into `tools=[...]`. JS/TS
and other languages use anchored patterns. Every detector is wrapped so a bug
in one cannot abort the scan.

Design rule, learned from the benchmark: a detector that is wrong three times
out of four gets demoted, not deleted. `GR-001` is Low for that reason.

What can go wrong with canary itself (a pull request that hides a finding, a
symlink that leaks a file outside the scanned tree, script injection through
Action inputs) is in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), with a
test behind every verified claim.

## Benchmark

```bash
pip install -e .
python bench/run_benchmark.py      # shallow-clones bench/repos.txt, scans, writes bench/results/
# review bench/results/labels.csv: set label = TP / FP per row
python bench/summarize.py          # regenerates bench/RESULTS.md
```

Confirming the first-pass labels (a person, not an assistant, answers each prompt):

```bash
python bench/review_labels.py --stats                 # confirmed / first-pass / unreviewed per rule
python bench/review_labels.py --agreement bench/results/second_pass.csv  # where to look first
python bench/review_labels.py --work bench/.work      # show each finding in context, answer t / f
python bench/summarize.py                             # RESULTS.md gains the confirmed count
```

`--work` points at checkouts of the exact commits in `bench/snapshots.txt`:

```bash
grep -v '^#' bench/snapshots.txt | while read -r slug sha; do
  git clone -q --filter=blob:none "https://github.com/$slug" "bench/.work/$slug"
  git -C "bench/.work/$slug" checkout -q "$sha"
done
```

## Roadmap

- [x] SARIF output and GitHub code scanning integration (0.2)
- [x] Inline `# canary: ignore` suppression (0.2)
- [x] `--baseline` for accepted findings (0.2)
- [x] Detectors for agent tool exposure (0.2)
- [ ] KQL export so findings land in Microsoft Sentinel
- [x] MCP server so coding agents can scan as they write (unreleased, `canary-mcp`)
- [ ] Taint tracking across function boundaries
- [ ] Detector for system prompt leakage (LLM07)

## Why I built it

I spent a summer building LLM agents inside a large enterprise, with guardrails
on model input and output and a hard line on PII. The hardening I kept doing by
hand (user text out of system prompts, model output validated, keys and PII
out of code and logs, tools scoped to the minimum) is mechanical enough to
automate. canary is that automation, measured against real code so the
numbers above mean something.

## Security

To report a vulnerability in canary itself, see [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
