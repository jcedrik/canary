# Changelog

## 0.3.0 (2026-12)

- **New: MCP server.** `canary-mcp` runs canary as a Model Context Protocol
  server over stdio, so a coding agent (Claude Code, Cursor, VS Code) can scan
  code as it writes it. Four read-only tools: `scan_code` (a code string with
  a file name, no file read or written), `scan_path` (a file or directory
  under the workspace root), `list_rules` and `explain_rule`. A scan returns
  the CLI's JSON report: same findings, rule ids, severities and masked
  snippets, listed worst first. Install with `pip install "canary-sast[mcp]"`
  (Python 3.10 or later; MCP SDK 1.x from 1.23.0, the first release with the
  fix for CVE-2025-66416, or 2.x); core canary still has no runtime
  dependency, and `canary-mcp` without the extra exits with code 2 and says
  what to install. Config examples in the README, "Use from a coding agent
  (MCP)".
- **Security (MCP):** `scan_path` refuses any path that leaves the workspace
  root, first as text (`..`, another drive, `\\host` and `//host` network
  paths, which are never resolved) and then once links are resolved, before
  checking that it exists, and scans only regular files and directories.
  Without `--root`, the root is `$CLAUDE_PROJECT_DIR` or the current
  directory, and a default root that is `/` or the home directory is
  refused. `scan_code` refuses code over 1,000,000 bytes; `scan_path` stops
  after 20,000 files or 60 seconds and marks the report `truncated`; one
  call lists at most 200 findings, worst first. Scans run in a worker
  thread, one at a time, so the server keeps answering during a scan.
  Unexpected errors reach the caller only as "internal error while
  scanning". File paths in results are never absolute. stdio only, no
  network. New rows TM-M1 to TM-M6 in `docs/THREAT_MODEL.md`.
- **New: rule catalog.** `canary/rules.py` describes every rule (title,
  severity, OWASP LLM Top 10, CWE, why, fix) without running a scan;
  `tests/test_rules.py` checks it against what each detector reports.
- **Internal:** `Scanner.scan_source(name, data)` scans content without a
  file, through the same code path as a file read from disk.
- **CI:** the test job installs the `mcp` extra, so the server tests run on
  Python 3.10 to 3.13 (on 3.9 the extra installs nothing and they are
  skipped).

## 0.2.1 (2026-12)

A security and hardening release: no new rule. It fixes ways a scanned
repository could hide code from canary, make it read or write files it
should not, forge its report or slow it down, and it fixes a script
injection in the GitHub Action. Upgrade if canary runs on pull requests from
people you do not fully trust. The list of what was fixed, what is accepted
and what is still open is in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

On the ten benchmark snapshots (`bench/snapshots.txt`), 0.2.1 reports the
same 222 findings in the same 4,525 files as 0.2.0, finding for finding.

- **Docs:** a threat model for canary itself, `docs/THREAT_MODEL.md`, with a
  test behind every verified statement (`tests/test_threat_model.py`).
- **Fix (line counting):** only a line feed ends a line (`\r\n` and `\r` are
  read as one, as before). A form feed, a vertical tab, U+001C to U+001E,
  U+0085, U+2028 or U+2029 inside a line no longer cuts it in two: that hid
  the finding from the rules that read line by line (the JS/TS prompt rule,
  the logging, guardrail and secrets rules) and moved every later line
  number, which also shifted the tool body the excessive-agency rule reads.
  In JavaScript and TypeScript, where U+2028 and U+2029 do end a line, the
  text after one is read as its own statement and reported at the line it
  sits on. **Baselines:** below such a character, findings of the syntax-based
  rules used to carry the snippet of another line; they now carry their own,
  so a baseline entry made for them no longer matches and the finding shows
  again, once. SARIF fingerprints of those findings change once too.
- **Fix (file names):** the rules now read `.PY`, `.JS` and the like as they
  read `.py` and `.js`. Such files were counted as scanned but skipped by the
  syntax-based rules and the JS/TS prompt rule.
- **Hardening (Python sources):** a Python file is analysed in each way
  Python may read it, and the findings are merged. The UTF-8 text, all canary
  read before, is always the first reading and always analysed. The others:
  - a byte order mark at the start is dropped (Python's parser refuses it,
    which left such files without syntax-based checks);
  - a file whose first two lines declare another encoding (PEP 263, for
    example `# coding: utf-7`) is also decoded with it, the way a script is
    decoded (through a text file, 8192 bytes at a time) and the way an
    imported module is (in one call; a carriage return it produces read as a
    character, as Python 3.9 to 3.12 mostly do, and as a line end, as 3.13
    does; not for a file with a NUL byte or declared in punycode, which
    Python cannot import);
  - a file with a NUL character, which the parser refuses, is also read with
    each NUL as a space, glued the way Python 3.9 and 3.10 glue the lines of
    such a script (after a coding declaration, 3.10 glues only the first
    lines and then lets a NUL drop the rest of its line), and cut at the
    first NUL, where a decoded NUL ends an imported module;
  - a file that ends with a backslash is also read without it: Python 3.9
    to 3.11 import such a module when its lines end with `\r\n`.

  This follows what CPython 3.9 to 3.13 were seen to do, with
  `tools/observe_readings.py`; it is not a proof. canary 0.2.0 reported 8 of
  the 35 files in `tests/python_reading_cases.py`, each of which some
  interpreter runs; 0.2.1 reports all of them. Limits are listed in
  `docs/THREAT_MODEL.md` (TM-T5, TM-T6).

  Each reading is a full analysis. Every decoding (the UTF-8 text and the
  declared ones, at most four) is analysed; the other readings share what
  is left of 4 million characters per file, most likely first. A reading
  that does not fit is skipped, and the report counts the file as only
  partly analysed (`partly_analysed` in JSON and SARIF, and in the text
  header). A file with many readings can reach that from a few hundred KB.
  So one file costs at most the analysis of 4 million characters, whatever
  its size: about 20 s on the densest code found, where an ordinary file
  costs at most the analysis of its own size (up to 1 MB, about 5 s).
- **New (reports):** `partly_analysed`, the number of files whose readings
  did not all fit the scan budget (see above), in the JSON report, the SARIF
  run properties and, when not zero, the text header.
- **Hardening (scanner):** warnings Python gives while parsing scanned code
  (an invalid escape in a string, for example) no longer reach the log, and
  no longer stop the syntax-based rules when warnings are turned into errors.
- **Hardening (reports):** a report stays proportional to the scanned code.
  A rule reports a line at most once, and a snippet longer than 400
  characters is cut (with `…`) after credential-shaped values are masked.
  Baselines from older reports still match: their snippets get the same
  treatment when loaded. SARIF fingerprints of findings on lines longer than
  400 characters change once, so code scanning closes and reopens those
  alerts.
- **Hardening (scanner):** a single-file scan path that is a symlink follows
  the same filters as a symlink met while walking a directory: a target inside
  any directory the walk skips (for example `.git`, `node_modules`, `build`,
  and test directories unless `--include-tests`), counted from where the link
  and its target meet, is not read and is counted in `skipped_symlinks`. A
  target elsewhere is read as before. The text header now says these links
  point to files outside the tree or in skipped directories.
- **Hardening (reports):** every value matched by the secrets patterns is
  masked in a finding's snippet, whichever rule produced the finding and
  however many such values the line holds; before, only the first value
  matched by the secrets rule was. Baselines from older reports still match:
  their snippets are masked the same way when loaded. Regenerate them anyway,
  since an older report may hold full keys. SARIF fingerprints of findings on
  such lines change once, so code scanning closes and reopens those alerts.
- **Performance (JS/TS prompt rule, logging rule):** template-literal
  interpolations and interpolated names in log strings are found in time
  linear in the line length, with the same results as before.
- **CI:** the workflow's default token is read-only; `security-events: write`
  is granted only to the self-scan job that uploads SARIF. The README's Action
  example sets the permission on the job the same way.
- **Change (scan path):** a scan path, directory or single file, that leads
  from inside the workspace (`$GITHUB_WORKSPACE` when it names a directory,
  else the current directory) to outside it through a symbolic link is now
  refused with exit code 2 and a message saying so. The path is followed as
  typed, and relative paths are followed from the shell's current directory
  (`$PWD` when it names the current directory). A current directory that a
  program entered through a link (for example a CI step's working directory)
  is not detected. A link that stays inside the workspace, and a path that leaves it without a link
  (an absolute path elsewhere, `..`), are scanned as before. To scan a link's
  target on purpose, pass the target path.
- **Hardening (file reading):** the scanner reads regular files only. A FIFO,
  device or socket with a scannable name is skipped instead of read, and a
  file is read no further than one byte past the 1 MB limit, even if it
  grows after being measured. Text is decoded as before.
- **Performance (JS/TS prompt rule):** the pattern that finds prompt-like
  assignments in JavaScript and TypeScript lines now runs in time linear in
  the line length. It matches the same lines as before.
  `tests/test_scan_performance.py` times single 40,000-character lines.
- **Hardening (text report):** control characters, line separators,
  bidirectional formatting characters and bytes that are not valid UTF-8,
  taken from scanned file names and source lines, are shown escaped (`\x1b`,
  `\x0a`, `\u202e`, `\xff`) in the text report, so its line structure and
  reading order are fixed. Other non-ASCII text and tabs are unchanged.
- **Hardening (report output):** under the current directory, `-o/--output`
  writes the report through a temporary file and an atomic rename, so an
  existing entry at that path (a symlink, a hard link) is replaced rather than
  written through, and a symlinked directory on the way is refused (exit
  code 2). Outside the current directory the path is the caller's choice, so
  `-o /dev/stdout` keeps working. A new report file gets the usual
  `0666 & ~umask` mode; an existing file keeps its mode. The GitHub Action
  removes any existing report file before scanning and stops with canary's
  own error if the scan fails (exit code above 1); the README's manual
  recipe does the same.
- **Hardening (scanner):** when scanning a directory, a symlinked file is
  read only if its target is inside the scanned tree and not inside a
  directory the walk skips (`.git`, `node_modules`, test directories unless
  `--include-tests`); other symlinked files are skipped and counted
  (`skipped_symlinks` in JSON and SARIF properties, and in the text header).
- **Security (GitHub Action):** `action.yml` no longer expands
  `${{ inputs.* }}` inside `run:` scripts. Inputs are passed through `env:`
  and quoted, so an input holding quotes or `$( )` (for example a branch name
  passed into `path`) can no longer run shell commands. Option values are
  attached as `--opt=value` and the scan path follows `--`, so a value
  starting with `-` cannot be read as another option. A baseline path is no
  longer split on spaces or glob-expanded. `tests/test_action.py` renders
  each step with hostile inputs and checks that nothing runs and that every
  input reaches canary or pip as one argument.

## 0.2.0 (2026-10)

**Release and validation chronology.** Development changes were committed with
September 2026 author dates. The benchmark artifacts in this release were
produced using repository snapshots obtained on October 10, 2026; they are
October validation evidence, not evidence of a September benchmark run.
GitHub Actions first ran on October 11, 2026, after the commits were pushed.
The PyPI publication is also an October 2026 release event; consult the
PyPI release history for its exact timestamp. These are distinct milestones:
development, validation, CI execution, and distribution.

The first release that was measured before it was shipped. `bench/` scans ten
public LLM application repositories (adk-samples, openai-agents-python,
anthropic-cookbook, vanna, crewAI-examples, chat-langchain, Chainlit cookbook,
pydantic-ai, mem0, open_deep_research) and every finding was reviewed in
context. See `bench/RESULTS.md`.

What the benchmark changed:

- 0.1.0 produced **2,230 findings** on those repos. 0.2.0 produces **222**,
  about 10x fewer, with the true positives kept (31/33 on the prompt-injection
  rule). 834 of the 2,230 were in files 0.2.0 no longer reads by default
  (test files and directories, docs, `.github`); on the files both versions
  read it is 1,396 against 222, about 6x fewer.
- Test directories, fixtures, cassettes and docs are skipped by default
  (`--include-tests` restores them). They were the source of most noise.
- `CANARY-PI-001` now requires both a prompt-like target *and* an input-like
  interpolated value. `message = f"Deleted {name}"` is no longer injection.
- `CANARY-PII-001` dropped `message`, `content` and `response` from its PII
  list and only looks at identifiers inside the log call, not at prose.
- `CANARY-GR-001` ignores comments, docstrings, mocks, imports and data files,
  and is now **LOW** severity: measured precision is ~24 %, so it is a prompt
  to look, not a verdict.
- Secret patterns are word-boundary anchored (`task-...` is not an OpenAI key),
  skip 400+ character data lines, honour `gitleaks:allow` / `noqa: S105`, and
  treat PostHog `phc_` project tokens as public by design.

New:

- **`CANARY-EA-001` / `EA-002`, excessive agency (OWASP LLM06).** AST-based:
  functions exposed as agent or MCP tools (`@tool`, `@mcp.tool()`,
  `tools=[...]`, `FunctionTool(...)`) whose body reaches `subprocess`,
  `os.system`, `eval`/`exec`, file writes or raw SQL with no validation step.
- **OWASP LLM Top 10 (2025) mapping** on every finding, in text, JSON and SARIF.
- **SARIF 2.1.0 output** (`--format sarif`) with `security-severity`, CWE and
  OWASP tags, so findings appear in GitHub code scanning and PR annotations.
- **Reusable GitHub Action** (`uses: jcedrik/canary@v0.2`) that scans, uploads
  the SARIF and gates the build.
- **Inline suppression**: `# canary: ignore CANARY-PI-001` (or bare
  `# canary: ignore`), `//` works too.
- **`--baseline report.json`** to accept existing findings and fail only on new
  ones.
- `-o/--output`, `--include-tests`, `--version`.
- Package renamed to **`canary-sast`** on PyPI. The previous README pointed to
  `canary-scan`, which is an unrelated package owned by someone else.
- CI: ruff lint + format, Python 3.9 to 3.13, self-scan uploaded to code
  scanning, trusted publishing to PyPI on `v*` tags.

## 0.1.0 (2026-06)

Initial release: four detectors (prompt injection, exposed secrets, missing
guardrails, PII logging), text and JSON output, exit-code gating.
