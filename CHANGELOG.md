# Changelog

## Unreleased

- **Hardening (reports):** a report stays proportional to the scanned code.
  A rule reports a line at most once, and a snippet longer than 400
  characters is cut (with `…`) after credential-shaped values are masked.
  Baselines from older reports still match: their snippets get the same
  treatment when loaded.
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
