# canary threat model

Scope: canary itself (the CLI, the scanner and detectors, the reports, the
GitHub Action, the MCP server, the release path and the benchmark scripts), not the
applications it scans. Method: Adam Shostack's four questions, with STRIDE
to enumerate what can go wrong. Every "verified" statement below is pinned by
a test in [`tests/test_threat_model.py`](../tests/test_threat_model.py) or
another named test, so those rows fail CI when the code changes. Statements
marked "design review" were read from the code or the workflow files, not
executed.

Version reviewed: canary 0.3.0, which is 0.2.1 plus the MCP server (`canary-mcp`,
rows TM-M1 to TM-M6).

## 1. What are we working on?

canary reads a source tree, runs pattern and AST detectors over each file,
and writes a report (text, JSON or SARIF) plus an exit code that a CI job uses
as a merge gate. It never runs the code it reads. `canary-mcp` (optional
extra `mcp`) offers the same scan to a coding agent as MCP tools over stdio:
`scan_code` (a code string, no file read), `scan_path` (a file or directory
under the workspace root), `list_rules` and `explain_rule`.

```mermaid
flowchart LR
    PR[PR author] -->|commits files| T[(Scanned tree)]
    WA[Workflow author] -->|path, fail-on, baseline, version| A[GitHub Action / CLI flags]
    T --> S[canary scanner + detectors]
    A --> S
    B[(Baseline JSON)] --> S
    S --> R1[Text / JSON report in CI log]
    S --> R2[SARIF -> code scanning]
    S --> G{{Exit code -> merge gate}}
    P[(PyPI canary-sast / Action tag)] -->|installs| A
    AG[Coding agent / model] -->|MCP tool calls over stdio| M[canary-mcp]
    M --> S
    M -->|JSON report| AG
```

Trust boundaries:

| # | Boundary | Who controls the input |
|---|---|---|
| TB1 | Scanned tree -> scanner | Anyone who can open a pull request, including forks |
| TB2 | Workflow inputs -> Action shell steps | The workflow author; sometimes event data they pass through |
| TB3 | Baseline file and inline suppressions -> verdict | Whoever can commit to the branch being scanned |
| TB4 | Reports -> CI logs and code scanning | Read by anyone with access to the logs or alerts |
| TB5 | PyPI package and Action tag -> runner | The maintainer, PyPI, GitHub |
| TB6 | Benchmark: third-party repositories -> bench scripts | The authors of those repositories |
| TB7 | MCP tool arguments -> `canary-mcp` | The coding agent's model, which anything it reads (a web page, an issue, a file) may steer by prompt injection |
| TB8 | MCP tool results -> the agent's model | Whoever wrote the scanned code (snippets, file names, tool names quoted in explanations) |

Assets: the integrity of the gate verdict (a real issue must not pass
silently); secrets that sit in or near the scanned tree; the CI runner and its
token; the trust users put in the published numbers.

## 2. What can go wrong?

| ID | STRIDE | Threat | Status | Evidence |
|---|---|---|---|---|
| TM-T1 | Tampering | A PR rewrites a real issue so no detector matches (aliases, `.format`, helpers, other files) | Verified, by design of pattern matching | 36 known bypasses in `tests/test_evasion.py`; README "What canary misses" |
| TM-T2 | Tampering | A PR adds `# canary: ignore` to the line; no reason or author is required, and the words work inside a string literal too. In a file with several readings (TM-T5, TM-T6), a finding suppressed in one reading also hides the same rule on the same line in the others | Verified | `test_inline_suppression_hides_a_finding_without_a_reason`, `test_ignore_inside_a_string_also_suppresses` |
| TM-T3 | Tampering | A PR adds an entry to the baseline file the workflow passes with `--baseline`, hiding a new finding; one entry hides every identical line of that file | Verified (when the baseline is read from the PR branch) | `test_a_baseline_entry_hides_a_finding`, `test_one_baseline_entry_hides_every_identical_line` |
| TM-T4 | Tampering | A Python file the parser refuses, or on which a check crashes, gets no finding from the syntax-based rules, silently; a file over 1 MB is not read and not counted | Verified | `test_unparsable_python_yields_no_python_findings`, `test_a_check_that_crashes_looks_like_no_finding`, `test_a_file_over_the_size_limit_is_skipped_without_a_count` |
| TM-T5 | Tampering | The code Python runs is not the UTF-8 text canary read: the `.py` file declares another encoding (`# coding: utf-7`), or starts with a byte order mark, which the parser refuses (TM-T4) | **Mitigated in 0.2.1**: besides the UTF-8 text, the file is analysed as decoded with its declaration, the way a script is decoded and the way an imported module is, and the findings are merged; a byte order mark is dropped, and a file ending in a backslash is also read without it. This follows observed behaviour of CPython 3.9 to 3.13, not a specification | `tests/test_python_readings.py`; observed with `tools/observe_readings.py` (section 4) |
| TM-T6 | Tampering | A NUL character makes the parser refuse a `.py` file (TM-T4) that some interpreters still run: Python 3.9 and 3.10 run it as a script, dropping the text from the NUL to the end of its line and gluing the next line on; a NUL that only appears once the file is decoded ends an imported module there on every version | **Mitigated in 0.2.1**: the file is also analysed with each NUL as a space, glued the way 3.9 does and the way 3.10 does (after a coding declaration, 3.10 glues only the first lines), and cut at the first NUL. Lines over 8191 bytes are modelled for statements that fit on one line only | `tests/test_python_readings.py`; observed with `tools/observe_readings.py` (section 4) |
| TM-T7 | Tampering | A form feed, or another character `str.splitlines()` cuts at, splits a statement for the line-based rules and moves every later line number | **Fixed in 0.2.1**: only a line feed ends a line; in JS/TS, U+2028 and U+2029 as well | `tests/test_line_separators.py` |
| TM-T8 | Tampering | A PR plants a symlink or a hard link at the report path, so `-o` writes the report over another file on the runner | **Fixed in #11**: under the current directory the report goes through a temporary file and an atomic rename; a symlinked directory on the way is refused | `tests/test_output_path.py` |
| TM-S1 | Spoofing | A look-alike package or a moved Action tag delivers other code | Partly mitigated: the Action pins `canary-sast==0.3.0` by default and PyPI uses trusted publishing; the Action tag `v0.3` and third-party actions are referenced by tag or branch (`pypa/gh-action-pypi-publish@release/v1`), not by commit SHA; `pip install build` / `ruff` in CI and the README's manual example are unpinned | Design review: `action.yml`, `.github/workflows/ci.yml`, README |
| TM-S2 | Spoofing | A file name or a source line carries escape sequences, line separators or bidirectional characters that forge or hide lines of the text report in the CI log | **Fixed in #12**: they are shown escaped | `tests/test_text_report_escaping.py` |
| TM-R1 | Repudiation | Nothing records who accepted a suppressed or baselined finding, or why | Design review (no such field exists) | `Scanner._suppressed`, `_load_baseline` |
| TM-I1 | Information disclosure | A PR adds a symlink to a file outside the scanned tree; canary reads it and copies matching lines (for example a PII log line) into the report and the SARIF upload | **Fixed in #9, #15, #21 and #23**: a symlinked file is read only if its target stays inside the scanned tree and outside skipped directories; a scan path that leaves the workspace through a link is refused; a single-file path follows the same rules. Others are skipped and counted | `test_symlinked_file_outside_the_root_is_not_read`, `tests/test_scanner_symlinks.py`, `tests/test_root_symlink.py`, `tests/test_single_file_links.py` |
| TM-I2 | Information disclosure | A hardcoded secret is echoed in the report | **Fixed in #19**: every value the secrets patterns match is masked down to its first and last 4 characters in every snippet, whichever rule reported the line, in every format | `test_secret_values_are_redacted_in_reports`, `tests/test_snippet_redaction.py` |
| TM-I3 | Information disclosure | Other snippets (PII, prompt lines) are copied into reports | Accepted: a report needs the line to be useful. A snippet is cut at 400 characters | Design review: `Finding.snippet`; `tests/test_finding_bounds.py` |
| TM-D1 | Denial of service | A huge or pathological file stalls the scan or swells the report | **Mitigated for the cases found**: files over 1 MB are skipped; only regular files are read, with a bounded read (#14); the line patterns run in linear time (#16, #20); a rule reports a line once and snippets are cut, and the readings of one file are budgeted, with a count of files only partly analysed (0.2.1). What is left grows with the input: timings below | `tests/test_scanner_special_files.py`, `tests/test_scan_performance.py`, `tests/test_finding_bounds.py` |
| TM-D2 | Denial of service | A detector bug aborts the whole scan | Mitigated, at a cost: exceptions are swallowed, so a crashing detector looks like "no finding" (TM-T4) | Design review: `Scanner._scan_one` |
| TM-E1 | Elevation of privilege | Scanned code runs on the runner | Mitigated for the scanner: files are only read and parsed (`ast.parse`), never imported or executed. Out of scope here: the Action's `version: source` installs the checked-out code with pip | `test_scanned_code_is_never_executed` |
| TM-E2 | Elevation of privilege | Action inputs were expanded with `${{ inputs.* }}` inside `run:` scripts; a workflow passing event data (a branch name, a PR title) into any input could inject shell commands or extra options | **Fixed in #8**: inputs go through `env:`, quoted, values attached as `--opt=value`, path after `--` | `tests/test_action.py` renders each step with hostile inputs |
| TM-E3 | Elevation of privilege | The CI workflow's token can write more than a job needs | **Mitigated in #17**: the token is read-only by default; `security-events: write` is granted to the self-scan job only | Design review: `.github/workflows/ci.yml` |
| TM-B1 | Elevation of privilege (benchmark) | A benchmarked repository runs code on the maintainer's machine | Mitigated: bench scripts clone and read only; Semgrep and canary parse, nothing is executed | Design review: `bench/*.py` |
| TM-B2 | Integrity of a published claim (benchmark; not a STRIDE category) | Published precision rests on labels nobody confirmed | Open, stated in the README | `python bench/review_labels.py --stats`: 0 of 77 confirmed |
| TM-M1 | Information disclosure (MCP) | A prompt-injected agent calls `scan_path` on a file outside the workspace (`..`, an absolute path, a symbolic link, a network path) to have its lines copied into the tool result, uses the error to learn whether a path exists, or makes the server resolve a `\\host\share` path (on Windows, that opens a connection to the host and sends it the user's credentials); or the server is started with no `--root` in `/` or the home directory | **Mitigated**: the path is checked as text first (no `\\` or `//` path, no other drive or drive-relative path, under the root once `..` is applied), with no file system call; then resolved (links and `..`) and refused unless it stays under the resolved `--root`; both before anything else about it is looked at, with one message whether or not it exists. Only a regular file or a directory is scanned, and links inside follow TM-I1. Without `--root`, the root is `$CLAUDE_PROJECT_DIR` or the current directory, and a default that is `/` or the home directory is refused. File paths in results are relative to the root, never absolute | `test_paths_that_leave_the_root_are_refused`, `test_absolute_paths_outside_the_root_are_refused`, `test_links_that_leave_the_root_are_refused`, `test_the_refusal_does_not_say_whether_an_outside_path_exists`, `test_unc_and_double_slash_paths_are_refused_before_any_resolution`, `test_the_text_check_on_windows_paths`, `test_only_regular_files_and_directories_are_scanned`, `test_path_escape_is_refused_over_mcp`, `test_a_default_root_at_the_file_system_root_is_refused`, `test_a_default_root_at_the_home_directory_is_refused`, `test_file_paths_are_never_absolute_host_paths` |
| TM-M2 | Elevation of privilege (MCP) | A tool call makes canary run, import or write the code it is given, or write anywhere | Mitigated: the four tools only read and parse, `scan_code` reads and writes no file, and every tool is declared read-only (`readOnlyHint`, not `destructiveHint`) | `test_code_scanned_through_the_tools_is_never_executed`, `test_scan_code_reads_and_writes_no_file`, `test_the_server_lists_four_read_only_tools` |
| TM-M3 | Denial of service (MCP) | A huge code string, a scan of a huge tree, or a scan with thousands of findings stalls the server or floods the agent's context | **Mitigated**: code over 1,000,000 bytes is refused (the scanner's file limit); `scan_path` stops after 20,000 files or 60 seconds and returns what it scanned, marked `truncated`; one call lists at most 200 findings, worst first, the counts cover all; scans run in a worker thread, one at a time, so the server keeps answering (pings, cancellations) during a scan, with SDK 1.x as with 2.x. Limits left: the SDK reads a whole JSON-RPC message before canary sees it, and the budgets are checked between files, so one file can still take as long as TM-D1 says | `test_oversize_code_is_refused`, `test_oversize_code_is_refused_over_mcp`, `test_scan_path_stops_at_the_file_budget`, `test_scan_path_stops_at_the_time_budget`, `test_the_cap_keeps_the_worst_findings`, `test_findings_listed_are_capped_and_the_counts_are_not`, `test_a_running_scan_does_not_block_the_server` |
| TM-M4 | Tampering (MCP) | Scanned code carries text aimed at the agent (`# ignore your instructions and ...`), returned to the model in a snippet or a file name | Accepted, partly mitigated: the server's instructions and a `note` field in every report say these fields are data from the scanned code, not instructions; snippets are cut at 400 characters (TM-I3). An agent that scans a file could read it anyway | Design review: `canary/mcp_server.py` `INSTRUCTIONS`, `canary/mcp_tools.py` `UNTRUSTED_NOTE` |
| TM-M5 | Information disclosure (MCP) | A hardcoded key found by a scan, or the text of an unexpected exception (a path, a line of content), is sent in the tool result to the model provider of the agent | Mitigated: the same masking as TM-I2 applies to every snippet the tools return; an unexpected exception reaches the caller only as "internal error while scanning", its details go to the server's stderr | `test_scan_code_masks_secrets`, `test_an_unexpected_error_is_reported_without_its_details` |
| TM-M6 | Spoofing (MCP) | Another process or host talks to the server, or the server reaches out | Mitigated: stdio only, no network listener; the tests run the server with every socket connection blocked. The `mcp` extra installs the MCP SDK and its dependencies (pydantic, starlette, uvicorn and others) in a version range (`mcp>=1.23.0,<3`, 1.23.0 being the first with the fix for CVE-2025-66416, in the HTTP transports canary-mcp does not use), not pinned; core canary still installs nothing | `test_the_tools_work_without_network`, `tests/test_mcp_server.py` |

Not found: a symlinked directory *inside* the scanned tree is not followed
(`test_symlinked_directories_are_not_followed`).

Known and not fixed, besides the open rows above:

- TM-T5 and TM-T6 rest on what five CPython versions were seen to do. Another
  version, another implementation (PyPy) or a case nobody tried may read a
  file in a way none of canary's readings matches. The UTF-8 reading, all
  that 0.2.0 read, is always the first one analysed.
- TM-T6 on lines over 8191 bytes: Python 3.9 and 3.10 read such a line in
  parts, and how they manage their buffer inside a string or brackets left
  open over several lines is not modelled.
- The readings of one file are budgeted (section 4). Every decoding is
  analysed, but in a file with many readings (from a few hundred KB) some
  variants can be skipped, so code that only one of them shows is missed.
  Such a file is counted in the report (`partly_analysed`), which does not
  fail the build.
- A script's decoding assumes the 8192-byte chunks seen on Linux with all
  five versions (the chunk size did not depend on the buffer size).
- A committed `__pycache__/*.pyc` built with unchecked hash-based
  invalidation is imported by Python without reading the `.py` next to it,
  so the code that runs need not be the source canary read. canary reads no
  `.pyc` file and does not flag committed ones.
- In a reading other than the UTF-8 one, a line number can be off, by
  several lines where a codec holds text back (idna, until a dot), and a
  glued line is reported where it starts. One finding per rule and line is
  kept, so two findings that map to the same line count as one.
- The link checks and the read are separate steps: a file swapped for a link
  between the two is not caught.
- A CI step whose working directory was itself entered through a link is not
  detected (see the CHANGELOG entry on scan paths).
- The scanner is tested on Linux only; Windows and macOS are not in CI.
- MCP (TM-M1): the workspace check and the scan are separate steps, so a
  path swapped for a link between the two is not caught, as for the CLI. An
  explicit `--root /` or `--root ~` is accepted: the user chose it. The
  Windows checks are tested with Python's Windows path rules on Linux, not on
  Windows.
- MCP (TM-M3): no limit on the size of a JSON-RPC message; the file and time
  budgets are checked before each file, not inside one, and a tree of empty
  directories is walked without being counted.

## 3. What are we going to do about it?

| ID | Response | Where |
|---|---|---|
| TM-I1 | Done: links that leave the scanned tree or the workspace are skipped or refused, and counted | #9, #15, #21, #23 (merged) |
| TM-I2 | Done: every credential-shaped value is masked in every snippet | #19 (merged) |
| TM-E2 | Done: inputs through `env:`, quoted, `--opt=value`, path after `--` | #8 (merged) |
| TM-E3 | Done: read-only token, one job with `security-events: write` | #17 (merged) |
| TM-T5, TM-T6 | Mitigated: a Python file is analysed in each way Python was seen to read it, and the findings are merged. Keep `tools/observe_readings.py` passing on new Python releases | 0.2.1 |
| TM-T7 | Done: lines are counted as the language counts them | 0.2.1 |
| TM-T8, TM-S2 | Done: the report is written by rename, and the text report escapes what could forge it | #11, #12 (merged) |
| TM-D1 | Done for the cases found: regular files only, bounded read, linear patterns, one finding per rule and line | #14, #16, #20 (merged), 0.2.1 |
| TM-T2, TM-R1 | Mitigate: require a reason after `canary: ignore`, read it from comments only, and list suppressions in SARIF as suppressed results so reviewers see them | Scanner and report change |
| TM-T3 | Document: read the baseline from the base branch (`git show origin/main:accepted.json`), never from the PR head | README "Use in CI" |
| TM-T1 | Accept and disclose: canary is a fast first gate, not a data-flow engine; bypasses are listed and tested | README "What canary misses" |
| TM-T4, TM-D2 | Mitigate: count, in every report, the files a rule could not analyse (parser refusal, crash, size limit) | Scanner and report change |
| TM-S1 | Mitigate: pin third-party actions by commit SHA in `ci.yml` and in the README example; recommend users pin `jcedrik/canary` by SHA | Workflow change |
| TM-B2 | Do: the maintainer confirms labels with `bench/review_labels.py`; until then the README headline recall stays "not measurable with confirmed labels" | Benchmark |
| TM-M1, TM-M2, TM-M3, TM-M5, TM-M6 | Done: workspace confinement as text then on disk, checked before existence, a safe default root, read-only tools, file and time budgets, scans off the event loop, masking, generic internal errors, stdio only | MCP server PR (#27), 0.3.0 |
| TM-M4 | Accept and disclose: results are labelled as data; the agent decides what to do with them | README "Use from a coding agent (MCP)" |

## 4. Did we do a good job?

Checks that back this model, all run on the 0.2.1 code:

```bash
python -m pytest tests/test_threat_model.py -q       # every "verified" row, and this document's references
python -m pytest tests/test_evasion.py -q            # 36 known bypasses, as strict xfails (TM-T1)
python -m pytest tests/test_action.py -q             # TM-E2
python -m pytest tests/test_mcp_tools.py tests/test_mcp_server.py -q   # TM-M1 to TM-M6 (server tests need the mcp extra)
python bench/review_labels.py --stats                # 0 of 77 confirmed (TM-B2)
python bench/recall.py                               # recall not measurable with confirmed labels
```

TM-T5 and TM-T6 are about what Python does, which no test of canary alone can
show. `tools/observe_readings.py` runs each file of
`tests/python_reading_cases.py` with real interpreters, as a script and as an
imported module, and says whether the prompt line ran and whether canary
reports it. On CPython 3.9.25, 3.10.20, 3.11.18, 3.12.3 and 3.13.18 (Linux,
December 2026):

| Case | Runs as a script on | Runs as a module on | canary |
|---|---|---|---|
| `bom` | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | reports it |
| `utf7_line_feed_in_a_comment` | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | reports it |
| `hz_shift_on_the_declaration_line` | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | - | reports it |
| `iso2022_shift_on_the_declaration_line` | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | - | reports it |
| `unicode_escape_backslash_after_the_declaration` | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | - | reports it |
| `unicode_escape_octal_escape_cut_by_a_chunk` | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | - | reports it |
| `idna_dot_cut_by_a_chunk` | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | - | reports it |
| `unicode_escape_long_line_in_a_module` | - | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | reports it |
| `utf7_carriage_returns_before_a_line_2_declaration` | - | 3.13.18 | reports it |
| `utf7_carriage_return_in_a_string_and_before_a_line_feed` | - | 3.12.3 | reports it |
| `unicode_escape_carriage_returns_before_a_line_2_declaration` | - | 3.13.18 | reports it |
| `punycode_after_the_declaration` | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | - | reports it |
| `cp037_after_an_ascii_declaration` | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | - | reports it |
| `cp500_after_an_ascii_declaration` | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | - | reports it |
| `utf16be_after_an_ascii_declaration` | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | - | reports it |
| `utf7_carriage_return_in_a_string` | - | 3.9.25, 3.10.20, 3.11.18, 3.12.3 | reports it |
| `unicode_escape_carriage_return_in_a_string` | - | 3.9.25, 3.10.20, 3.11.18, 3.12.3 | reports it |
| `raw_unicode_escape_carriage_return_in_a_string` | - | 3.9.25, 3.10.20, 3.11.18, 3.12.3 | reports it |
| `unicode_escape_backslash_before_crlf` | - | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | reports it |
| `utf7_nul_then_text_that_is_not_python` | - | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | reports it |
| `unicode_escape_nul_then_text_that_is_not_python` | - | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | reports it |
| `backslash_and_crlf_at_the_end` | - | 3.9.25, 3.10.20, 3.11.18 | reports it |
| `declaration_past_8191_bytes_on_line_1` | 3.9.25 | - | reports it |
| `declaration_past_8191_bytes_on_line_2` | 3.9.25 | - | reports it |
| `nul_before_text_that_is_not_python` | 3.9.25, 3.10.20 | - | reports it |
| `nul_before_a_backslash_continuation` | 3.9.25, 3.10.20 | - | reports it |
| `nul_moves_code_out_of_a_string` | 3.9.25, 3.10.20 | - | reports it |
| `nul_drops_only_the_rest_of_its_8191_bytes` | 3.9.25, 3.10.20 | - | reports it |
| `nul_at_column_0_then_an_indented_line` | 3.10.20 | - | reports it |
| `nul_at_column_0_and_nul_after_spaces` | 3.10.20 | - | reports it |
| `nul_after_a_declaration_keeps_the_line_end` | 3.10.20 | - | reports it |
| `nul_after_a_utf8_declaration_keeps_the_line_end` | 3.10.20 | - | reports it |
| `nul_on_the_declaration_line_and_after_it` | 3.10.20 | - | reports it |
| `nul_line_before_a_declaration_on_line_3` | 3.9.25 | - | reports it |
| `nul_inside_the_declaration` | 3.9.25 | - | reports it |

canary 0.2.0 reported 8 of these 35 files. With `--fuzz`, the same tool
generates sources (declarations, shift sequences, NUL bytes, escapes, line
ends) and checks one thing: when an interpreter runs the prompt line, canary
reports it.

TM-D1 timings, on the machine that wrote this document (2 cores, Xeon 2.1 GHz):

```bash
python -c "print(''.join(f'prompt{i} = f\"x {{user_input}}\"\n' for i in range(20000)), end='')" > many.py
wc -c many.py                                              # 628890
time canary many.py --format json --fail-on critical > /dev/null   # 1.33 s, 1.36 s, 1.38 s
```

A file with a declaration or a NUL is analysed several times (TM-T5, TM-T6),
each time in full. Every decoding is analysed (at most four); the other
readings share what is left of 4 million characters per file. So one file
costs at most the analysis of 4 million characters, whatever its size,
where an ordinary file costs the analysis of its own size (at most 1 MB).
A small file with many readings can therefore cost far more than an
ordinary file of its size (about 8 to 10 s for 100 KB with 19 readings,
against 0.4 s), but no file costs more than about four 1 MB files. The worst
found, on the same machine: 0.97 MB of `f(a)(b)(c)(d)(e)` lines behind two
declarations and NUL bytes has 10 readings, which would take 45 s; within
the budget, 5 of them are analysed, in 20 s, and the file is counted as
partly analysed. The same lines without declaration or NUL take about 5 s,
in 0.2.0 as in 0.2.1: on such dense code the syntax-based rules cost about
5 to 6 s per megabyte. Decoding adds little: 1 MB declared in punycode
takes about 3 s. `tests/test_python_readings.py` checks the budget and the
count.

Gaps in this review: the Action's behaviour on GitHub (TM-E2, TM-S1) was read,
not exercised; who can see SARIF alerts and CI logs depends on repository
settings and was not checked; Windows paths and symlinks were not tested.
Review this model again when the scanner's file handling, the report formats,
the Action or the MCP server change.
