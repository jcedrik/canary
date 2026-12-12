# canary threat model

Scope: canary itself (the CLI, the scanner and detectors, the reports, the
GitHub Action, the release path and the benchmark scripts), not the
applications it scans. Method: Adam Shostack's four questions, with STRIDE
to enumerate what can go wrong. Every "verified" statement below is pinned by
a test in [`tests/test_threat_model.py`](../tests/test_threat_model.py) or
another named test, so those rows fail CI when the code changes. Statements
marked "design review" were read from the code or the workflow files, not
executed.

Version reviewed: canary 0.2.0, `main` after #8 and #9, plus this document.

## 1. What are we working on?

canary reads a source tree, runs pattern and AST detectors over each file,
and writes a report (text, JSON or SARIF) plus an exit code that a CI job uses
as a merge gate. It never runs the code it reads.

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

Assets: the integrity of the gate verdict (a real issue must not pass
silently); secrets that sit in or near the scanned tree; the CI runner and its
token; the trust users put in the published numbers.

## 2. What can go wrong?

| ID | STRIDE | Threat | Status | Evidence |
|---|---|---|---|---|
| TM-T1 | Tampering | A PR rewrites a real issue so no detector matches (aliases, `.format`, helpers, other files) | Verified, by design of pattern matching | 36 known bypasses in `tests/test_evasion.py`; README "What canary misses" |
| TM-T2 | Tampering | A PR adds `# canary: ignore` to the line; no reason or author is required | Verified | `test_inline_suppression_hides_a_finding_without_a_reason` |
| TM-T3 | Tampering | A PR adds an entry to the baseline file the workflow passes with `--baseline`, hiding a new finding | Verified (when the baseline is read from the PR branch) | `test_a_baseline_entry_hides_a_finding` |
| TM-T4 | Tampering | A Python file that does not parse gets no Python AST findings, silently | Verified | `test_unparsable_python_yields_no_python_findings` |
| TM-I1 | Information disclosure | A PR adds a symlink to a file outside the scanned tree; canary reads it and copies matching lines (for example a PII log line) into the report and the SARIF upload | **Fixed in #9**: a symlinked file is read only if its target stays inside the scanned tree (and outside skipped directories); others are skipped and counted | `test_symlinked_file_outside_the_root_is_not_read`, `tests/test_scanner_symlinks.py` |
| TM-I2 | Information disclosure | A hardcoded secret is echoed in the report | Partly mitigated: the secrets rule keeps only the first and last 4 characters of the value it matched; the limits of this are under review | `test_secret_values_are_redacted_in_reports` (one key, secrets rule only) |
| TM-I3 | Information disclosure | Other snippets (PII, prompt lines) are copied verbatim into reports | Accepted: a report needs the line to be useful | Design review: `Finding.snippet` |
| TM-E1 | Elevation of privilege | Scanned code runs on the runner | Mitigated for the scanner: files are only read and parsed (`ast.parse`), never imported or executed. Out of scope here: the Action's `version: source` installs the checked-out code with pip | `test_scanned_code_is_never_executed` |
| TM-E2 | Elevation of privilege | Action inputs were expanded with `${{ inputs.* }}` inside `run:` scripts; a workflow passing event data (a branch name, a PR title) into any input could inject shell commands or extra options | **Fixed in #8**: inputs go through `env:`, quoted, values attached as `--opt=value`, path after `--` | `tests/test_action.py`: 90 failures on the old `action.yml`, 129 passes on the new one |
| TM-S1 | Spoofing | A look-alike package or a moved Action tag delivers other code | Partly mitigated: the Action pins `canary-sast==0.2.0` by default and PyPI uses trusted publishing; the Action tag `v0.2` and third-party actions are referenced by tag or branch (`pypa/gh-action-pypi-publish@release/v1`), not by commit SHA; `pip install build` / `ruff` in CI and the README's manual example are unpinned | Design review: `action.yml`, `.github/workflows/ci.yml`, README |
| TM-R1 | Repudiation | Nothing records who accepted a suppressed or baselined finding, or why | Design review (no such field exists) | `Scanner._suppressed`, `_load_baseline` |
| TM-D1 | Denial of service | A huge or pathological file stalls the scan | **Open, under review**: files over 1 MB are skipped, but the review of this document found cases this does not cover | Design review: `scanner._MAX_BYTES`; one measurement below |
| TM-D2 | Denial of service | A detector bug aborts the whole scan | Mitigated, at a cost: exceptions are swallowed, so a crashing detector looks like "no finding" | Design review: `Scanner._scan_one` |
| TM-B1 | Elevation of privilege (benchmark) | A benchmarked repository runs code on the maintainer's machine | Mitigated: bench scripts clone and read only; Semgrep and canary parse, nothing is executed | Design review: `bench/*.py` |
| TM-B2 | Integrity of a published claim (benchmark; not a STRIDE category) | Published precision rests on labels nobody confirmed | Open, stated in the README | `python bench/review_labels.py --stats`: 0 of 77 confirmed |

Not found: a symlinked directory *inside* the scanned tree is not followed
(`test_symlinked_directories_are_not_followed`). A scan root that is itself a
symlink is handled by a separate change.

A later review of this document found further issues in the scanner and the
Action. They are being fixed first and will be added here, with their tests,
once fixed.

## 3. What are we going to do about it?

| ID | Response | Where |
|---|---|---|
| TM-I1 | Done: files whose resolved path is outside the scan root are skipped and counted | **#9** (merged) |
| TM-E2 | Done: inputs through `env:`, quoted, `--opt=value`, path after `--` | **#8** (merged, `99189cf`) |
| TM-T2, TM-R1 | Mitigate: require a reason after `canary: ignore`, count suppressions in every report (JSON already has `suppressed`), and list them in SARIF as suppressed results so reviewers see them | Scanner and report change |
| TM-T3 | Document: read the baseline from the base branch (`git show origin/main:accepted.json`), never from the PR head | README "Use in CI" |
| TM-T1, TM-T4 | Accept and disclose: canary is a fast first gate, not a data-flow engine; bypasses are listed and tested; report unparsable files as a count | README "What canary misses"; scanner change for the count |
| TM-S1 | Mitigate: pin third-party actions by commit SHA in `ci.yml` and in the README example; recommend users pin `jcedrik/canary` by SHA | Workflow change |
| TM-D2 | Accept, with a count: report how many detector errors were swallowed | Scanner change |
| TM-B2 | Do: the maintainer confirms labels with `bench/review_labels.py`; until then the README headline recall stays "not measurable with confirmed labels" | Benchmark |

None of the fixes above are made by this document; each is a separate change (#8 and #9 merged).

## 4. Did we do a good job?

Checks that back this model, all run on the branch that adds it:

```bash
python -m pytest tests/test_threat_model.py -q -rx   # 7 passed
python -m pytest tests/test_evasion.py -q            # 15 passed, 36 xfailed (TM-T1)
python bench/review_labels.py --stats                # 0 confirmed of 77 (TM-B2)
python bench/recall.py                               # recall not measurable with confirmed labels
```

One TM-D1 timing (Python files only; it does not cover the open TM-D1 cases), on the machine that wrote this document:

```bash
python -c "print(''.join(f'prompt{i} = f\"x {{user_input}}\"\n' for i in range(20000)), end='')" > many.py
wc -c many.py                                              # 628890
time canary many.py --format json --fail-on critical > /dev/null   # 1.05 s, 1.12 s, 1.26 s
```

Gaps in this review: the Action's behaviour on GitHub (TM-E2, TM-S1) was read,
not exercised; who can see SARIF alerts and CI logs depends on repository
settings and was not checked; Windows paths and symlinks were not tested.
Review this model again when the scanner's file handling, the report formats
or the Action change.
