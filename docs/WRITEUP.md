# canary: measuring a static scanner for LLM apps before trusting it

> **Draft.** Not published. Every number below comes from a command listed in
> [Where the numbers come from](#where-the-numbers-come-from) and was run on
> the commits pinned in `bench/snapshots.txt`. Labels made with assistant help
> are first-pass and unconfirmed, and are marked as such.

## The problem

LLM applications fail in ways a classic static analyser was not built to see.
User text spliced into a system prompt is not SQL injection, but it lets the
user rewrite the instructions. A function exposed to an agent as a tool turns
`subprocess.run(cmd, shell=True)` from a code smell into something any
prompt-injected model can call. These patterns are mechanical enough to check
on every pull request, before anything runs.

canary is that check: a zero-dependency Python CLI that reads source, never
runs a model or the scanned code, and reports prompt injection, over-powered
agent tools, hardcoded provider keys, PII in logs and unchecked model output.
With the default `--fail-on high` it fails the build on prompt injection in
Python, shell or `eval` sinks inside agent tools (both High) and hardcoded
keys (High or Critical). Prompt injection in JS/TS, file or SQL writes in
agent tools and PII in logs are Medium, and unchecked model output is Low:
reported, but not gating by default. It is a fast first gate, not a data-flow engine.

## The approach: measure first

Each change to a detector is judged on ten public LLM application
repositories (agent samples, cookbooks, RAG apps, a memory library), pinned to
the commits a clone held on October 10, 2026. Pinning matters: canary 0.2.0
on those commits reproduces the stored results file for file and finding for
finding, so any number can be re-run. One limit of that corpus: canary does
not read `.ipynb` notebooks, and the cookbooks keep much of their code there.

The first measurement was humbling. The 0.1.0 detectors produced **2,230
findings** on those commits; 0.2.0 produces **222**. That drop is not a
precision gain: 0.1.0's precision was never measured. Part of it is scope:
**834** of the 2,230 sat in files 0.2.0 no longer reads by default (tests,
fixtures, docs). The rest went with rule changes: requiring a prompt-like
*target* and an input-like *value* before calling something prompt
injection, dropping words like "message" that match every error string,
anchoring secret patterns on word boundaries. (The CHANGELOG says 2,231 for
0.1.0; re-running the 0.1.0 code gives 2,230. The release commit is not
tagged, which may explain the gap of one.)

Precision is read from findings judged in context, one by one. On the
first-pass labels, all reviewed rules:

| Rule | Reviewed | True positives | Precision |
|---|---:|---:|---:|
| `CANARY-PI-001` prompt injection | 33 | 31 | 94% |
| `CANARY-PI-002` prompt injection (JS/TS) | 2 | 2 | 100% |
| `CANARY-PII-001` PII in logs | 3 | 2 | 67% |
| `CANARY-SEC-005` generic secret | 2 | 0 | 0% |
| `CANARY-GR-001` missing output check | 37 | 9 | 24% |
| All reviewed rules | 77 | 44 | 57% |

`GR-001` produced 182 findings; 37 of them were reviewed and 145 were not.
Samples this small give rough figures, not tight ones.

These labels were made with assistant help and **0 of 77 are confirmed by the
maintainer yet**. A second pass, also by an AI assistant and given the
findings without the first labels, agreed on 69 of 77; all 8 disagreements
are on `GR-001`, where Cohen's kappa is 0.41. Two AI passes agreeing says the
labels are stable, not that they are right. The 24% is why `GR-001` is a
Low-severity hint and not a gate.

## What it misses

A scanner that matches shapes can be walked around. The repository keeps the
walk-arounds as tests: **36 known bypasses**, next to 13 textbook forms that
canary still catches. 32 are rewrites of a real issue (`.format()` instead of
an f-string, `from os import system`, a sink called from a helper, a
validation word in a comment, a key split in two); 4 are files the scanner
does not read at all (`build/`, `testing/`, `.ipynb`, `.toml`). Each miss is a
strict `xfail`, so fixing one fails CI until the list is updated. Two are
plain bugs found along the way: a PII name as the first value of an f-string
in a log call is not flagged, and the word "everywhere" on a line silences a
real API key because it contains "here".

The agent-tool rules (`EA-001`, `EA-002`) found nothing on the ten
repositories, so their precision and recall on real code are untested; only
the evasion suite exercises them.

Recall needs the issues canary missed, and nobody has confirmed a list of
them, so the honest headline is: **recall is not measurable with confirmed
labels**. Two weaker figures say something, but they are not bounds on it:

- on the synthetic evasion suite (49 cases, not real code), canary catches
  13 / 49 = 27%, a number that depends only on how many bypasses were written;
- for prompt injection on the ten repositories, with unconfirmed labels:
  canary's own findings hold 31 true positives, and a separate list of 163
  candidate prompts that the rule does not flag holds 61 more, so canary
  finds 31 / 92 = 34% of the true positives the two lists contain. The
  candidate list is itself a heuristic (string-built prompts assigned to
  prompt-like names); prompts built with template engines or helper classes
  are outside it.

## Next to Semgrep

On the same files (Semgrep's LLM pack reads 4,168 of the 4,525; its classic
rules read all of them), Semgrep 1.189.0 gives a different picture, not a
better or worse one: its findings are not labelled, so these are counts and
overlaps. "Same place" means the same file, at most 3 lines apart.

- **Prompt injection:** canary 35 findings, Semgrep 5, no shared place.
  Semgrep's `*-user-input-in-system-prompt` rules take their sources only
  from web request objects (Flask/Django `request`, Express `req`) and fire 0
  times on these repositories; its 5 come from rules about MCP tools
  (instructions hidden in tool descriptions, tool output returned
  unsanitized).
- **Checks around a model call:** canary 182 (output used without
  validation), Semgrep 128, 67 of canary's in the same place as one of
  Semgrep's. Most of Semgrep's 128 check how the call is configured
  (moderation, safety settings); 45 are refusal checks on the output. The
  overlap mostly means both tools flagged the same model call, not that they
  agree on the problem.
- **Execution sinks:** canary 0 (it only looks inside agent tools). Semgrep
  classic 334, mostly from rules on SQL built by formatting or concatenation
  and on subprocess calls without a static string, wherever the call is; its
  LLM pack adds 10 (path traversal and SSRF in hooks and MCP tools).
- **Secrets and PII in logs:** canary 2 and 3, Semgrep 1 and 5, no shared
  place.
- **Time:** one run on a shared machine, canary 22.01 s, Semgrep 512.66 s
  (LLM pack, 106 rule files) and 769.78 s (classic, 562 rule files) for the
  ten repositories, Semgrep with `--jobs 4`. Not a benchmark of either tool;
  canary runs a handful of rules.

## What I would tell someone building one

- Pin the corpus before measuring anything. Without fixed commits a number
  cannot be re-run, and a number nobody can re-run is an anecdote.
- Keep the misses next to the hits. The evasion suite is worth more than the
  precision table: it says exactly where not to rely on the tool.
- Separate who labelled from what was measured. Assistant labels are cheap
  and useful for triage; they are not ground truth until a person confirms
  them.
- A rule that is wrong three times out of four on first-pass labels is a
  hint. Demote it; do not gate a build on it.

## Where the numbers come from

| Number | Command (on the pinned checkouts) |
|---|---|
| 2,230 findings with 0.1.0; 834 in files 0.2.0 skips | `git worktree add --detach ../canary-v01 f68fd34` (version 0.1.0), then `python bench/v01_scope.py --v01 ../canary-v01 --work DIR` (runs the 0.1.0 code with its checkout as working directory) |
| 222 findings with 0.2.0 | `python bench/run_benchmark.py`, `bench/results/summary.json` |
| 31 / 33, 9 / 37, 44 / 77, 0 of 77 confirmed | `python bench/summarize.py` (`bench/RESULTS.md`), `python bench/review_labels.py --stats` |
| 69 of 77 agree, 8 on GR-001, kappa 0.41 | `python bench/review_labels.py --agreement bench/results/second_pass.csv` |
| 36 bypasses, 13 textbook cases | `python -m pytest tests/test_evasion.py -q -k "still_caught or known_bypass"` |
| Recall: not measurable, 13 / 49, 31 / 92, 163 candidates | `python bench/recall.py` |
| Semgrep comparison, rule breakdown and times | `python bench/semgrep_compare.py --work DIR --rules SEMGREP_RULES_DIR` (`bench/SEMGREP.md`) |
