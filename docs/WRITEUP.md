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
runs a model or the scanned code, and fails the build on prompt injection,
over-powered agent tools, hardcoded provider keys, PII in logs and unchecked
model output. It is a fast first gate, not a data-flow engine.

## The approach: measure first

Each change to a detector is judged on ten public LLM application
repositories (agent samples, cookbooks, RAG apps, a memory library), pinned to
the commits a clone held on October 10, 2026. Pinning matters: canary 0.2.0
on those commits reproduces the stored results file for file and finding for
finding, so any number can be re-run.

The first measurement was humbling. The 0.1.0 detectors produced **2,230
findings** on those commits; 0.2.0 produces **222**. Most of the noise came
from tests, fixtures and recorded API cassettes, and from rules keyed on words
like "message" that match every error string. The fixes were ordinary:
skip test directories by default, require a prompt-like *target* and an
input-like *value* before calling something prompt injection, anchor secret
patterns on word boundaries.

Precision is read from findings judged in context, one by one. On the
first-pass labels:

| Rule | Reviewed | True positives | Precision |
|---|---:|---:|---:|
| `CANARY-PI-001` prompt injection | 33 | 31 | 94% |
| `CANARY-GR-001` missing output check | 37 | 9 | 24% |
| All reviewed rules | 77 | 44 | 57% |

These labels were made with assistant help and **0 of 77 are confirmed by the
maintainer yet**; a second, independent pass agreed on 69 of 77, with all 8
disagreements on `GR-001`. The 24% is why `GR-001` is a Low-severity hint and
not a gate.

## What it misses

A scanner that matches shapes can be walked around. The repository keeps the
walk-arounds as tests: **36 rewrites** of real issues that canary misses today
(`.format()` instead of an f-string, `from os import system`, a sink called
from a helper, a validation word in a comment, a key split in two), next to 13
textbook forms it still catches. Each miss is a strict `xfail`, so fixing one
fails CI until the list is updated. Two are plain bugs found along the way: a
PII name as the first value of an f-string in a log call is not flagged, and
the word "everywhere" on a line silences a real API key because it contains
"here".

Recall needs the issues canary missed, and nobody has confirmed a list of
them, so the honest headline is: **recall is not measurable with confirmed
labels**. Two weaker figures bracket it:

- on the synthetic evasion suite (49 cases, not real code), canary catches
  13 / 49 = 27%, a number that depends only on how many bypasses were written;
- for prompt injection on the ten repositories, with unconfirmed labels on a
  list of 163 candidate prompts that the rule does not flag, canary finds
  31 / 92 = 34% of the true positives in that net.

## Next to Semgrep

On the same files, Semgrep 1.189.0 with its LLM rule pack and its classic
Python and secrets rules gives a different picture, not a better or worse
one (Semgrep's findings are not labelled):

- **Prompt injection:** canary 35 findings, Semgrep 5, no shared location.
  Semgrep's prompt-injection rules start only from web request objects and
  fire 0 times on these repositories; its 5 come from MCP-specific rules.
- **Model output used unchecked:** canary 182, Semgrep 128, 67 of canary's in
  the same place as one of Semgrep's.
- **Execution sinks:** canary 0 (it only looks inside agent tools),
  Semgrep classic 334 (any SQL, subprocess or pickle call site).
- **Time:** one run on a shared machine, canary 22.01 s, Semgrep 512.66 s
  (LLM pack) and 769.78 s (classic) for the ten repositories.

## What I would tell someone building one

- Pin the corpus before measuring anything. Without fixed commits a number
  cannot be re-run, and a number nobody can re-run is an anecdote.
- Keep the misses next to the hits. The evasion suite is worth more than the
  precision table: it says exactly where not to rely on the tool.
- Separate who labelled from what was measured. Assistant labels are cheap
  and useful for triage; they are not ground truth until a person confirms
  them.
- A rule that is wrong three times out of four is a hint. Demote it; do not
  gate a build on it.

## Where the numbers come from

| Number | Command (on the pinned checkouts) |
|---|---|
| 2,230 findings with 0.1.0 | canary at commit `f68fd34` (version 0.1.0): `python -m canary.cli <repo> --format json --fail-on critical`, summed over the ten repositories |
| 222 findings with 0.2.0 | `python bench/run_benchmark.py`, `bench/results/summary.json` |
| 31 / 33, 9 / 37, 44 / 77, 0 of 77 confirmed | `python bench/summarize.py` (`bench/RESULTS.md`), `python bench/review_labels.py --stats` |
| 69 of 77 agree, 8 on GR-001 | `python bench/review_labels.py --agreement bench/results/second_pass.csv` |
| 36 bypasses, 13 textbook cases | `python -m pytest tests/test_evasion.py -q -k "still_caught or known_bypass"` |
| Recall: not measurable, 13 / 49, 31 / 92, 163 candidates | `python bench/recall.py` |
| Semgrep comparison and times | `python bench/semgrep_compare.py --work DIR --rules SEMGREP_RULES_DIR` (`bench/SEMGREP.md`) |
