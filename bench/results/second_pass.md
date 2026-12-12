# second_pass.csv: how it was made

- **What:** an independent second labelling of the 77 findings that carry a
  first-pass label in `labels.csv`.
- **Who:** an AI assistant run as a separate agent, on 2026-12-12. It is not
  a human review and never counts as a confirmation.
- **Input:** a Markdown packet with, for each finding, the rule id, the
  location and about 20 lines of source from the snapshot commits
  (`bench/snapshots.txt`). The first-pass labels and notes were removed from
  the packet before it was handed over; the agent was told not to look for
  other labels. It could read the full source trees of the snapshots.
- **Instructions:** one definition of TP / FP per rule (PI: the interpolated
  value can plausibly carry untrusted content; GR: raw model output is used
  without validation or structured output; PII: a log call really outputs
  PII or secrets; SEC-005: looks like a real credential), then one label and
  one short reason per finding.
- **Caveats:** both passes come from AI assistants, so their agreement says
  how stable the labels are, not whether they are right. Per-rule totals
  happen to be identical in both passes (44 TP / 33 FP overall); on GR-001
  the 8 disagreements split 4 and 4. Kappa is not reported for rules with
  fewer than 10 compared rows.

Compare with: `python bench/review_labels.py --agreement bench/results/second_pass.csv`
