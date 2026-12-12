# Security policy

## Reporting a vulnerability

Please report security issues in canary (the CLI, the scanner, the report
formats or the GitHub Action) **privately**, through GitHub's private
vulnerability reporting:

1. Go to the repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Describe the issue, the version or commit, and the steps to reproduce.

Do not open a public issue or pull request for a vulnerability before a fix
is released.

What to expect:

- an acknowledgement within 7 days;
- a fix, or a plan with a timeline, within 30 days for confirmed issues;
- credit in the release notes and the advisory, if you want it.

## Supported versions

Security fixes go into the latest release only.

| Version | Supported |
|---|---|
| 0.2.x | yes |
| < 0.2 | no |

## Scope

In scope: anything that lets content in a scanned repository, or a value
passed to the CLI or the GitHub Action, read or write outside the scanned
tree, run commands, change the job's output or exit code, or make the scan
hang or exhaust resources.

Out of scope: issues canary fails to detect in scanned code. Those are
detection gaps, not vulnerabilities in canary; open a regular issue, or see
"What canary misses" in the README.
