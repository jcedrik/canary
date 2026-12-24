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
- credit in the CHANGELOG and the advisory, if you want it.

## Supported versions

Security fixes go into the latest release only. They ship as a patch
release on PyPI (`canary-sast`), and the GitHub Action's moving minor tag
(for example `v0.3`) is moved to that release, so `uses: jcedrik/canary@v0.3`
picks the fix up. Until a fix is released it is listed under "Unreleased" in
the CHANGELOG.

| Version | Supported |
|---|---|
| 0.3.x | yes |
| < 0.3 | no |

The Action tag `v0.2` stays on 0.2.1 and gets no more fixes: move to
`jcedrik/canary@v0.3`.

## Scope

Trusted: the person or workflow author who runs canary and chooses its
command-line flags (`--output`, `--baseline` and the like read and write where
they are told to). Untrusted: the content of the scanned repository, and any
Action input that can carry data from outside the workflow author's control
(a branch name, a pull request title).

In scope: untrusted input that makes canary read or write files outside the
scanned tree, run commands, change the job's log, output or exit code in ways
the workflow author did not ask for, or use CPU or memory far out of
proportion to its size.

Out of scope: issues canary fails to detect in scanned code. Those are
detection gaps, not vulnerabilities in canary; open a regular issue, or see
"What canary misses" in the README. Vulnerabilities in Python itself, in
`pip`, or in third-party actions the workflow uses (`actions/*`,
`github/codeql-action`) should go to those projects.
