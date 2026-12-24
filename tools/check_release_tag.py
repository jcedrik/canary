#!/usr/bin/env python3
"""Refuse to publish from a tag that is not the release it claims to be.

    python tools/check_release_tag.py v0.3.0

The publish job runs this before it builds. A tag passes when:

- it is `v` followed by the version in pyproject.toml, so the upload carries
  the version the tag announces;
- the tagged commit is on main, so what is published went through review and
  CI there. After a squash merge the branch commit is not on main: the tag
  belongs on the merge commit.

Exit code 0 when both hold, 1 otherwise, with one line saying why.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent.parent

# The full name of the remote branch. The short "origin/main" would resolve to
# a tag of that name first, and the publish job fetches every tag.
MAIN = "refs/remotes/origin/main"


def declared_version(root: Path = ROOT) -> str:
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    found = re.search(r'^version = "([^"]+)"$', pyproject, re.M)
    if not found:
        raise SystemExit("no version found in pyproject.toml")
    return found.group(1)


def on_main(root: Path = ROOT, main: str = MAIN) -> bool:
    """True when HEAD is `main` or one of its ancestors."""
    done = subprocess.run(
        ["git", "merge-base", "--is-ancestor", "HEAD", main],
        cwd=root,
        capture_output=True,
        text=True,
    )
    if done.returncode not in (0, 1):
        raise SystemExit(f"cannot compare HEAD with {main}: {done.stderr.strip()}")
    return done.returncode == 0


def problem(tag: str, root: Path = ROOT, main: str = MAIN) -> Optional[str]:
    """Why `tag` must not be published, or None when it may."""
    version = declared_version(root)
    if tag != f"v{version}":
        return f"tag {tag!r} does not match the package version: expected 'v{version}'"
    if not on_main(root, main):
        return f"the commit tagged {tag} is not on main ({main}): tag the merge commit"
    return None


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_release_tag.py <tag>", file=sys.stderr)
        return 1
    reason = problem(argv[1])
    if reason:
        print(f"refusing to publish: {reason}", file=sys.stderr)
        return 1
    print(f"{argv[1]} is the package version and is on main")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
