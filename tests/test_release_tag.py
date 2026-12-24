"""The publish job's guard: only the real release tag, on main, may publish."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import canary

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "tools" / "check_release_tag.py"

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def load():
    spec = importlib.util.spec_from_file_location("check_release_tag", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A repository with `trunk` as its main line, at version 1.2.3."""
    git(tmp_path, "init", "-q", "-b", "trunk")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nversion = "1.2.3"\n', encoding="utf-8"
    )
    git(tmp_path, "add", "pyproject.toml")
    git(tmp_path, "commit", "-q", "-m", "one")
    return tmp_path


def test_the_version_tag_on_main_may_publish(repo: Path):
    assert load().problem("v1.2.3", repo, "trunk") is None


@pytest.mark.parametrize("tag", ["v1.2", "v1.2.4", "1.2.3", "v1.2.3rc1", "v1.2.3 ", ""])
def test_any_other_tag_is_refused(repo: Path, tag: str):
    reason = load().problem(tag, repo, "trunk")
    assert reason and "v1.2.3" in reason


def test_a_commit_that_is_not_on_main_is_refused(repo: Path):
    # What a squash merge leaves behind: the branch commit has the right
    # version but never became part of main.
    git(repo, "checkout", "-q", "-b", "release")
    (repo / "notes.txt").write_text("x", encoding="utf-8")
    git(repo, "add", "notes.txt")
    git(repo, "commit", "-q", "-m", "two")
    reason = load().problem("v1.2.3", repo, "refs/heads/trunk")
    assert reason and "not on main" in reason


def test_a_tag_named_like_main_does_not_stand_in_for_it(repo: Path):
    # Git resolves the short name "origin/main" to a tag of that name before
    # the remote branch. The guard asks for the branch by its full name.
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "checkout", "-q", "-b", "release")
    (repo / "notes.txt").write_text("x", encoding="utf-8")
    git(repo, "add", "notes.txt")
    git(repo, "commit", "-q", "-m", "two")
    git(repo, "tag", "origin/main")
    reason = load().problem("v1.2.3", repo)
    assert reason and "not on main" in reason


def test_an_older_commit_of_main_may_publish(repo: Path):
    first = git(repo, "rev-parse", "HEAD")
    (repo / "notes.txt").write_text("x", encoding="utf-8")
    git(repo, "add", "notes.txt")
    git(repo, "commit", "-q", "-m", "two")
    git(repo, "checkout", "-q", first)
    assert load().problem("v1.2.3", repo, "trunk") is None


def test_a_missing_main_is_an_error_not_a_pass(repo: Path):
    with pytest.raises(SystemExit) as stopped:
        load().problem("v1.2.3", repo)
    assert "cannot compare" in str(stopped.value)


def test_the_command_line_exit_codes(repo: Path):
    # The script reads the repository it sits in: one folder above its own.
    tools = repo / "tools"
    tools.mkdir()
    shutil.copy(SCRIPT, tools / "check_release_tag.py")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")

    def run(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(tools / "check_release_tag.py"), *args],
            capture_output=True,
            text=True,
        )

    assert run("v1.2.3").returncode == 0
    refused = run("v1.2")
    assert refused.returncode == 1 and "refusing to publish" in refused.stderr
    assert run().returncode == 1

    # A commit that is not on main, with the right tag: refused from the
    # command line too, so the default branch name is really the one used.
    git(repo, "checkout", "-q", "-b", "release")
    (repo / "notes.txt").write_text("x", encoding="utf-8")
    git(repo, "add", "notes.txt")
    git(repo, "commit", "-q", "-m", "two")
    off_main = run("v1.2.3")
    assert off_main.returncode == 1 and "not on main" in off_main.stderr


def test_this_repository_expects_its_own_version():
    assert load().declared_version() == canary.__version__


def test_the_workflow_runs_the_guard_before_it_builds():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    publish = workflow[workflow.index("\n  publish:") :]
    guard = publish.index('python tools/check_release_tag.py "$GITHUB_REF_NAME"')
    assert guard < publish.index("python -m build") < publish.index("gh-action-pypi-publish")
    assert "fetch-depth: 0" in publish[:guard]
    # The guard's failure must stop the job: the step is exactly this line.
    assert '        run: python tools/check_release_tag.py "$GITHUB_REF_NAME"\n' in publish
    assert "continue-on-error" not in publish
    # Publishing still waits for the other jobs and for the pypi environment.
    assert "    needs: [lint, test, self-scan]\n" in publish
    assert "    environment: pypi\n" in publish
    # Only full version tags start the workflow; the moving minor tag does not.
    assert 'tags: ["v[0-9]+.[0-9]+.[0-9]+"]' in workflow
