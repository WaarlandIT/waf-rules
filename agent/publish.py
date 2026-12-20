"""FR-9/FR-10: one commit per run on main of the source repo, push to origin.

Never pushes anywhere but the configured origin; the GitHub mirror is a
separate step (FR-10) and this module must not mention it.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path


class PublishError(RuntimeError):
    """The repo could not be committed or pushed. Always fatal (P13)."""


@dataclass(frozen=True)
class PublishResult:
    committed: bool
    commit: str = ""


def _git(work: str | Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run(["git", "-C", str(work), *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        raise PublishError(f"git {' '.join(args)} failed in {work}: {r.stderr.strip()}")
    return r


def _has_identity(work: str | Path) -> bool:
    name = _git(work, "config", "user.name", check=False)
    email = _git(work, "config", "user.email", check=False)
    return name.returncode == 0 and bool(name.stdout.strip()) and email.returncode == 0 and bool(email.stdout.strip())


def commit_and_push(work: str | Path, message: str, *, name: str = "rule-agent",
                    email: str = "rule-agent@example.com") -> PublishResult:
    """Commit everything under *work* in one commit and push to origin main.

    Returns PublishResult(committed=False) when the tree has nothing to commit.
    """
    status = _git(work, "status", "--porcelain").stdout.strip()
    if not status:
        return PublishResult(committed=False)
    _git(work, "add", "-A")
    env = None
    if not _has_identity(work):
        import os

        env = dict(os.environ, GIT_AUTHOR_NAME=name, GIT_AUTHOR_EMAIL=email,
                   GIT_COMMITTER_NAME=name, GIT_COMMITTER_EMAIL=email)
    r = subprocess.run(["git", "-C", str(work), "commit", "-m", message],
                       capture_output=True, text=True, env=env)
    if r.returncode != 0:
        raise PublishError(f"git commit failed in {work}: {r.stderr.strip()}")
    push = _git(work, "push", "origin", "HEAD:main", check=False)
    if push.returncode != 0:
        raise PublishError(f"git push failed for {work}: {push.stderr.strip()}")
    head = _git(work, "rev-parse", "HEAD").stdout.strip()
    return PublishResult(committed=True, commit=head)
