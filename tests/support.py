"""Shared helpers for the test suite. No network, no real repo, temp dirs only (P7)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def load_json(rel: str) -> dict:
    return json.loads((REPO_ROOT / rel).read_text())


def temp_repo() -> str:
    """An empty git working tree with a bare origin next to it. Returns the path."""
    import subprocess

    d = tempfile.mkdtemp(prefix="waf-rules-test-")
    origin = Path(d) / "origin.git"
    work = Path(d) / "work"
    subprocess.run(["git", "init", "--quiet", "--bare", str(origin)], check=True)
    subprocess.run(["git", "init", "--quiet", str(work)], check=True)
    subprocess.run(["git", "-C", str(work), "config", "user.name", "test"], check=True)
    subprocess.run(["git", "-C", str(work), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(work), "remote", "add", "origin", str(origin)], check=True)
    (work / "README.md").write_text("rules\n")
    subprocess.run(["git", "-C", str(work), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(work), "commit", "--quiet", "-m", "SDD: skipped (test fixture)"], check=True)
    subprocess.run(["git", "-C", str(work), "push", "--quiet", "-u", "origin", "HEAD:main"], check=True)
    return str(work)


def git(work: str, *args: str) -> str:
    import subprocess

    r = subprocess.run(["git", "-C", work, *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {r.stderr}")
    return r.stdout
