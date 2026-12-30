"""Entry point: `python -m agent run|validate`.

Entry -> logic -> I/O, one way only (P3). Progress and the outcome line go to
stderr with stable keys (P16); stdout stays empty for `run`.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from agent import config as config_mod
from agent import contract, filter as filter_mod, llm as llm_mod, nvd as nvd_mod, publish, validate


@dataclass
class RunCounts:
    seen: int = 0
    skipped: int = 0
    written: int = 0
    failed: int = 0

    def line(self) -> str:
        return (f"run: seen={self.seen} skipped={self.skipped} "
                f"written={self.written} failed={self.failed}")


def _modsec_checker(cfg: config_mod.Config):
    """Return a checker that runs nginx -t in the modsec image, or None."""
    if not cfg.validate_with_modsec:
        return None
    import shutil

    if shutil.which(cfg.docker) is None:
        print(f"warning: VALIDATE_WITH_MODSEC=1 but {cfg.docker!r} is not on PATH; "
              f"contract validation only", file=sys.stderr)
        return None

    def check(conf_path: Path) -> list[str]:
        cmd = [
            cfg.docker, "run", "--rm",
            "-v", f"{conf_path.parent.parent}:/rulesdir:ro",
            cfg.modsec_image,
            "sh", "-c",
            f"cp /rulesdir/rules/{conf_path.name} /etc/modsecurity.d/agent-rules.conf && "
            f"nginx -t",
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            tail = (r.stderr or r.stdout).strip().splitlines()[-3:]
            return [f"modsec nginx -t failed for rules/{conf_path.name}: {' | '.join(tail)}"]
        return []

    return check


def row(errors: list[str]) -> str:
    """One-line summary of validator errors for a skipped marker."""
    return "; ".join(e.split(": ", 1)[-1][:120] for e in errors[:2])


def run(args: argparse.Namespace) -> int:
    """One run. Returns the exit code: 0 success, 1 any failure."""
    try:
        cfg = config_mod.load()
    except config_mod.ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    work = Path(args.path or cfg.repo_path)
    if not work.is_dir():
        print(f"error: REPO_PATH {work} is not a directory", file=sys.stderr)
        return 1
    if not cfg.llm_enabled:
        print("error: LLM_URL and LLM_MODEL must be set for a run", file=sys.stderr)
        return 1

    window_hours = float(args.window_hours or cfg.window_hours)
    max_rules = int(args.max_rules or cfg.max_rules)
    counts = RunCounts()
    now = datetime.now(timezone.utc)
    query = nvd_mod.query_for_window(now, window_hours)
    base_url = args.nvd_base_url or nvd_mod.DEFAULT_BASE_URL

    if getattr(args, "from_json", None):
        try:
            cves = json.loads(Path(args.from_json).read_text())
        except (OSError, ValueError) as exc:
            print(f"error: cannot read --from-json {args.from_json}: {exc}", file=sys.stderr)
            return 1
    else:
        try:
            cves = nvd_mod.fetch_window(query, cfg.nvd_api_key, base_url=base_url)
        except nvd_mod.NvdError as exc:
            print(f"error: {exc}", file=sys.stderr)
            print(counts.line(), file=sys.stderr)
            return 1

    errors: int = 0
    new_ids: list[str] = []
    modsec_check = _modsec_checker(cfg)
    for cve in cves:
        counts.seen += 1
        cve_id = cve["id"]
        if contract.already_assessed(work, cve_id):
            counts.skipped += 1
            continue
        decision = filter_mod.assess_web_exploitable(cve)
        if not decision.eligible:
            counts.skipped += 1
            if not args.dry_run:
                contract.write_skipped(work, cve_id, decision.reason, base_url)
            continue
        if counts.written >= max_rules:
            counts.skipped += 1
            continue
        try:
            proposal = llm_mod.propose_rule(
                cve, llm_url=cfg.llm_url, model=cfg.llm_model,
                api_key=cfg.llm_api_key, timeout=cfg.llm_timeout,
            )
        except llm_mod.LlmError as exc:
            print(f"error: {exc}", file=sys.stderr)
            counts.failed += 1
            errors += 1
            continue
        if proposal is None:
            counts.skipped += 1
            if not args.dry_run:
                contract.write_skipped(work, cve_id, "model-declined", base_url)
            continue
        if args.dry_run:
            counts.written += 1
            continue
        try:
            contract.write_rule(work, cve_id, proposal.rule, proposal.test)
        except ValueError as exc:
            print(f"error: {cve_id}: {exc}", file=sys.stderr)
            counts.failed += 1
            errors += 1
            continue
        # Validate only the rule we just wrote. validate_tree() checks the
        # whole tree, so a pre-existing rule from an earlier run would reject
        # every new proposal (and the model's rule would be thrown away).
        rule_errors = validate.validate_rule(work, cve_id, modsec_check=modsec_check)
        if rule_errors:
            # A rule that fails validation must not stay in the tree: it would
            # block the next run's commit and ship a broken rule. Drop both
            # files and record the CVE as skipped with the validator's reason.
            for e in rule_errors:
                print(f"error: {e}", file=sys.stderr)
            paths = contract.cve_paths(cve_id)
            for rel in (paths.rule, paths.test):
                path = work / rel
                if path.is_file():
                    path.unlink()
            contract.write_skipped(work, cve_id, "validator-rejected: " + row(rule_errors), base_url)
            counts.failed += 1
            errors += 1
            continue
        counts.written += 1
        new_ids.append(cve_id)

    if not args.dry_run:
        msg = f"feat(001-rule-agent): run rules {', '.join(new_ids) or 'skipped markers'}"
        try:
            publish.commit_and_push(work, msg, name=cfg.repo_commit_name, email=cfg.repo_commit_email)
        except publish.PublishError as exc:
            print(f"error: {exc}", file=sys.stderr)
            counts.failed += 1
            errors += 1

    print(counts.line(), file=sys.stderr)
    return 1 if (errors or counts.failed) else 0


def validate_cli(args: argparse.Namespace) -> int:
    try:
        cfg = config_mod.load()
    except config_mod.ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    root = Path(args.path or cfg.repo_path)
    if not root.is_dir():
        print(f"error: validate: path {root} is not a directory", file=sys.stderr)
        return 1
    errors = validate.validate_tree(root, modsec_check=_modsec_checker(cfg))
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    if errors:
        print(f"validate: {len(errors)} problem(s)", file=sys.stderr)
        return 1
    print("validate: OK", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent", description="WAF rule agent")
    sub = parser.add_subparsers(dest="command", required=True)
    p_run = sub.add_parser("run", help="one sync run: NVD -> rules -> validate -> commit")
    p_run.add_argument("--window-hours", type=float, default=None)
    p_run.add_argument("--max-rules", type=int, default=None)
    p_run.add_argument("--path", default=None, help="work tree of the rules repo")
    p_run.add_argument("--nvd-base-url", default=None)
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--from-json", default=None,
                       help="read the CVE list from a JSON file instead of querying NVD")
    p_val = sub.add_parser("validate", help="validate the rules tree (%s)" % "contract + optional modsec")
    p_val.add_argument("--path", default=None)
    args = parser.parse_args(argv)
    if args.command == "run":
        return run(args)
    return validate_cli(args)


if __name__ == "__main__":
    raise SystemExit(main())
