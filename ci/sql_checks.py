"""Fail-closed PostgreSQL migration linting with pinned Squawk."""
import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from common import TOOLS, Hold, Rejected, call, safe_path, sha256, tracked
from doc_checks import get_blob

MIGRATIONS_PREFIX = "migrations/"
MAX_FILES = 256
MAX_FILE_BYTES = 256 * 1024
MAX_FINDINGS = 20


def migration_paths(tree):
    return sorted(
        path for path in tree
        if path.startswith(MIGRATIONS_PREFIX) and path.endswith(".sql")
    )


def has_sql_migrations(tree):
    return bool(migration_paths(tree))


def _emit_finding(finding):
    payload = {
        "check": "sql-migrations",
        "file": str(finding.get("file", ""))[:200],
        "line": finding.get("line"),
        "rule": str(finding.get("rule_name", ""))[:80],
    }
    print(json.dumps(payload, sort_keys=True, ensure_ascii=True), file=sys.stderr)


def _stage_migrations(root, after, paths, scratch):
    if len(paths) > MAX_FILES:
        raise Hold("SQL migration count exceeds supported limit")
    targets = []
    for path in paths:
        mode, kind, _ = after[path]
        if mode not in {"100644", "100755"} or kind != "blob":
            raise Hold("SQL migration must be a regular tracked file")
        blob = get_blob(root, after, path)
        if len(blob) > MAX_FILE_BYTES or b"\x00" in blob:
            raise Hold("SQL migration exceeds supported bounds")
        dest = scratch / safe_path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(blob)
        targets.append(path)
    return targets


def _parse_findings(proc):
    if proc.returncode not in (0, 1):
        raise Hold("SQL migration linter unavailable")
    raw = proc.stdout.strip()
    if not raw:
        if proc.returncode == 0:
            return []
        raise Hold("SQL migration linter produced no report")
    try:
        findings = json.loads(raw)
    except ValueError as exc:
        raise Hold("invalid SQL migration linter output") from exc
    if not isinstance(findings, list):
        raise Hold("invalid SQL migration linter output")
    return findings


def sql_migrations(root, base, head, runner_tool):
    binary = runner_tool("squawk")
    if sha256(Path(binary).read_bytes()) != TOOLS["squawk"]["binary_sha256"]:
        raise Hold("SQL migration linter checksum mismatch")
    before, after = tracked(root, base), tracked(root, head)
    paths = migration_paths(after)
    if not paths:
        if has_sql_migrations(before):
            raise Hold("tracked SQL migrations removed without policy change")
        return
    with TemporaryDirectory(prefix="northlift-squawk-") as temporary:
        scratch = Path(temporary)
        targets = _stage_migrations(root, after, paths, scratch)
        # Pin an explicit empty config in scratch so Squawk cannot walk up to host/candidate .squawk.toml.
        empty_cfg = scratch / ".squawk.toml"
        empty_cfg.write_text("", encoding="utf-8")
        env = {"HOME": str(scratch), "PATH": os.defpath, "LC_ALL": "C.UTF-8", "NO_COLOR": "1"}
        proc = call([binary, "--config", str(empty_cfg), "--reporter", "json", *targets], cwd=scratch, env=env, timeout=120)
        findings = _parse_findings(proc)
        if findings or proc.returncode != 0:
            for item in findings[:MAX_FINDINGS]:
                if isinstance(item, dict):
                    _emit_finding(item)
            raise Rejected("unsafe SQL migration")
