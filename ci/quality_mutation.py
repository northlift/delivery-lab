"""Opt-in Mutmut runner, reached only inside the disposable offline replay."""
import fnmatch
import json
import os
import re
from subprocess import TimeoutExpired
import sys
import tomllib
from pathlib import Path
from time import monotonic

from common import Hold, call, consumer_config, project_requires_ffmpeg, read_json, regular
from pipeline import check_one, compare
from quality import ERRORS

VERSION = "3.9.0"
PATTERN = re.compile(r"(?:[a-zA-Z_][\w]*\.)+(?:x_[a-zA-Z_][\w]*|xǁ[a-zA-Z_][\w]*ǁ[a-zA-Z_][\w]*)__mutmut_(?:\*|[0-9]+)")
# Exit 1 is a test failure, not independently confirmed killed: pytest also
# returns it for some setup errors. Upstream counts exit 3 and timeouts in
# aggregate scores; keep those separate and never compute that score.
STATUSES = {0: "survived", 1: "test_failed", 3: "infrastructure_error", 5: "no_tests",
            33: "no_tests", 34: "skipped", 36: "timed_out", -24: "timed_out",
            24: "timed_out", 152: "timed_out", 255: "timed_out", None: "not_checked"}


def run(root, base, head, source, pattern, test_path):
    result = dict(schema=1, analyzer="mutmut", version=VERSION, enforcement="on_demand",
                  base=base, head=head, selector=pattern, status="unverified")
    start = monotonic()
    try:
        if not PATTERN.fullmatch(pattern) or len(pattern) > 160:
            raise Hold("select one Mutmut function pattern or mutant ID")
        result["tree"] = compare(root, base, head)
        python = sys.executable
        test_file = None
        if test_path:
            match = re.fullmatch(r"(tests/(?:[\w.-]+/)*[\w.-]+\.py)(?:::[\w]+){0,2}", test_path)
            if not match or len(test_path) > 200:
                raise Hold("select a regular tests/*.py file or pytest node")
            test_file = regular(root, match[1])
        if source:
            cfg = consumer_config(root, source=source)
            if cfg["profile"] != "python-app":
                raise Hold("Mutmut replay requires a Python profile")
            settings = tomllib.loads(regular(root, "pyproject.toml").read_text())
            if not settings.get("tool", {}).get("mutmut"):
                raise Hold("declare project-owned tool.mutmut settings first")
            check_one("locked-python", root, (base, head), [],
                      require_ffmpeg=project_requires_ffmpeg(root, base, head), replay=True)
            python = str(root / ".venv/bin/python")
        else:
            if test_file is None:
                raise Hold("select one template test file or pytest node")
            module = pattern.rsplit(".", 1)[0].replace(".", "/") + ".py"
            regular(root, module)
            # Scope generation to one module and covered lines, then scope
            # execution to one function. This avoids generating all of fleet.py.
            (root / "pyproject.toml").write_text('[tool.mutmut]\nsource_paths = ["ci", "tools"]\n'
                                                 f'only_mutate = [{json.dumps(module)}]\n'
                                                 'mutate_only_covered_lines = true\nalso_copy = ["tests", ".forgejo"]\n')
        env = dict(os.environ, PYTHONPATH="/mutation-tools", NO_COLOR="1")
        command = [python, "-P", "-c", (
            "from importlib.metadata import version; import sys; "
            "assert version('mutmut') == '3.9.0'; "
            "from mutmut.configuration import config; "
            "cfg = config(); "
            "cfg.pytest_add_cli_args_test_selection[:] = [sys.argv[1]] if sys.argv[1] else "
            "cfg.pytest_add_cli_args_test_selection; "
            "from mutmut.__main__ import cli; cli(args=sys.argv[2:])"
        ), test_path]
        completed = call([*command, "run", "--max-children", "1", pattern], root, timeout=100, env=env)
        if completed.returncode:
            raise Hold("mutation run or clean test baseline failed")
        mutants = []
        for meta in (root / "mutants").rglob("*.py.meta"):
            row = read_json(meta, 2 * 1024**2)
            for key, code in row["exit_code_by_key"].items():
                if fnmatch.fnmatchcase(key, pattern) and PATTERN.fullmatch(key):
                    mutants.append(dict(id=key, status=STATUSES.get(code, "unverified"),
                                        file=meta.relative_to(root / "mutants").as_posix().removesuffix(".meta"),
                                        line=row["source_span_by_key"].get(key, [None])[0]))
        counts = {}
        for mutant in mutants:
            counts[mutant["status"]] = counts.get(mutant["status"], 0) + 1
        if not mutants:
            raise Hold("no matching mutants or the unmutated test run could not complete")
        result.update(status="complete" if counts.keys() <= {"survived", "test_failed"} else "partial",
                      counts=counts, killed="confirm test failures against the mutated behavior",
                      equivalent="not inferred; requires manual review",
                      tests=test_path or "project-configured pytest selection")
        mutants.sort(key=lambda m: (m["status"] != "survived", m["id"]))
        result.update(mutants=mutants[:12], omitted=max(0, len(mutants) - 12))
        for mutant in [m for m in mutants if m["status"] == "survived"][:2]:
            diff = call([*command, "show", mutant["id"]], root, timeout=8, env=env)
            if not diff.returncode:
                # The diff is local evidence from committed source, not a CI log or agent instruction.
                mutant["example"] = diff.stdout[:1000].decode(errors="replace")
    except ERRORS as exc:
        reason = str(exc) if isinstance(exc, Hold) else "invalid or incomplete mutation evidence"
        state = "timed_out" if isinstance(exc.__cause__, TimeoutExpired) else "unverified"
        result.update(status=state, reason=reason)
    result["seconds"] = round(monotonic() - start, 3)
    print(json.dumps(result, sort_keys=True))
    return int(result["status"] != "complete")
