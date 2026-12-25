"""Instrument the existing required test invocation and summarize Coverage.py JSON."""
import importlib.metadata
import json
import os
import re
from pathlib import Path
from time import monotonic

from common import Hold, changed, git, read_json, sha256
from quality import COVERAGE, ERRORS, LIMIT, REPORT_BYTES, finding, python_tools, status

SUITES = {"contracts": ("unittest", "discover", "-s", "tests"), "pytest": ("pytest", "-q")}
CONFIG_INPUTS = {"uv.lock", "pyproject.toml", "pytest.ini", "conftest.py", "setup.cfg", "tox.ini"}
HUNK = re.compile(rb"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.M)
OMIT = "*/tests/*,*/.venv/*,*/node_modules/*,*/ci/*,*/examples/*"

# Import the pinned instrument before exposing cwd, then preserve normal
# python -m behavior (including subprocesses). Optional tracing must not
# replace the actual test exit status.
MEASURE = """
import os, runpy, sys
from pathlib import Path
marker, version, *sys.argv = sys.argv[1:]
coverage = None
try:
    from coverage import Coverage, __version__
    if __version__ == version:
        coverage = Coverage()
        coverage.start()
except Exception:
    coverage = None
sys.path.insert(0, os.getcwd())
try:
    runpy.run_module(sys.argv[0], run_name="__main__", alter_sys=True)
finally:
    if coverage is not None:
        try:
            coverage.stop()
            coverage.save()
            Path(marker).touch()
        except Exception:
            pass
"""


def changed_lines(root, base, head, eligible):
    paths = sorted(set(changed(root, base, head)) & eligible)
    if len(paths) > 160:
        raise Hold("changed coverage input exceeds path budget")
    result = {}
    for path in paths:
        diff = git(root, "--literal-pathspecs", "diff", "--no-ext-diff", "--no-textconv", "--no-color", "-U0",
                   base, head, "--", path)
        ranges = [(int(start), int(start) + int(count or 1)) for start, count in HUNK.findall(diff)]
        if ranges:
            result[path] = ranges
    return result


def metric(covered, total):
    if type(covered) is not int or type(total) is not int or not 0 <= covered <= total:
        raise Hold("invalid coverage count")
    return {"covered": covered, "total": total, "percent": round(100 * covered / total, 2) if total else None}


def aggregate(data, ranges, eligible, *, full=False):
    if data["meta"]["version"] != COVERAGE or data["meta"]["branch_coverage"] is not True:
        raise Hold("coverage data is not branch-measured with the pinned version")
    counts = dict.fromkeys(("executed_lines", "missing_lines", "executed_branches", "missing_branches"), 0)
    new = counts.copy()
    uncovered = []
    for path, row in data["files"].items():
        if path not in eligible:
            continue
        spans = ranges.get(path, [])

        def changed_line(n):
            return any(a <= n < b for a, b in spans)

        for key in counts:
            values = row[key]
            counts[key] += len(values)
            if key.endswith("_branches"):
                affected = [(a, b) for a, b in values if changed_line(a) or changed_line(b)]
                if key == "missing_branches":
                    for a, b in values if full else affected:
                        uncovered.append(finding("coverage.branch", path, f"{a}->{b}", a,
                                                 "The measured suite did not exercise this branch.",
                                                 "Add a behavioral assertion for the untaken outcome, prioritizing failure and cleanup paths.",
                                                 destination=b, changed=changed_line(a) or changed_line(b),
                                                 category="unclassified"))
            else:
                affected = [n for n in values if changed_line(n)]
            new[key] += len(affected)
    if not counts["executed_lines"]:
        raise Hold("no tracked source measured by the selected suite")

    def metrics(values):
        return {key: metric(values[f"executed_{key}"], values[f"executed_{key}"] + values[f"missing_{key}"])
                for key in ("lines", "branches")}

    uncovered.sort(key=lambda i: (not i["changed"], not re.search(r"auth|policy|safe|rollback|recovery|release|fleet|enroll|credential", i["file"]),
                                  i["file"], i["line"], i["destination"]))
    return dict(totals=metrics(counts), changed=metrics(new), findings=uncovered[:LIMIT], omitted=max(0, len(uncovered) - LIMIT))


def against_baseline(path, report, scope, totals, base_tree):
    if path is None:
        return {"status": "unavailable", "reason": "no prior exact-base sidecar supplied"}
    try:
        prior = read_json(path, REPORT_BYTES)
        measure = prior["analyzers"]["coverage"]
        if (type(prior["schema"]) is not int or prior["schema"] != 1 or prior["head"] != report["base"]
                or prior["tree"] != base_tree or measure["status"] != "complete"
                or measure["scope"] != scope or measure["version"] != COVERAGE):
            raise Hold("not comparable")
        delta = {}
        for key, current in totals.items():
            previous = measure["totals"][key]
            pct = metric(previous["covered"], previous["total"])["percent"]
            delta[key] = round(current["percent"] - pct, 2) if pct is not None and current["percent"] is not None else None
        return {"status": "comparable", "delta_points": delta}
    except ERRORS:
        return {"status": "incompatible", "reason": "stale revision, different scope/version, or incomplete analysis"}


class CoverageRun:
    def __init__(self, quality, directory, baseline):
        self.quality, self.directory, self.baseline = quality, Path(directory), baseline
        self.entry = status("coverage", "unverified", "selected test suite did not complete")
        self.start = None

    def prepare(self, name):
        quality = self.quality
        head_tree = quality.trees[1]
        if quality.report["profile"] == "template":
            sources, omit = ("ci", "tools"), OMIT.replace(",*/ci/*", "")
        else:
            sources, omit = (("src",) if any(p.startswith("src/") and p.endswith(".py") for p in head_tree) else (".",)), OMIT
        self.suite = SUITES.get(name)
        self.entry = quality.skip("coverage", name is not None) or self.entry
        if name is None or self.entry["status"] != "unverified" or quality.cfg is None:
            return
        self.tools = python_tools(quality.tools)
        if not any(d.version == COVERAGE for d in importlib.metadata.distributions(path=[str(self.tools)]) if d.name == "coverage"):
            self.entry = status("coverage", "unverified", "install the pinned quality Python wheels (tests still run)")
            return
        if not quality.isolated:
            self.entry = status("coverage", "unverified", "coverage is collected only in replay or the candidate runner")
            return
        self.start = monotonic()
        config = self.directory / "coverage.ini"
        config_text = ("[run]\nbranch = true\nrelative_files = true\nparallel = true\npatch = subprocess\n"
                       f"source = {','.join(sources)}\nomit = {omit}\n")
        config.write_text(config_text)
        # PYTHONPATH targets don't process the wheel's .pth file. Bootstrap
        # child interpreters via sitecustomize, only when Coverage.py opted in.
        (self.directory / "sitecustomize.py").write_text(
            "import os\nif os.getenv('COVERAGE_PROCESS_CONFIG'):\n"
            "    try:\n        import coverage\n        coverage.process_startup()\n"
            "    except Exception:\n        pass\n")
        self.env = dict(os.environ, COVERAGE_FILE=str(self.directory / ".coverage"),
                        COVERAGE_RCFILE=str(config), UV_OFFLINE="1")
        self.env.pop("COVERAGE_PROCESS_CONFIG", None)
        self.env.pop("COVERAGE_PROCESS_START", None)
        self.env["PYTHONPATH"] = os.pathsep.join(filter(None, (str(self.directory), str(self.tools),
                                                               self.env.get("PYTHONPATH"))))
        self.eligible = {p for p, row in head_tree.items() if p.endswith(".py") and row[0] in {"100644", "100755"}
                         and (sources == (".",) or p.split("/", 1)[0] in sources)}
        inputs = {p: row[2] for p, row in head_tree.items() if Path(p).name in CONFIG_INPUTS}
        self.scope = sha256(json.dumps([COVERAGE, quality.report["profile"], quality.report["policy"], self.suite,
                                        config_text, inputs], sort_keys=True).encode())

    def collect(self, run, prefix, root, *, failure_summary=None):
        """Called in place of (not in addition to) the normal suite command."""
        if self.start is None:
            run([*prefix, "-m", *self.suite], root, offline=True, failure_summary=failure_summary)
            return
        marker = self.directory / "measured"
        run([*prefix, "-P", "-c", MEASURE, str(marker), COVERAGE, *self.suite], root,
            env=self.env, failure_summary=failure_summary)
        start = monotonic()
        try:
            if not marker.is_file():
                raise Hold("coverage measurement did not finish")
            shards = len(list(self.directory.glob(".coverage.*")))
            run([*prefix, "-P", "-m", "coverage", "combine"], root, env=self.env)
            output = self.directory / "coverage.json"
            run([*prefix, "-P", "-m", "coverage", "json", "-o", str(output)], root, env=self.env)
            quality = self.quality
            base, head = quality.report["base"], quality.report["head"]
            ranges = changed_lines(root, base, head, self.eligible)
            data = aggregate(read_json(output, 12 * 1024**2), ranges, self.eligible, full=quality.full)
            base_tree = git(root, "rev-parse", base + "^{tree}").decode().strip()
            baseline = against_baseline(self.baseline, quality.report, self.scope, data["totals"], base_tree)
            minimum = quality.cfg["branch_coverage"]
            branches = data["totals"]["branches"]["percent"]
            if minimum and branches is not None and branches < minimum["min_percent"]:
                data["below_project_reference"] = True
            self.entry = status("coverage", "complete", suite=list(self.suite), subprocess_patch=True, shards=shards,
                                scope=self.scope, baseline=baseline, **data)
        except ERRORS:
            self.entry = status("coverage", "unverified", "test suite passed but coverage data was unavailable or incomplete")
        finally:
            self.entry["report_seconds"] = round(monotonic() - start, 3)

    def attach(self):
        self.quality.report["analyzers"]["coverage"] = self.entry
