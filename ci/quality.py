"""Advisory sensors for exact Git revisions; never part of a check receipt's verdict."""
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path, PurePosixPath
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import monotonic

from common import MANAGED_BLOB, POLICY, Hold, Rejected, read_json, safe_path, sha256
from doc_checks import get_blob
from maintainability import (
    POLICY_PATH,
    _is_exempt,
    _managed_bundle_files,
    analyze_revisions,
    policy_for,
)

VULTURE = "2.16"
KNIP = "5.85.0"
COVERAGE = "7.13.5"
VERSION = "1"
LIMIT = 12
REPORT_BYTES = 192 * 1024
ERRORS = (Hold, Rejected, ValueError, OSError, TypeError, KeyError, AttributeError, RecursionError, subprocess.SubprocessError)
JS = re.compile(r"\.(?:[mc]?[jt]sx?|vue|svelte|astro)$")
JS_INPUT = re.compile(r"\.(?:jsonc?|ya?ml|html?|css|scss|mdx)$")
JS_INPUT_NAMES = {"yarn.lock", "bun.lock", "bun.lockb"}
OUTPUT_KINDS = {"dependencies", "devDependencies", "exports"}
SENSOR_VERSIONS = {"maintainability": VERSION, "vulture": VULTURE, "knip": KNIP, "coverage": COVERAGE, "docs": VERSION}
README_NAMES = ("readme.md", "readme.markdown", "readme.rst", "readme.txt", "readme")
APP_EXTS = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs")
COMPOSE_NAMES = frozenset({"compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml", "dockerfile"})
NON_APP_TOP_DIRS = frozenset({"tests", "test", "__tests__", "docs", "fixtures", "examples", "ci-local", ".forgejo"})
MD_LINK_RE = re.compile(r"(?<!!)\[[^\]\n]+\]\([^\)\n]+\)|(?<!!)\[[^\]\n]+\]\[[^\]\n]+\]|https?://\S+|\bdocs/[A-Za-z0-9_./-]+\.md\b", re.I)
FENCED_BLOCK_RE = re.compile(r"(?m)^[ \t]*(`{3,}|~{3,})[^\n]*\n(.*?)\n[ \t]*\1[ \t]*$", re.S)
BADGE_TOKEN = r"(?:!?\[!\[[^\]]*\]\([^\)]*\)\]\([^\)]*\)|!\[[^\]]*\]\([^\)]*\))"
BADGE_LINE_RE = re.compile(rf"^\s*{BADGE_TOKEN}(?:\s+{BADGE_TOKEN})*\s*$")
REF_DEF_RE = re.compile(r"^\s*\[[^\]]+\]:\s+\S+")
HR_OR_SETEXT_RE = re.compile(r"^\s*(?:[-*_]\s*){3,}$|^\s*=+\s*$")
TODO_PREFIX_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:todo|tbd|wip|fixme)(?:$|\s*[:\-–—])", re.I)
PLACEHOLDER_PHRASE_RE = re.compile(
    r"^(?:placeholder|coming soon|work in progress|under construction|initial commit|"
    r"(?:add|write|insert) (?:a )?(?:readme|description|documentation|docs)(?: here)?|"
    r"(?:project |short )?description(?: goes)? here|template repo(?:sitory)?|replace this(?: readme)?|"
    r"sample readme|skeleton(?: project| repo(?:sitory)?)?)$"
)


def python_tools(directory):
    return directory / ("quality-python-" + sha256((POLICY / "quality-python.txt").read_bytes())[:16])


def node_tools(directory):
    return directory / ("quality-js-" + sha256((POLICY / "quality-js/package-lock.json").read_bytes())[:16])


def js_projects(tree):
    """Keep the outermost project; workspace members are evaluated by Knip."""
    projects = []
    sources = [path for path in tree if JS.search(path) and not path.startswith("ci/policy/")]
    for path in sorted(tree, key=lambda p: (p.count("/"), p)):
        if PurePosixPath(path).name == "package.json" and not path.startswith("ci/policy/"):
            parent = path.removesuffix("package.json")
            if not any(parent.startswith(p) for p in projects) and any(p.startswith(parent) for p in sources):
                projects.append(parent)
    return projects


def py_inputs(root, tree):
    managed = _managed_bundle_files(root, tree)
    return {p: row for p, row in tree.items() if p.endswith(".py") and p not in managed}


def _is_test_filename(name):
    low = name.lower()
    return (low.startswith("test_") or low.endswith(("_test.py", "_test.go")) or low == "conftest.py"
            or ".test." in low or ".spec." in low)


def _is_substantive_app_path(path):
    if MANAGED_BLOB.fullmatch(path):
        return False
    parts = PurePosixPath(path).parts
    if not parts or parts[0] in NON_APP_TOP_DIRS or "node_modules" in parts:
        return False
    name = parts[-1]
    if _is_test_filename(name):
        return False
    low = name.lower()
    return low.endswith(APP_EXTS) or low in COMPOSE_NAMES


def app_inputs(tree):
    return {p: row for p, row in tree.items() if _is_substantive_app_path(p)}


def find_root_readme(tree):
    by_lower = {p.lower(): p for p in tree if "/" not in p}
    for candidate in README_NAMES:
        if candidate in by_lower:
            return by_lower[candidate]
    return None


def _normalize_readme_line(line):
    text = re.sub(r"[`*_~#>|\-]+", " ", line).strip().lower()
    text = re.sub(r"[^\w\s]", "", text)
    return re.sub(r"\s+", " ", text).strip()


def _has_nonempty_code_block(cleaned):
    return any(match.group(2).strip() for match in FENCED_BLOCK_RE.finditer(cleaned))


def _is_boilerplate_body_line(line, headings):
    stripped = line.strip()
    if (not stripped or stripped.startswith("#") or BADGE_LINE_RE.match(stripped)
            or REF_DEF_RE.match(stripped) or HR_OR_SETEXT_RE.match(stripped)
            or TODO_PREFIX_RE.match(stripped)):
        return True
    normalized = _normalize_readme_line(stripped)
    return not normalized or normalized in headings or bool(PLACEHOLDER_PHRASE_RE.match(normalized))


def is_placeholder_readme(content):
    """Return True only when a README is empty or clearly a placeholder without links, code, or prose."""
    cleaned = re.sub(r"<!--.*?-->", "", content, flags=re.S).strip()
    if not cleaned:
        return True
    if _has_nonempty_code_block(cleaned):
        return False
    lines = [line for line in cleaned.splitlines() if not BADGE_LINE_RE.match(line.strip())]
    if MD_LINK_RE.search("\n".join(lines)):
        return False
    headings = {_normalize_readme_line(line) for line in lines if line.strip().startswith("#")}
    return all(_is_boilerplate_body_line(line, headings) for line in lines)


def docs_readme_findings(root, after):
    readme = find_root_readme(after)
    if readme is None:
        return [finding(
            "docs.readme", "README.md", "missing-readme", 1,
            "Substantive application code changed, but no root README.md exists.",
            "Add a concise root README.md describing the project's purpose and usage, or linking to primary docs.",
        )]
    content = get_blob(root, after, readme).decode("utf-8", errors="replace")
    if is_placeholder_readme(content):
        return [finding(
            "docs.readme", readme, "placeholder-readme", 1,
            f"Substantive application code changed, but {readme} appears to be a placeholder without usage, summary, or doc links.",
            f"Update {readme} to summarize verified functionality and usage, or link clearly to primary documentation.",
        )]
    return []


def status(name, state, reason=None, **data):
    entry = {"status": state, "version": SENSOR_VERSIONS[name], "enforcement": "advisory", **data}
    if reason:
        entry["reason"] = reason
    return entry


def finding(check, path, symbol, line, detail, remediation, **extra):
    path = safe_path(path).as_posix()
    if (not isinstance(symbol, str) or not 1 <= len(symbol) <= 200 or not symbol.isprintable()
            or type(line) is not int or line < 1):
        raise Hold("unexpected finding location")
    return dict(id=check + ":" + sha256(json.dumps([path, symbol]).encode())[:24],
                check=check, file=path, symbol=symbol, line=line, detail=detail,
                remediation=remediation, policy_ref=POLICY_PATH, severity="advisory", **extra)


def compare_findings(name, before, after, cfg, complete=True, **details):
    previous = {row["id"] for row in before}
    counts = dict(new_regression=0, acknowledged_debt=0, unclassified=0)
    output = {}
    for item in after:
        ex = _is_exempt(item, cfg["exemptions"])
        category = ("acknowledged_debt" if ex or item["id"] in previous else
                    "new_regression" if complete else "unclassified")
        output[item["id"]] = item | {"category": category} | ({"exemption_ticket": ex["ticket"]} if ex else {})
    for item in output.values():
        counts[item["category"]] += 1
    rows = sorted(output.values(), key=lambda row: (row["category"] == "acknowledged_debt",
                                                     row["file"], row["line"], row["id"]))
    return status(name, "complete" if complete else "partial", counts=counts,
                  findings=rows[:LIMIT], omitted=max(0, len(rows) - LIMIT), **details)


def snapshot(root, tree, scratch, blobs):
    """Copies only exact regular Git objects, not a checkout/config/hooks or node_modules."""
    size = 0
    if len(tree) > 4000:
        raise Hold("snapshot exceeds input budget")
    for path, (mode, _, oid) in tree.items():
        if mode not in {"100644", "100755"}:
            raise Hold("snapshot contains a symlink or submodule")
        if oid not in blobs:
            blobs[oid] = get_blob(root, tree, path)
        data = blobs[oid]
        size += len(data)
        if size > 32 * 1024**2:
            raise Hold("snapshot exceeds byte budget")
        dest = scratch / safe_path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)


# A program string, not an import from the candidate. Vulture parses but never imports its inputs.
_VULTURE = """
import importlib.metadata, json, pathlib, sys
sys.path.insert(0, sys.argv[1])
if importlib.metadata.version('vulture') != sys.argv[2]:
    sys.exit(2)
from vulture import Vulture
v = Vulture()
v.scavenge(['.'])
if v.exit_code:
    sys.exit(2)
print(json.dumps([(i.filename.relative_to(pathlib.Path.cwd()).as_posix(), i.name, i.first_lineno, i.typ, i.confidence)
                  for i in v.get_unused_code(min_confidence=60)]))
"""


def sensor_command(argv, work, home, timeout):
    # Use a private HOME and never forward raw subprocess diagnostics to agents or artifacts.
    return subprocess.run(argv, cwd=work, env={"PATH": os.defpath, "HOME": str(home), "LC_ALL": "C.UTF-8",
                                              "NODE_OPTIONS": "--max-old-space-size=384"},
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)


def vulture_findings(root, tree, inputs, tools, blobs):
    entries = set()
    if "pyproject.toml" in tree:
        project = tomllib.loads(get_blob(root, tree, "pyproject.toml").decode()).get("project", {})
        for group in [project.get("scripts", {}), project.get("gui-scripts", {}),
                      *project.get("entry-points", {}).values()]:
            for target in group.values():
                module, _, symbol = target.partition(":")
                if symbol:
                    entries.add((module.strip().replace(".", "/"), symbol.strip().split()[0]))
    with TemporaryDirectory(prefix="northlift-vulture-") as temporary:
        home = Path(temporary)
        work = home / "input"
        work.mkdir()
        snapshot(root, inputs, work, blobs)
        proc = sensor_command([sys.executable, "-I", "-B", "-c", _VULTURE, str(python_tools(tools)), VULTURE],
                              work, home, 25)
        if proc.returncode or len(proc.stdout) > 1024**2:
            raise Hold("Vulture could not evaluate the selected input")
    findings = []
    for path, symbol, line, kind, confidence in json.loads(proc.stdout):
        # Public APIs may have external consumers, and Ruff already owns unused imports/locals.
        if not symbol.startswith("_") or symbol.startswith("__") or kind not in {"function", "class", "method", "property"}:
            continue
        module = path.removesuffix(".py").removesuffix("/__init__").removeprefix("src/")
        if (module, symbol) in entries or path not in inputs:
            continue
        findings.append(finding("vulture", path, symbol, line, f"No static reference to private {kind}.",
                                "Check dynamic registration, fixtures and external use before removing or exempting.",
                                confidence=confidence))
    return findings


def js_inputs(tree, prefix):
    return {p: row for p, row in tree.items() if p.startswith(prefix) and not MANAGED_BLOB.fullmatch(p)
            and not p.startswith(("ci-local/", ".forgejo/"))
            and "node_modules" not in PurePosixPath(p).parts
            and (JS.search(p) or JS_INPUT.search(p) or PurePosixPath(p).name in JS_INPUT_NAMES)}


def knip_findings(root, tree, prefix, config, tools, blobs, production, deadline):
    command = node_tools(tools) / "node_modules/knip"
    if read_json(command / "package.json", 32768)["version"] != KNIP:
        raise Hold("Knip version does not match the pin")
    node = shutil.which("node")
    if not node:
        raise Hold("Node runtime is not available")
    with TemporaryDirectory(prefix="northlift-knip-") as temporary:
        home = Path(temporary)
        work = home / "input"
        work.mkdir()
        inputs = js_inputs(tree, prefix)
        snapshot(root, inputs, work, blobs)
        cwd = work / prefix
        settings = home / "knip.json"
        settings.write_bytes(config)
        proc = sensor_command([node, str(command / "bin/knip.js"), "--config", str(settings),
                               "--no-progress", "--no-gitignore", "--reporter", "json",
                               *(["--production"] if production else [])], cwd, home, max(0.01, deadline - monotonic()))
        if proc.returncode not in {0, 1} or len(proc.stdout) > 1024**2:
            raise Hold("Knip could not evaluate the selected input")
    data = json.loads(proc.stdout)
    findings = []
    # With no reachable source, first review entry points rather than report a dead package.
    unused = {prefix + path for path in data["files"]}
    complete = not proc.stderr.strip() and any(JS.search(p) and p not in unused for p in inputs)
    for path in data["files"]:
        findings.append(finding("knip.files", prefix + path, "file", 1, "No entry point reaches this file.",
                                "Check registration, generated inputs and external use before removing it."))
    for row in data["issues"]:
        complete &= not bool(row["unresolved"])
        for kind in sorted(OUTPUT_KINDS):
            for symbol in row.get(kind, []):
                findings.append(finding("knip." + kind, prefix + row["file"], symbol["name"], symbol.get("line", 1),
                                        "Knip found no reference in the selected project graph.",
                                        "Verify runtime/build/public usage; update reachability or remove only confirmed debt."))
    if any(item["file"] not in tree for item in findings):
        raise Hold("Knip reported an input outside the Git snapshot")
    return findings, complete


def knip_compare(root, trees, projects, tools, cfg, full):
    before, after = trees
    if len(set(projects[0]) | set(projects[1])) > 3:
        raise Hold("Knip project budget exceeded")
    modes = {}
    deadline = monotonic() + (65 if full else 35)
    for production in (False, True) if full else (False,):
        a, b, complete, blobs = [], [], True, {}
        for prefix in sorted(set(projects[0]) | set(projects[1])):
            policy = prefix + "knip.json"
            config = get_blob(root, before, policy) if policy in before else b"{}"
            if len(config) > 16384 or not isinstance(json.loads(config), dict):
                raise Hold("invalid trusted Knip JSON configuration")
            for inputs, tree, rows in zip(projects, trees, (a, b), strict=True):
                if prefix in inputs:
                    found, complete_graph = knip_findings(root, tree, prefix, config, tools, blobs, production, deadline)
                    rows.extend(found)
                    complete &= complete_graph
        modes["production" if production else "full"] = compare_findings(
            "knip", a, b, cfg, complete, **({} if complete else {"reason": "unresolved inputs or diagnostics; check configured entry points and dependencies"}))
    full_result = modes.pop("full")
    return full_result | {"mode": "full", **({"production": modes["production"]} if modes else {})}


class Quality:
    def __init__(self, root, tools, run, profile, trees, *, isolated, full=False):
        self.root, self.tools, self.trees = root, tools, trees
        self.isolated, self.full = isolated, full
        self.report = dict(schema=1, base=run["base"], head=run["head"], tree=run["tree"], profile=profile,
                           policy=None, analyzers={})
        try:
            self.cfg = policy_for(root, trees[0])
            self.report["policy"] = sha256(json.dumps(self.cfg, sort_keys=True).encode())
        except ERRORS:
            self.cfg = None

    def skip(self, name, applicable):
        if not applicable:
            return status(name, "unsupported", "no applicable profile or tracked inputs")
        if self.cfg is None:
            return status(name, "unverified", "trusted maintainability policy is invalid")
        if name in self.cfg["disabled"]:
            return status(name, "disabled", "trusted project policy opts out")
        return None

    def _docs_sensor(self):
        root, before, after = self.root, self.trees[0], self.trees[1]
        cfg = self.cfg
        before_app, after_app = app_inputs(before), app_inputs(after)
        if skipped := self.skip("docs", bool(after_app)):
            return skipped
        changed_app = [p for p in (before_app.keys() | after_app.keys()) if before_app.get(p) != after_app.get(p)]
        if not self.full and not changed_app:
            return status("docs", "unchanged", "no substantive application code changed")
        items = docs_readme_findings(root, after)
        rows = []
        counts = dict(new_regression=0, acknowledged_debt=0, unclassified=0)
        for item in items:
            ex = _is_exempt(item, cfg["exemptions"])
            category = "acknowledged_debt" if ex else "unclassified"
            counts[category] += 1
            rows.append(item | {"category": category} | ({"exemption_ticket": ex["ticket"]} if ex else {}))
        return status("docs", "complete", counts=counts, findings=rows[:LIMIT], omitted=max(0, len(rows) - LIMIT))

    def _knip_sensor(self):
        root, before, after = self.root, self.trees[0], self.trees[1]
        cfg = self.cfg
        projects = (js_projects(before), js_projects(after))
        if skipped := self.skip("knip", any(projects)):
            return skipped
        if not self.full and projects[0] == projects[1] and all(js_inputs(before, p) == js_inputs(after, p) for p in projects[1]):
            return status("knip", "unchanged", "no changed project inputs; use a full scan for maintenance")
        if not self.isolated:
            return status("knip", "unverified", "Knip requires isolated replay or the candidate runner")
        return knip_compare(root, self.trees, projects, self.tools, cfg, self.full)

    def _maintainability_result(self, cfg):
        report = analyze_revisions(self.root, self.report["base"], self.report["head"], cfg, trees=self.trees)
        rows = [item | {"severity": "advisory", "category": category} for bucket, category in (
            ("blocking_violations", "new_regression"), ("new_regressions", "new_regression"),
            ("advisory_findings", "unclassified"), ("acknowledged_debt", "acknowledged_debt"))
                for item in report[bucket]]
        counts = {key: report["summary"][key] for key in ("new_regressions", "acknowledged_debt", "advisory_findings")}
        counts["new_regressions"] += report["summary"]["blocking_violations"]
        return status("maintainability", "complete", counts=counts, findings=rows[:LIMIT],
                      omitted=sum(counts.values()) - len(rows[:LIMIT]))

    def _python_sensor(self, name):
        root, before, after = self.root, self.trees[0], self.trees[1]
        cfg = self.cfg
        inputs = py_inputs(root, before), py_inputs(root, after)
        applicable = any(inputs) and self.report["profile"] != "compose-service"
        if skipped := self.skip(name, applicable):
            return skipped
        unchanged = inputs[0] == inputs[1] and (name != "vulture" or before.get("pyproject.toml") == after.get("pyproject.toml"))
        if not self.full and unchanged:
            return status(name, "unchanged", "no changed Python inputs; use a full scan for maintenance")
        if name == "vulture":
            blobs = {}
            a, b = [vulture_findings(root, tree, paths, self.tools, blobs) if paths else []
                    for tree, paths in zip(self.trees, inputs, strict=True)]
            return compare_findings(name, a, b, cfg)
        return self._maintainability_result(cfg)

    def static_sensor(self, name):
        if name == "docs":
            return self._docs_sensor()
        if name == "knip":
            return self._knip_sensor()
        return self._python_sensor(name)

    def collect_static(self):
        for name in ("maintainability", "vulture", "knip", "docs"):
            start = monotonic()
            try:
                entry = self.static_sensor(name)
            except ERRORS:
                entry = status(name, "unverified", "check tool provisioning, tracked input and analysis budget")
            self.report["analyzers"][name] = entry | {"seconds": round(monotonic() - start, 3)}


def summarize(report):
    print("Northlift quality (advisory, not a merge verdict): " + ", ".join(
        name + "=" + entry["status"] for name, entry in sorted(report["analyzers"].items())), file=sys.stderr)
    for name, entry in report["analyzers"].items():
        if entry["status"] in {"unverified", "partial"}:
            print(f"  {name}: {entry.get('reason', 'result incomplete')}", file=sys.stderr)
        if name == "coverage" and entry["status"] == "complete":
            print("  coverage: " + json.dumps({k: entry[k] for k in ("suite", "totals", "changed", "baseline")}), file=sys.stderr)
        picks = [row for row in entry.get("findings", []) if row["category"] != "acknowledged_debt"]
        for item in picks[:2]:
            print("  " + json.dumps({k: item[k] for k in (
                "check", "file", "line", "symbol", "detail", "remediation", "category")}, ensure_ascii=True),
                file=sys.stderr)


def write_report(path, data):
    payload = (json.dumps(data, sort_keys=True) + "\n").encode()
    if len(payload) > REPORT_BYTES:
        raise Hold("quality report exceeded its output budget")
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(payload)
            stream.close()
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)
