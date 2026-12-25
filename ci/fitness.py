"""Opt-in fitness checks. Policies and source come from the exact Git tree."""
import configparser
import json
import os
import re
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from common import Hold, Rejected, call, object_keys, safe_path
from doc_checks import get_blob, parse

POLICIES = {"imports": "ci-local/import-linter.ini",
            "compose-policy": "ci-local/compose-policy.json"}
IMPORT_LINTER = "2.9"
IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
MODULE = rf"{IDENT}(?:\.{IDENT})*"
CONTRACT = r"[a-z][a-z0-9_-]{0,63}"
# Only these fields have defined semantics. No plugins or arbitrary commands.
CONTRACT_TYPES = {"forbidden", "layers", "independence", "protected", "acyclic_siblings"}
COMPOSE_RULES = {"no-privileged", "no-host-namespaces", "no-added-capabilities"}
MAX_FINDINGS = 12


class Violation(Rejected):
    """A known, evaluated contract violation."""


def emit(check, policy, status, **location):
    # Structured, bounded, and never a dump of tool stdout or input text.
    print(json.dumps(dict(check=check, policy=policy, status=status, **location), ensure_ascii=True),
          file=sys.stderr)


def policy_blob(root, tree, name):
    raw = get_blob(root, tree, name)
    if len(raw) > 16384:
        raise Hold("fitness policy exceeds the size limit")
    return raw


def source_snapshot(root, tree, scratch):
    count, size = 0, 0
    for name in tree:
        if not name.endswith(".py"):
            continue
        count += 1
        blob = get_blob(root, tree, name)
        size += len(blob)
        if count > 4000 or size > 32 * 1024**2:
            raise Hold("Python fitness input exceeds the supported size")
        dest = scratch / safe_path(name)
        dest.parent.mkdir(exist_ok=True, parents=True)
        dest.write_bytes(blob)
    if not count:
        raise Hold("no tracked Python source for the fitness check")


def import_policy(raw):
    cfg = configparser.ConfigParser(interpolation=None)
    try:
        cfg.read_string(raw.decode())
        settings = cfg["importlinter"]
        if cfg.defaults() or set(settings) - {"root_package", "root_packages", "include_external_packages"}:
            raise Hold("unsupported Import Linter option")
        roots = (settings.get("root_package") or settings.get("root_packages", "")).split()
        if (not 1 <= len(roots) <= 12 or len(set(roots)) != len(roots)
                or not all(re.fullmatch(IDENT, p) for p in roots)
                or ("root_package" in settings and (len(roots) != 1 or "root_packages" in settings))):
            raise Hold("use explicit top-level Import Linter packages")
        ids = []
        for section in cfg.sections():
            if section == "importlinter":
                continue
            name = section.removeprefix("importlinter:contract:")
            rule = cfg[section]
            if (name == section or not re.fullmatch(CONTRACT, name) or rule.get("name") != name
                    or rule.get("type") not in CONTRACT_TYPES):
                raise Hold("use a built-in contract and a matching contract ID and name")
            if "ignore_imports" in rule:
                ignores = rule["ignore_imports"].strip().splitlines()
                if (not ignores or rule.get("unmatched_ignore_imports_alerting") != "error"
                        or not all(re.fullmatch(rf"{MODULE} -> {MODULE}", pair.strip()) for pair in ignores)):
                    raise Hold("debt exceptions must be exact edges with unmatched alerting set to error")
            ids.append(name)
        if not 1 <= len(ids) <= 32:
            raise Hold("declare 1 to 32 import contracts")
        return roots, set(ids)
    except (configparser.Error, UnicodeError, KeyError) as exc:
        raise Hold("invalid import policy") from exc


def check_imports(raw, root, tree, scratch):
    packages, ids = import_policy(raw)
    source_snapshot(root, tree, scratch)
    for package in packages:
        locations = [scratch / path / package / "__init__.py" for path in (".", "src")]
        if sum(p.is_file() for p in locations) != 1:
            raise Hold("each import root must be a tracked regular package at the root or under src/")
    config = scratch / "northlift-imports.ini"
    config.write_bytes(raw)
    # Import the locked tool before exposing snapshot packages; no cwd or user site.
    launcher = ("import importlib.metadata, sys; "
                "assert importlib.metadata.version('import-linter') == sys.argv[1]; "
                "from importlinter.cli import lint_imports_command; "
                "sys.path.insert(0, sys.argv[2]); lint_imports_command(sys.argv[3:])")
    proc = call([str(root / ".venv/bin/python"), "-I", "-c", launcher, IMPORT_LINTER,
                 str(scratch / "src"), "--no-cache", "--config", str(config)],
                cwd=scratch, env=dict(HOME=str(scratch), PATH=os.defpath, NO_COLOR="1", COLUMNS="200"), timeout=90)
    if len(proc.stdout) > 512 * 1024:
        raise Hold("import report exceeded the size limit")
    report = proc.stdout.decode(errors="replace")
    broken = set(re.findall(rf"^({CONTRACT}) BROKEN$", report, re.M))
    kept = set(re.findall(rf"^({CONTRACT}) KEPT$", report, re.M))
    if (broken & kept or broken | kept != ids or proc.returncode != int(bool(broken))
            or f"Contracts: {len(kept)} kept, {len(broken)} broken." not in report):
        raise Hold("locked Import Linter unavailable, or the contracts could not be evaluated")
    if broken:
        for rule in sorted(broken)[:MAX_FINDINGS]:
            emit("imports", POLICIES["imports"], "fail", contract=rule)
        # Only module names and source lines, not arbitrary messages or snippets.
        edges = re.findall(rf"({MODULE}) -> ({MODULE}) \(l\.(\d{{1,7}})\)", report, re.ASCII)
        for origin, target, line in edges[:MAX_FINDINGS]:
            if len(origin) + len(target) <= 240:
                emit("imports", POLICIES["imports"], "fail", source=origin, target=target, line=int(line))
        raise Violation("Python imports violate the configured contracts")


def check_compose(raw, root, tree):
    from compose_checks import INVENTORY, manifest_set

    cfg = json.loads(raw)
    if (not object_keys(cfg, "schema rules") or type(cfg["schema"]) is not int or cfg["schema"] != 1
            or not isinstance(cfg["rules"], list) or not cfg["rules"]
            or any(not isinstance(rule, str) or rule not in COMPOSE_RULES for rule in cfg["rules"])):
        raise Hold("configure one or more supported Compose fitness rules")
    manifests = manifest_set(tree)
    if INVENTORY not in tree or not manifests:
        raise Hold("Compose fitness requires a tracked stack inventory and manifests")
    hits = 0
    for path in sorted(manifests):
        model = parse("yaml", get_blob(root, tree, path))
        for name, service in model["services"].items():
            enabled = {
                "no-privileged": service.get("privileged", False) is not False,
                "no-host-namespaces": any(service.get(k, "") == "host" or "$" in str(service.get(k, ""))
                                          for k in ("network_mode", "pid", "ipc", "uts", "userns_mode", "cgroup")),
                "no-added-capabilities": bool(service.get("cap_add")),
            }
            for rule in sorted(set(cfg["rules"])):
                if enabled[rule]:
                    if hits < MAX_FINDINGS:
                        emit("compose-policy", POLICIES["compose-policy"], "fail",
                             path=path, service=str(name)[:80], rule=rule)
                    hits += 1
    if hits:
        raise Violation("Compose services violate the configured fitness rules")


def required(name, root, tree, base_tree=None):
    policy = POLICIES[name]
    if policy not in tree:
        emit(name, policy, "unverified", reason="policy removed; an ordinary check cannot disable it")
        raise Hold("previously selected fitness policy was removed")
    try:
        raw = policy_blob(root, tree, policy)
        prior = policy_blob(root, base_tree, policy) if base_tree is not None and policy in base_tree else raw
        for version in (raw,) if prior == raw else (prior, raw):
            if name == "compose-policy":
                check_compose(version, root, tree)
            else:
                with TemporaryDirectory(prefix="northlift-imports-") as temporary:
                    check_imports(version, root, tree, Path(temporary))
    except Violation:
        raise
    except (Hold, ValueError, TypeError, KeyError, AttributeError, OSError, Rejected) as exc:
        emit(name, policy, "unverified",
             reason="missing policy, invalid inputs, or unavailable tools; see the fitness prerequisites")
        raise Hold("fitness prerequisites not verified") from exc
