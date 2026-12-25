"""Select verification from reviewed project inputs, never from candidate opt-ins."""
import json
import tomllib

from common import Hold, Rejected, changed, object_keys, policy_path, safe_path, tracked
from doc_checks import SETTINGS, get_blob, parse
from fitness import POLICIES
from sql_checks import has_sql_migrations

PROFILES = {
    "fixture": ("fixture",),
    "template": ("gitleaks", "docs", "contracts"),
    "python-app": ("gitleaks", "docs", "locked-python", "pytest", "ruff", "mypy", "offline-cli"),
    "compose-service": ("gitleaks", "docs", "compose"),
    "source": ("gitleaks", "docs"),
}
OPTIONAL = {"python-app": "imports", "compose-service": "compose-policy"}
OFFLINE_CLI_HOOK = "tests/ci/offline_cli.py"
SETTINGS_PATH = "ci-local/verification.json"
RUNTIME = {"contracts", "locked-python", "pytest", "ruff", "mypy", "offline-cli", "imports", "sql-migrations"}
FULL_REASONS = frozenset({"full-profile", "unclassified-path", "declared-input", "executable-markdown", "unknown-impact"})
RETAINED = "docs-and-secret-checks-required"
IRRELEVANT = "no-runtime-input-changed"
NO_CAPABILITY = "capability-not-configured"
NOT_APPLICABLE_REASONS = frozenset({IRRELEVANT, NO_CAPABILITY})


def declared_prose(root, before):
    config = json.loads(get_blob(root, before, SETTINGS_PATH))
    if (not object_keys(config, "schema prose") or type(config["schema"]) is not int
            or config["schema"] != 1 or not isinstance(config["prose"], list)
            or not 1 <= len(config["prose"]) <= 64):
        raise Hold("unknown verification policy")
    entries = set()
    for path in config["prose"]:
        if not isinstance(path, str) or str(safe_path(path)) != path or not path.lower().endswith((".md", ".markdown")):
            raise Hold("only exact Markdown paths may be declared")
        entries.add(path)
    return entries


def declared_inputs(root, before, profile):
    inputs = set()
    if SETTINGS in before:
        docs = json.loads(get_blob(root, before, SETTINGS))
        for document in docs["documents"]:
            inputs.add(document["path"])
            inputs.update(document["inputs"])
            inputs.update(claim["file"] for claim in document["claims"])
            if document["recovery"] is not None:
                inputs.add(document["recovery"]["receipt"])
    if profile == "python-app" or "pyproject.toml" in before:
        data = tomllib.loads(get_blob(root, before, "pyproject.toml").decode())
        project = data["project"]
        if project.get("dynamic") or {"setup.py", "setup.cfg", "MANIFEST.in"} & before.keys():
            raise Hold("packaging inputs not statically known")
        readme = project.get("readme")
        if isinstance(readme, dict):
            readme = readme.get("file")
        if readme is not None:
            if not isinstance(readme, str) or str(safe_path(readme)) != readme:
                raise Hold("unrecognized README input")
            inputs.add(readme)
        # Backend glob semantics differ (including recursive ** and basename
        # matching). Without a backend resolver we cannot exclude a newly
        # added Markdown file; retain full verification for these projects.
        if project.get("license-files") or any(
                isinstance(config, dict) and "license-files" in config
                for config in data.get("tool", {}).values()):
            raise Hold("license-file glob impact not statically known")
        license_info = project.get("license")
        if isinstance(license_info, dict) and "file" in license_info:
            inputs.add(license_info["file"])
    return inputs


def prose_reason(root, files, before, after, profile):
    if profile not in {"template", "python-app"} or not files or SETTINGS_PATH not in before:
        return "full-profile"
    try:
        allowed = declared_prose(root, before)
        # README is a policy path for review/merge authority; a project may declare
        # it as documentation for *check selection* only, unless a known input.
        if any(path not in allowed or path == "docs/delivery.md"
               or (path != "README.md" and policy_path(path)) for path in files):
            return "unclassified-path"
        if set(files) & declared_inputs(root, before, profile):
            return "declared-input"
        for path in files:
            prior, current = before.get(path), after.get(path)
            if not current or current[:2] != ("100644", "blob") or (prior and prior[:2] != current[:2]):
                return "unknown-impact"
            def executable(tree):
                if path not in tree:
                    return []
                blob = get_blob(root, tree, path)
                if len(blob) > 65536 or b"\x00" in blob:
                    raise Hold("Markdown outside analysis bounds")
                blob.decode("utf-8")
                return parse("markdown-impact", blob)
            if executable(before) != executable(after):
                return "executable-markdown"
    except (Hold, Rejected, OSError, TypeError, KeyError, ValueError, RecursionError):
        return "unknown-impact"
    return None


def _selected_names(profile, union):
    names = list(PROFILES[profile])
    optional = OPTIONAL.get(profile)
    if optional and POLICIES[optional] in union:
        names.insert(names.index("pytest" if optional == "imports" else "compose"), optional)
    if profile in {"python-app", "compose-service"} and has_sql_migrations(union):
        names.append("sql-migrations")
    return names


def selection(root, base, head, profile, *, files=None, trees=None):
    before, after = trees if trees is not None else (tracked(root, base), tracked(root, head))
    files = changed(root, base, head) if files is None else files
    union = before.keys() | after.keys()
    reason = prose_reason(root, files, before, after, profile)
    plan = {name: reason or (IRRELEVANT if name in RUNTIME else RETAINED) for name in _selected_names(profile, union)}
    if profile == "python-app" and OFFLINE_CLI_HOOK not in union:
        plan["offline-cli"] = NO_CAPABILITY
    return plan
