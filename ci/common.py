import hashlib
import json
import re
import subprocess
from pathlib import Path, PurePosixPath

SHA = re.compile(r"[0-9a-f]{40}")
HEX = re.compile(r"[0-9a-f]{64}")
SOURCE = Path(__file__).resolve().parents[1]
POLICY = SOURCE / "ci/policy"
TOOLS = json.loads((POLICY / "tools.json").read_text())
CONSUMER = "ci-local/northlift.json"
CONSUMER_PROFILES = ("python-app", "compose-service", "source")
FFMPEG_CONFIG_ALIASES = frozenset({"require_ffmpeg", "ffmpeg_required", "requires_ffmepg"})
# CI paths owned by the managed bundle. Not a grant to overwrite arbitrary consumer files.
MANAGED_BLOB = re.compile(r"renovate\.json|ci/(?:(?:common|pipeline|report|bootstrap|bundle_contract|doc_checks|compose_checks|delivery_checks|"
                          r"fitness|maintainability|quality|quality_coverage|sql_checks|verification)\.py|profile\.json|policy/"
                          r"(?:[A-Za-z0-9_.-]+|styles/Northlift/[A-Za-z0-9_.-]+|quality-js/package(?:-lock)?\.json))")

POLICY_PREFIXES = ("renovate.json", ".forgejo/", ".gitleaks", ".gitmodules", ".ci-bundle.json", "ci/", "ci-local/",
                   "tests/", "tools/", "adapters/", "scripts/", "paseo.json", "Makefile")
POLICY_NAMES = re.compile(r"(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|pnpm-(?:lock\.yaml|workspace\.yaml)|"
                          r"yarn\.lock|bun\.lockb?|\.npmrc|(?:knip|tsconfig)(?:\..+)?|(?:vite|jest|vitest)\.config\..+|"
                          r"\.coveragerc|(?:coverage|pytest|mypy|\.mypy)\.ini|conftest\.py|tox\.ini|setup\.(?:cfg|py)|"
                          r"(?:\.ruff|ruff|pyproject|uv)\.toml|uv\.lock|requirements[^/]*\.txt|\.python-version)")


def policy_path(path):
    name = PurePosixPath(path).name
    return (path in {"README.md", "docs/authorization.md", "docs/runner.md", "docs/workflows.md",
                     "docs/onboarding.md", "docs/operations.md", "docs/review.md"}
            or name == "AGENTS.md" or path.startswith(POLICY_PREFIXES)
            or bool(POLICY_NAMES.fullmatch(name)))


class Hold(Exception):
    """Required inputs or prerequisites are not verified."""


class Rejected(Exception):
    """A deterministic required check rejected the candidate."""


def object_keys(obj, keys):
    return isinstance(obj, dict) and obj.keys() == set(keys.split())


def parse_json(data, limit=1048576):
    if len(data) > limit:
        raise Hold("JSON is oversized")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        return json.loads(data, object_pairs_hook=unique)
    except RecursionError as exc:
        raise Hold("JSON nesting is excessive") from exc

class _ConsumerConfigObject(dict):
    def __init__(self, pairs):
        self.duplicates = set()
        for key, value in pairs:
            if key in self:
                self.duplicates.add(key)
            self[key] = value


def _invalid_duplicate_keys(duplicates, root):
    return bool(duplicates) and (not root or any(
        key != "requires_ffmpeg" and key not in FFMPEG_CONFIG_ALIASES for key in duplicates))


def _consumer_json_duplicates_valid(config):
    policy_valid = True
    pending = [(config, True)]
    while pending:
        value, root = pending.pop()
        if isinstance(value, _ConsumerConfigObject):
            if _invalid_duplicate_keys(value.duplicates, root):
                raise ValueError("duplicate key")
            policy_valid = policy_valid and not value.duplicates
            pending.extend((child, False) for child in value.values())
        elif isinstance(value, list):
            pending.extend((child, False) for child in value)
    return policy_valid


def parse_consumer_check_json(data, limit=4096):
    if len(data) > limit:
        raise Hold("JSON is oversized")
    try:
        config = json.loads(data, object_pairs_hook=_ConsumerConfigObject)
    except RecursionError as exc:
        raise Hold("JSON nesting is excessive") from exc
    return config, _consumer_json_duplicates_valid(config)


def read_json(path, limit=1048576):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    return parse_json(data, limit)


def call(argv, cwd=None, timeout=180, env=None):
    try:
        return subprocess.run(argv, cwd=cwd, capture_output=True, timeout=timeout, env=env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Hold("command unavailable or timed out") from exc


def git(root, *args):
    result = call(["git", "--no-replace-objects", *args], cwd=root)
    if result.returncode:
        raise Hold("Git comparison unavailable")
    return result.stdout


def text(raw):
    return raw.decode("utf-8", "strict").strip()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def safe_path(name):
    if (not isinstance(name, str) or len(name) > 512 or "\\" in name
            or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        raise Hold("unsafe path")
    path = PurePosixPath(name)
    if (path.is_absolute() or not path.parts or name != path.as_posix()
            or any(p.lower() == ".git" or p == ".." for p in path.parts)):
        raise Hold("unsafe path")
    return Path(*path.parts)


def regular(root, name):
    path = root
    for part in safe_path(name).parts:
        path = path / part
        if path.is_symlink():
            raise Hold("symlink not supported")
    if not path.is_file():
        raise Hold("required file unavailable")
    return path


def source_revision():
    if (Path(text(git(SOURCE, "rev-parse", "--show-toplevel"))).resolve() != SOURCE
            or git(SOURCE, "status", "--porcelain=v1", "--untracked-files=no")):
        raise Hold("external Northlift checkout must be clean")
    return text(git(SOURCE, "rev-parse", "HEAD"))

def valid_consumer_config_fields(config):
    return (type(config.get("schema")) is int and config["schema"] == 1
            and config.get("profile") in CONSUMER_PROFILES
            and isinstance(config.get("source"), str) and SHA.fullmatch(config["source"])
            and type(config.get("requires_ffmpeg", False)) is bool
            and ("runtime" not in config or isinstance(config["runtime"], dict)))

def validate_consumer_config(config):
    allowed = {"schema", "source", "profile", "runtime", "requires_ffmpeg", "observability"}
    if not isinstance(config, dict) or set(config) - allowed or not valid_consumer_config_fields(config):
        raise Hold("invalid external Northlift pin")
    return config

def validate_consumer_source(root, config, source=None):
    if (SOURCE.is_relative_to(root) or root.is_relative_to(SOURCE)
            or (source if source is not None else source_revision()) != config["source"]):
        raise Hold("external Northlift checkout must be clean and match the pin")
    if Path(text(git(root, "rev-parse", "--show-toplevel"))).resolve() != root:
        raise Hold("use the consumer worktree root")


def consumer_config(root, *, source=None):
    """Require the consumer's pin to match the trusted local or replay source."""
    config = validate_consumer_config(read_json(regular(root, CONSUMER), 4096))
    validate_consumer_source(root, config, source)
    return config


def validate_consumer_check_fields(config, policy_valid):
    allowed = {"schema", "source", "profile", "runtime", "requires_ffmpeg", "observability"}
    unknown = set(config) - allowed
    ffmpeg_aliases = unknown & FFMPEG_CONFIG_ALIASES
    if unknown - ffmpeg_aliases:
        raise Hold("invalid external Northlift pin")
    policy_valid = policy_valid and not ffmpeg_aliases
    validated = {key: value for key, value in config.items() if key not in ffmpeg_aliases}
    if "requires_ffmpeg" in validated and type(validated["requires_ffmpeg"]) is not bool:
        validated.pop("requires_ffmpeg")
        policy_valid = False
    return validate_consumer_config(validated), policy_valid


def consumer_config_for_checks(root, *, source):
    """Keep identifiable checks running when only the FFmpeg opt-in is malformed."""
    with regular(root, CONSUMER).open("rb") as stream:
        config, policy_valid = parse_consumer_check_json(stream.read(4097), 4096)
    if not isinstance(config, dict):
        raise Hold("invalid external Northlift pin")
    validated, policy_valid = validate_consumer_check_fields(config, policy_valid)
    validate_consumer_source(root, validated, source)
    return config, policy_valid


def changed(root, base, head):
    # --no-renames emits both paths of a rename, including the deleted input.
    data = git(root, "diff", "--no-ext-diff", "--no-renames", "--name-only", "-z", base, head)
    return [p.decode() for p in data.split(b"\0") if p]


def tracked(root, rev):
    result = {}
    for record in git(root, "ls-tree", "-r", "-z", rev).split(b"\0"):
        if record:
            metadata, name = record.split(b"\t", 1)
            mode, kind, oid = metadata.decode().split()
            result[name.decode()] = (mode, kind, oid)
    return result

def project_requires_ffmpeg(root, base, head, *, trees=None):
    """Read the opt-in from exact base/head config blobs; default to false."""
    before, after = trees if trees is not None else (tracked(root, base), tracked(root, head))
    required = False
    for tree in (before, after):
        entry = tree.get(CONSUMER)
        if entry is None:
            if any(path.startswith(CONSUMER + "/") for path in tree):
                raise Hold("FFmpeg policy path must be a regular consumer config")
            continue
        mode, kind, oid = entry
        if mode not in {"100644", "100755"} or kind != "blob":
            raise Hold("FFmpeg policy must be a regular consumer config")
        if int(text(git(root, "cat-file", "-s", oid))) > 4096:
            raise Hold("consumer config is oversized")
        config = validate_consumer_config(parse_json(git(root, "cat-file", "blob", oid), 4096))
        required = required or config.get("requires_ffmpeg", False)
    return required
