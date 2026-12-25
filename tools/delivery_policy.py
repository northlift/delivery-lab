#!/usr/bin/env python3
"""Policy-based autonomous delivery authorization, risk classification, and binding.

Trusted delivery policies live strictly outside candidate checkouts (mode 0600 or
root-owned). Projects default to ci-only until an owner explicitly approves a
project-level policy. Routine agents cannot modify their delivery permissions,
bypass required checks, redefine protected operations, or weaken verification
criteria.
"""
import argparse
from fnmatch import fnmatchcase
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import time
from urllib.parse import urlsplit

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "ci"))
sys.path.insert(0, str(ROOT_DIR / "tools"))

from common import POLICY_NAMES, SHA, Hold, Rejected, call, changed, git, object_keys, policy_path, read_json, sha256, text, tracked
from delivery_checks import (
    DELIVERY_VERIFY_PATH,
    CHECK_ID_RE,
    SERVICE_RE,
    detect_contract_weakening,
    validate_delivery_contract,
)
from doc_checks import get_blob, parse
from report import REPOSITORY

DELIVERY_MODES = ("ci-only", "auto-deploy", "explicit-promotion", "protected-delivery")
ENV_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}")
POLICY_ID_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{1,63}")
APPROVAL_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{1,63}")
OID_RE = re.compile(r"[0-9a-f]{24}")
IMAGE_DIGEST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}")
CONFIG_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
REVISION_LABEL = "net.northlift.deployed-revision"
REVISION_VALUE = "${NORTHLIFT_DEPLOY_REVISION:?trusted revision missing}"

DEFAULT_OWNER_GATE_PATHS = (
    "renovate.json",
    "uv.toml",
    ".forgejo/",
    "ci/",
    "ci-local/",
    "tests/ci/",
    "tools/",
    "adapters/",
    "scripts/",
    ".ci-bundle.json",
    "paseo.json",
)
DEFAULT_OWNER_GATE_PATTERNS = (
    "*migration*",
    "*migrations/*",
    "*schema*",
    "*.sql",
    "*rbac*",
    "*auth*",
    "*tls*",
    "*cert*",
    "*secret*",
)
COMPOSE_MANIFEST_NAMES = ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml")


def _parse_json_unique(raw_bytes):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result
    return json.loads(raw_bytes, object_pairs_hook=unique)


def read_json_with_sha256(path, limit=65536):
    """Single-read bounded JSON loader returning (parsed_obj, sha256_hex) with no TOCTOU."""
    with Path(path).open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise Hold("JSON file exceeds size limit")
    return _parse_json_unique(raw), sha256(raw)


def trusted_file(path, *, directory=False, secret=False):
    """Require an outside-checkout regular file/dir owned by current user or root, non-writable by group/others."""
    p = Path(path)
    st = p.lstat()
    if st.st_uid not in (os.getuid(), 0):
        raise Hold(f"trusted path has unexpected owner: {p}")
    pst = p.parent.lstat()
    if pst.st_uid not in (os.getuid(), 0):
        raise Hold(f"trusted parent directory has unexpected owner: {p.parent}")
    if (pst.st_mode & 0o022) and not (pst.st_uid == 0 and (pst.st_mode & stat.S_ISVTX)):
        raise Hold(f"trusted parent directory must not be group/world writable: {p.parent}")
    if directory:
        if not stat.S_ISDIR(st.st_mode) or (st.st_mode & 0o077):
            raise Hold(f"trusted directory must be mode 0700: {p}")
    else:
        if not stat.S_ISREG(st.st_mode):
            raise Hold(f"trusted file must be a regular non-symlink file: {p}")
        if st.st_uid != 0 and st.st_uid == os.getuid() and (st.st_mode & 0o077):
            raise Hold(f"user-owned trusted policy must be mode 0600: {p}")
        if st.st_uid == 0 and (st.st_mode & 0o022):
            raise Hold(f"root-owned trusted policy must not be group/world writable: {p}")
        if secret and st.st_uid == 0 and (st.st_mode & 0o007):
            raise Hold(f"root-owned secret file must not be world-accessible: {p}")
    return p


def assert_outside_repo(path, repo):
    resolved_repo = Path(repo).resolve()
    resolved_path = Path(path).resolve()
    if resolved_path == resolved_repo or resolved_path.is_relative_to(resolved_repo):
        raise Hold("trusted policy or approval must reside outside the candidate checkout")


def _check_http_url(url, *, label):
    parsed = urlsplit(str(url))
    if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.username or parsed.password:
        raise Hold(f"{label} must be explicit http(s) URL without embedded credentials")
    return str(url).rstrip("/")


def _validate_auth(auth, *, label):
    if not isinstance(auth, dict) or auth.get("kind") not in ("file", "openbao-kv", "env-file-login"):
        raise Hold(f"unsupported {label} auth kind")
    if auth["kind"] in ("file", "env-file-login"):
        if not object_keys(auth, "kind path") or not isinstance(auth["path"], str) or not Path(auth["path"]).is_absolute():
            raise Hold(f"{label} auth requires an absolute path")
    elif auth["kind"] == "openbao-kv":
        allowed_ob = {"kind", "path", "addr", "key_field", "secret_field", "approle_dir", "token_cache"}
        required_ob = {"kind", "path", "addr", "key_field", "secret_field"}
        if set(auth) - allowed_ob or not required_ob.issubset(auth):
            raise Hold(f"{label} openbao-kv auth requires path, addr, key_field, secret_field")
        for fld in ("path", "key_field", "secret_field"):
            if not isinstance(auth[fld], str) or not auth[fld].strip():
                raise Hold(f"{label} openbao-kv.{fld} must be a non-empty string")
        for opt_path in ("approle_dir", "token_cache"):
            if opt_path in auth and (not isinstance(auth[opt_path], str) or not Path(auth[opt_path]).is_absolute()):
                raise Hold(f"{label} openbao-kv.{opt_path} must be an absolute path")
        _check_http_url(auth["addr"], label=f"{label}.addr")


def _validate_komodo_section(komodo):
    if not isinstance(komodo, dict):
        raise Hold("deploying policy requires komodo target configuration")
    k_allowed = {
        "url", "auth", "stack_id", "server_id", "project", "manifest",
        "allowed_services", "allowed_image_prefixes", "require_digest_pin",
        "require_revision_label", "webhook_must_be_disabled",
    }
    k_required = {"url", "auth", "stack_id", "server_id", "project", "allowed_services"}
    if set(komodo) - k_allowed or not k_required.issubset(komodo):
        raise Hold("invalid komodo target configuration")
    _check_http_url(komodo["url"], label="komodo.url")
    _validate_auth(komodo["auth"], label="komodo.auth")
    if not isinstance(komodo["stack_id"], str) or not OID_RE.fullmatch(komodo["stack_id"]):
        raise Hold("invalid komodo.stack_id")
    if not isinstance(komodo["server_id"], str) or not OID_RE.fullmatch(komodo["server_id"]):
        raise Hold("invalid komodo.server_id")
    if not isinstance(komodo["project"], str) or not SERVICE_RE.fullmatch(komodo["project"]):
        raise Hold("invalid komodo.project")
    if "manifest" in komodo and (not isinstance(komodo["manifest"], str) or komodo["manifest"] not in COMPOSE_MANIFEST_NAMES):
        raise Hold("invalid komodo.manifest")
    svcs = komodo["allowed_services"]
    if not isinstance(svcs, list) or not svcs or any(not isinstance(s, str) or not SERVICE_RE.fullmatch(s) for s in svcs):
        raise Hold("komodo.allowed_services must be a non-empty list of service names")
    if "allowed_image_prefixes" in komodo:
        prefs = komodo["allowed_image_prefixes"]
        if not isinstance(prefs, list) or not prefs or any(not isinstance(p, str) or not p.strip() or p.startswith("/") for p in prefs):
            raise Hold("invalid allowed_image_prefixes")
    for bkey in ("require_digest_pin", "require_revision_label", "webhook_must_be_disabled"):
        if bkey in komodo and type(komodo[bkey]) is not bool:
            raise Hold(f"komodo.{bkey} must be boolean")


def _validate_verification_section(verif):
    if not isinstance(verif, dict):
        raise Hold("deploying policy requires verification configuration")
    v_allowed = {
        "contract_path", "base_url", "required_check_ids", "settle_seconds",
        "max_restarts", "http_timeout_seconds", "ops_broker",
    }
    if set(verif) - v_allowed or not {"base_url", "required_check_ids"}.issubset(verif):
        raise Hold("invalid verification configuration")
    if "contract_path" in verif and (not isinstance(verif["contract_path"], str) or not verif["contract_path"].startswith("ci-local/")):
        raise Hold("verification.contract_path must live under ci-local/")
    _check_http_url(verif["base_url"], label="verification.base_url")
    req_ids = verif["required_check_ids"]
    if not isinstance(req_ids, list) or not req_ids or any(not isinstance(x, str) or not CHECK_ID_RE.fullmatch(x) for x in req_ids):
        raise Hold("verification.required_check_ids must be a non-empty list")
    if "settle_seconds" in verif and (type(verif["settle_seconds"]) not in (int, float) or not 0 <= verif["settle_seconds"] <= 60):
        raise Hold("invalid settle_seconds")
    if "max_restarts" in verif and (type(verif["max_restarts"]) is not int or not 0 <= verif["max_restarts"] <= 10):
        raise Hold("invalid max_restarts")
    if "http_timeout_seconds" in verif and (type(verif["http_timeout_seconds"]) not in (int, float) or not 0.5 <= verif["http_timeout_seconds"] <= 30):
        raise Hold("invalid http_timeout_seconds")
    if "ops_broker" in verif and verif["ops_broker"] is not None:
        ob = verif["ops_broker"]
        ob_allowed = {
            "url", "token_file", "service", "max_error_rate", "max_p95_seconds",
            "fail_on_log_errors", "window_seconds", "verify_traces",
        }
        if not isinstance(ob, dict) or set(ob) - ob_allowed or not {"url", "token_file"}.issubset(ob):
            raise Hold("invalid verification.ops_broker config")
        _check_http_url(ob["url"], label="verification.ops_broker.url")
        if not isinstance(ob["token_file"], str) or not Path(ob["token_file"]).is_absolute():
            raise Hold("verification.ops_broker.token_file must be an absolute path")
        if "service" in ob and (not isinstance(ob["service"], str) or not SERVICE_RE.fullmatch(ob["service"])):
            raise Hold("invalid verification.ops_broker.service")
        if "max_error_rate" in ob and (type(ob["max_error_rate"]) not in (int, float) or not 0.0 <= ob["max_error_rate"] <= 1.0):
            raise Hold("invalid verification.ops_broker.max_error_rate")
        if "max_p95_seconds" in ob and (type(ob["max_p95_seconds"]) not in (int, float) or not 0.01 <= ob["max_p95_seconds"] <= 60.0):
            raise Hold("invalid verification.ops_broker.max_p95_seconds")
        if "fail_on_log_errors" in ob and type(ob["fail_on_log_errors"]) is not bool:
            raise Hold("invalid verification.ops_broker.fail_on_log_errors")
        if "verify_traces" in ob and type(ob["verify_traces"]) is not bool:
            raise Hold("invalid verification.ops_broker.verify_traces")
        if "window_seconds" in ob and (type(ob["window_seconds"]) is not int or not 10 <= ob["window_seconds"] <= 3600):
            raise Hold("invalid verification.ops_broker.window_seconds")


def _validate_optional_sections(policy):
    rb = policy.get("rollback")
    if rb is not None:
        rb_allowed = {"enabled", "max_auto_rollbacks", "max_repair_attempts", "require_verified_lkg", "allow_stateful_rollback"}
        if not isinstance(rb, dict) or set(rb) - rb_allowed or type(rb.get("enabled")) is not bool:
            raise Hold("invalid rollback policy")
        if "max_auto_rollbacks" in rb and (type(rb["max_auto_rollbacks"]) is not int or not 0 <= rb["max_auto_rollbacks"] <= 10):
            raise Hold("invalid max_auto_rollbacks")
        if "max_repair_attempts" in rb and (type(rb["max_repair_attempts"]) is not int or not 0 <= rb["max_repair_attempts"] <= 5):
            raise Hold("invalid max_repair_attempts")
        for bkey in ("require_verified_lkg", "allow_stateful_rollback"):
            if bkey in rb and type(rb[bkey]) is not bool:
                raise Hold(f"rollback.{bkey} must be boolean")

    gates = policy.get("gates")
    if gates is not None:
        g_allowed = {
            "owner_gate_paths", "owner_gate_patterns", "forbid_privileged",
            "forbid_host_network", "forbid_docker_socket", "allowed_host_binds",
            "allow_build_directives",
        }
        if not isinstance(gates, dict) or set(gates) - g_allowed:
            raise Hold("invalid gates section")
        for lkey in ("owner_gate_paths", "owner_gate_patterns", "allowed_host_binds"):
            if lkey in gates and (not isinstance(gates[lkey], list) or any(not isinstance(x, str) or not x for x in gates[lkey])):
                raise Hold(f"gates.{lkey} must be a list of non-empty strings")
        for bkey in ("forbid_privileged", "forbid_host_network", "forbid_docker_socket", "allow_build_directives"):
            if bkey in gates and type(gates[bkey]) is not bool:
                raise Hold(f"gates.{bkey} must be boolean")

    fb = policy.get("feedback")
    if fb is not None:
        fb_allowed = {"enabled", "paseo_state_dir"}
        if not isinstance(fb, dict) or set(fb) - fb_allowed or type(fb.get("enabled")) is not bool:
            raise Hold("invalid feedback section")
        if fb["enabled"] and (not isinstance(fb.get("paseo_state_dir"), str) or not Path(fb["paseo_state_dir"]).is_absolute()):
            raise Hold("feedback.paseo_state_dir must be an absolute path when feedback is enabled")


REPOSITORY_PATH = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
IMAGE_REPO = re.compile(rf"[a-z0-9][a-z0-9.-]*(?::[0-9]{{1,5}})?(?:/{REPOSITORY_PATH})+")


def validate_handoff(policy):
    cfg = policy["image_handoff"]
    keys = {"schema", "workflow", "artifact", "source_url", "signing_public_key_file",
            "registry_auth_file", "max_receipt_age_seconds", "services"}
    if isinstance(cfg, dict) and "publisher" in cfg:
        keys.add("publisher")
        pub = cfg["publisher"]
        if (not isinstance(pub, dict) or set(pub) != {"repo", "id", "revision"}
                or pub["repo"] != "northlift/ci-publisher" or pub["repo"] == policy["repo"]
                or type(pub["id"]) is not int or pub["id"] <= 0
                or not isinstance(pub["revision"], str) or not SHA.fullmatch(pub["revision"])):
            raise Hold("invalid operator publisher pin")
    if (not isinstance(cfg, dict) or set(cfg) != keys or type(cfg["schema"]) is not int
            or cfg["schema"] != 1 or policy["branch"] != "main" or policy["mode"] == "ci-only"
            or cfg["artifact"] != "northlift-image-receipt-v1"
            or not re.fullmatch(r"\.forgejo/workflows/[\w.-]+\.ya?ml", str(cfg["workflow"]))
            or type(cfg["max_receipt_age_seconds"]) is not int or cfg["max_receipt_age_seconds"] <= 0
            or not isinstance(cfg["services"], dict) or not cfg["services"]
            or not re.fullmatch(r"https?://[\w.:-]+/" + re.escape(policy["repo"]), str(cfg["source_url"]))):
        raise Hold("invalid image_handoff policy")
    for key in ("signing_public_key_file", "registry_auth_file"):
        if not isinstance(cfg[key], str) or not Path(cfg[key]).is_absolute():
            raise Hold("image handoff requires absolute trusted paths")
    komodo = policy.get("komodo")
    if not isinstance(komodo, dict) or not all(komodo.get(k, True) is True for k in (
            "require_digest_pin", "require_revision_label", "webhook_must_be_disabled")):
        raise Hold("cannot weaken managed image protections")
    used = set()
    for name, binding in cfg["services"].items():
        if (not isinstance(binding, dict) or set(binding) != {"repository", "variable"}
                or not IMAGE_REPO.fullmatch(str(binding["repository"]))
                or not re.fullmatch(r"[A-Z][A-Z0-9_]*_IMAGE_DIGEST", str(binding["variable"]))
                or binding["variable"] in used or name not in (komodo.get("allowed_services") or [])):
            raise Hold("invalid managed image service binding")
        used.add(binding["variable"])


def image_variables(policy, images):
    result = {}
    for name, binding in policy.get("image_handoff", {}).get("services", {}).items():
        image = (images or {}).get(name)
        if (not isinstance(image, str) or not IMAGE_DIGEST_RE.fullmatch(image)
                or image.split("@")[0] != binding["repository"] or len(image) > 256):
            raise Hold("missing or invalid managed immutable image")
        result[binding["variable"]] = image
    return result


FREEZE = Path("/var/lib/northlift-delivery/autonomy.paused")
FLEET = Path("/etc/northlift-delivery/gitops.json")


def autonomy(policy, action):
    """None means eligible, never a substitute for normal authorization."""
    try:
        try:
            FREEZE.lstat()
            return "autonomy-paused"
        except FileNotFoundError:
            pass
        tier = policy.get("autonomy_tier", "tier2")
        try:
            FLEET.lstat()
        except FileNotFoundError:
            if any((FLEET.parent.exists(), Path("/opt/northlift-delivery") in Path(__file__).parents)):
                return "autonomy-paused"
        else:
            fleet = read_json(trusted_file(FLEET), 65536)
            if fleet.get("autonomy_paused") is not False:
                return "autonomy-paused"
            repo = policy["repo"]
            if repo in fleet["decommissioned"]:
                return "decommissioned"
            tier = fleet["tiers"].get(repo, tier)
        if tier == "tier1" or (tier == "tier2" and action in ("repair", "rollback")):
            return None
        return "owner-gate-required"
    except (OSError, ValueError, Hold, KeyError, TypeError, AttributeError):
        return "autonomy-paused"


def validate_delivery_policy(policy, *, now=None):
    """Validate an owner-approved trusted delivery policy."""
    allowed = {
        "autonomy_tier",
        "schema", "policy_id", "approved_by", "approved_at", "expires_at",
        "repo", "branch", "environment", "mode", "required_contexts",
        "komodo", "verification", "rollback", "gates", "feedback", "image_handoff",
    }
    required = {
        "schema", "policy_id", "approved_by", "approved_at",
        "repo", "branch", "environment", "mode",
    }
    if not isinstance(policy, dict) or set(policy) - allowed or not required.issubset(policy):
        raise Hold("invalid delivery policy schema")
    if type(policy["schema"]) is not int or policy["schema"] != 1:
        raise Hold("delivery policy requires schema=1")
    if not isinstance(policy["policy_id"], str) or not POLICY_ID_RE.fullmatch(policy["policy_id"]):
        raise Hold("invalid policy_id")
    if not isinstance(policy["approved_by"], str) or not 1 <= len(policy["approved_by"]) <= 64:
        raise Hold("invalid approved_by")
    if type(policy["approved_at"]) is not int or policy["approved_at"] <= 0:
        raise Hold("invalid approved_at")
    now_ts = int(time.time()) if now is None else int(now)
    if "expires_at" in policy and policy["expires_at"] is not None:
        if type(policy["expires_at"]) is not int or policy["expires_at"] <= policy["approved_at"]:
            raise Hold("invalid expires_at")
        if now_ts >= policy["expires_at"]:
            raise Hold("delivery policy has expired")
    if not isinstance(policy["repo"], str) or not REPOSITORY.fullmatch(policy["repo"]):
        raise Hold("invalid repo slug in delivery policy")
    if not isinstance(policy["branch"], str) or not re.fullmatch(r"[A-Za-z0-9._/-]{1,80}", policy["branch"]):
        raise Hold("invalid branch in delivery policy")
    if not isinstance(policy["environment"], str) or not ENV_RE.fullmatch(policy["environment"]):
        raise Hold("invalid environment name in delivery policy")
    if policy["mode"] not in DELIVERY_MODES:
        raise Hold("unsupported delivery mode")

    if "image_handoff" in policy:
        validate_handoff(policy)
    if policy["mode"] == "ci-only":
        return policy

    contexts = policy.get("required_contexts")
    if (not isinstance(contexts, list) or not contexts
            or any(not isinstance(c, str) or not c.strip() for c in contexts)):
        raise Hold("deploying policy must declare at least one required CI context")
    _validate_komodo_section(policy.get("komodo"))
    _validate_verification_section(policy.get("verification"))
    if policy.get("autonomy_tier", "tier2") not in ("tier1", "tier2", "tier3"):
        raise Hold("invalid autonomy tier")
    _validate_optional_sections(policy)
    return policy


def load_delivery_policy(policy_path_arg, *, repo=None, now=None):
    """Load and validate an owner-approved delivery policy from outside the checkout (single read)."""
    path = trusted_file(policy_path_arg)
    if repo is not None:
        assert_outside_repo(path, repo)
    policy, digest = read_json_with_sha256(path, limit=65536)
    validate_delivery_policy(policy, now=now)
    if repo is not None and "image_handoff" in policy:
        for field in ("signing_public_key_file", "registry_auth_file"):
            assert_outside_repo(policy["image_handoff"][field], repo)
    return policy, digest


def _find_compose_manifest(tree, policy):
    explicit = (policy.get("komodo") or {}).get("manifest")
    if explicit:
        if explicit not in tree:
            raise Hold(f"declared compose manifest missing at revision: {explicit}")
        return explicit
    for name in COMPOSE_MANIFEST_NAMES:
        if name in tree:
            return name
    raise Hold("no top-level Compose manifest found at candidate revision")


def _image_matches_prefix(img, prefix):
    if prefix.endswith("/"):
        return img.startswith(prefix)
    return img == prefix or img.startswith(prefix + "/") or img.startswith(prefix + "@")


def _check_service_security(svc_name, svc, *, forbid_priv, forbid_host_net, forbid_sock, allowed_binds, violations):
    if forbid_priv and "privileged" in svc and svc["privileged"] is not False:
        violations.append(f"service {svc_name} sets privileged")
    for ns_field in ("network_mode", "pid", "ipc", "uts", "userns_mode", "cgroup"):
        val = svc.get(ns_field)
        if val is None:
            continue
        sval = str(val).strip()
        if (ns_field == "network_mode" and forbid_host_net and (sval == "host" or sval.startswith(("container:", "service:")) or "$" in sval)):
            violations.append(f"service {svc_name} uses restricted network_mode: {sval}")
        elif ns_field != "network_mode" and (sval == "host" or sval.startswith(("container:", "service:")) or "$" in sval):
            violations.append(f"service {svc_name} uses restricted {ns_field} namespace: {sval}")
    if svc.get("cap_add"):
        violations.append(f"service {svc_name} adds Linux capabilities")
    if svc.get("devices"):
        violations.append(f"service {svc_name} maps host devices")
    if svc.get("device_cgroup_rules"):
        violations.append(f"service {svc_name} declares device_cgroup_rules")
    if svc.get("volumes_from"):
        violations.append(f"service {svc_name} uses uninspected volumes_from")
    if svc.get("env_file"):
        violations.append(f"service {svc_name} loads external env_file")
    for sopt in svc.get("security_opt") or []:
        sopt_s = str(sopt).lower()
        if "unconfined" in sopt_s or "$" in sopt_s:
            violations.append(f"service {svc_name} disables security confinement: {sopt}")
    if "extends" in svc:
        violations.append(f"service {svc_name} uses uninspected extends directive")
    for vol in svc.get("volumes") or []:
        if isinstance(vol, dict):
            src = str(vol.get("source") or "")
            tgt = str(vol.get("target") or "")
            vtype = str(vol.get("type") or "")
            if vtype == "bind" and src not in allowed_binds:
                violations.append(f"service {svc_name} mounts unapproved bind volume: {src}")
        elif isinstance(vol, str):
            parts = vol.split(":")
            src = parts[0] if len(parts) >= 2 else ""
            tgt = parts[1] if len(parts) >= 2 else vol
        else:
            violations.append(f"service {svc_name} has invalid volume entry")
            continue
        if forbid_sock and ("docker.sock" in src or "docker.sock" in tgt):
            violations.append(f"service {svc_name} mounts Docker socket")
        if "$" in src:
            violations.append(f"service {svc_name} uses interpolated volume source: {src}")
        elif (src.startswith(("/", ".", "~")) or "/" in src) and src not in allowed_binds:
            violations.append(f"service {svc_name} mounts unapproved host path: {src}")


def extract_compose_identity(repo, revision, policy, *, verified_images=None):
    """Extract services, pinned images, volumes, and security posture from exact revision."""
    tree = tracked(repo, revision)
    manifest = _find_compose_manifest(tree, policy)
    raw_manifest = get_blob(repo, tree, manifest)
    model = parse("yaml", raw_manifest)
    if not isinstance(model, dict) or not isinstance(model.get("services"), dict) or not model["services"]:
        raise Hold("invalid Compose manifest at candidate revision")

    komodo = policy["komodo"]
    gates = policy.get("gates") or {}
    allowed_services = set(komodo["allowed_services"])
    require_digest = komodo.get("require_digest_pin", True)
    require_rev_label = komodo.get("require_revision_label", True)
    allowed_prefixes = tuple(komodo.get("allowed_image_prefixes") or ())
    forbid_priv = gates.get("forbid_privileged", True)
    forbid_host_net = gates.get("forbid_host_network", True)
    forbid_sock = gates.get("forbid_docker_socket", True)
    allowed_binds = set(gates.get("allowed_host_binds") or ())
    allow_build = gates.get("allow_build_directives", False)

    violations = []
    if "include" in model:
        violations.append("Compose manifest uses uninspected top-level include directive")

    images = {}
    actual_services = set(model["services"])
    if not actual_services.issubset(allowed_services):
        violations.append("unexpected services outside policy allowlist: " + ",".join(sorted(actual_services - allowed_services)))

    managed = policy.get("image_handoff", {}).get("services", {})
    variables = image_variables(policy, verified_images)
    if not set(managed) <= actual_services:
        raise Hold("missing managed Compose service")
    for svc_name, svc in model["services"].items():
        if not isinstance(svc, dict):
            violations.append(f"invalid service definition: {svc_name}")
            continue
        if "build" in svc and not allow_build:
            violations.append(f"service {svc_name} uses unapproved build directive")
        img = svc.get("image")
        if svc_name in managed:
            var = managed[svc_name]["variable"]
            if img != "${" + var + ":?trusted image digest missing}" or "build" in svc:
                raise Hold("managed image requires exact trusted placeholder without build")
            img = variables[var]
        elif managed and (not isinstance(img, str) or not IMAGE_REPO.fullmatch(img.split("@")[0])):
            raise Hold("expected tag-free repository")
        if not isinstance(img, str) or not img.strip():
            violations.append(f"service {svc_name} missing image")
        else:
            if require_digest and not IMAGE_DIGEST_RE.fullmatch(img):
                violations.append(f"service {svc_name} image must be pinned by immutable @sha256 digest")
            if allowed_prefixes and not any(_image_matches_prefix(img, p) for p in allowed_prefixes):
                violations.append(f"service {svc_name} image outside allowed_image_prefixes")
            images[svc_name] = img

        if require_rev_label:
            labels = svc.get("labels") or {}
            if isinstance(labels, list):
                parsed_labels = {}
                for row in labels:
                    if isinstance(row, str) and "=" in row:
                        k, v = row.split("=", 1)
                        parsed_labels[k] = v
                labels = parsed_labels
            if not isinstance(labels, dict) or labels.get(REVISION_LABEL) != REVISION_VALUE:
                violations.append(f"service {svc_name} missing trusted revision interpolation label")

        _check_service_security(
            svc_name, svc,
            forbid_priv=forbid_priv, forbid_host_net=forbid_host_net,
            forbid_sock=forbid_sock, allowed_binds=allowed_binds,
            violations=violations,
        )

    top_vols = model.get("volumes")
    volumes = set()
    if isinstance(top_vols, dict):
        volumes = set(top_vols.keys())
        for vname, vcfg in top_vols.items():
            if isinstance(vcfg, dict):
                if vcfg.get("external"):
                    violations.append(f"top-level volume {vname} references external host volume")
                if isinstance(vcfg.get("driver_opts"), dict):
                    dopts = vcfg["driver_opts"]
                    if dopts.get("device") or dopts.get("type") == "none" or "bind" in str(dopts.get("o") or ""):
                        violations.append(f"top-level volume {vname} declares host bind driver_opts")

    for section_name in ("secrets", "configs"):
        sec_map = model.get(section_name)
        if isinstance(sec_map, dict):
            for item_name, item_cfg in sec_map.items():
                if isinstance(item_cfg, dict) and (item_cfg.get("file") or item_cfg.get("external")):
                    violations.append(f"top-level {section_name}.{item_name} mounts host file or external resource")

    return {
        "manifest": manifest,
        "compose_sha256": sha256(raw_manifest),
        "services": sorted(actual_services),
        "images": images,
        "volumes": sorted(volumes),
        "violations": violations,
    }


def load_contract_at_revision(repo, revision, contract_path=DELIVERY_VERIFY_PATH, *, baseline=False):
    tree = tracked(repo, revision)
    if contract_path not in tree:
        return None
    raw = get_blob(repo, tree, contract_path)
    if len(raw) > 65536:
        raise Hold("delivery verification contract oversized")
    try:
        contract = _parse_json_unique(raw)
        validate_delivery_contract(contract, baseline=baseline)
    except (ValueError, Rejected) as exc:
        raise Hold(f"invalid delivery verification contract at {revision[:12]}: {exc}") from exc
    return contract


def _head_on_policy_branch(repo, head, branch):
    """Return True iff `head` is reachable on `refs/heads/<branch>` or `refs/remotes/origin/<branch>`."""
    for ref in (f"refs/heads/{branch}", f"refs/remotes/origin/{branch}"):
        exists = call(["git", "--no-replace-objects", "rev-parse", "--verify", "--quiet", ref], cwd=repo)
        if exists.returncode == 0:
            anc = call(["git", "--no-replace-objects", "merge-base", "--is-ancestor", head, ref], cwd=repo)
            return anc.returncode == 0
    return False


def _verify_approval_receipt(approval, policy, policy_sha256, head, images, *, require_owner_review, used_approval_ids=(), now_ts=None):
    if not isinstance(approval, dict):
        return ["missing bound approval receipt"]
    req_keys = {"schema", "id", "policy_id", "policy_sha256", "repo", "environment", "stack_id", "revision", "images"}
    if require_owner_review:
        req_keys |= {"approved_by", "review"}
    errs = []
    if not req_keys.issubset(approval):
        return ["incomplete approval receipt fields"]
    if approval["schema"] != 1:
        errs.append("invalid approval schema")
    aid = approval.get("id")
    if not isinstance(aid, str) or not APPROVAL_ID_RE.fullmatch(aid):
        errs.append("invalid approval id")
    elif aid in used_approval_ids:
        errs.append(f"approval receipt id already consumed (replay denied): {aid}")
    now_v = int(time.time()) if now_ts is None else int(now_ts)
    if "expires_at" in approval and approval["expires_at"] is not None:
        if type(approval["expires_at"]) is not int or now_v >= approval["expires_at"]:
            errs.append("approval receipt has expired")
    if approval["policy_id"] != policy["policy_id"] or approval["policy_sha256"] != policy_sha256:
        errs.append("approval not bound to current delivery policy")
    if approval["repo"] != policy["repo"] or approval["environment"] != policy["environment"]:
        errs.append("approval target repo/environment mismatch")
    if approval["stack_id"] != policy["komodo"]["stack_id"]:
        errs.append("approval stack_id mismatch")
    if approval["revision"] != head:
        errs.append("approval revision mismatch")
    if approval["images"] != images:
        errs.append("approval image digests do not match candidate Compose manifest")
    if require_owner_review:
        if approval.get("approved_by") != policy["approved_by"]:
            errs.append("owner approval must be issued by policy owner")
        if approval.get("review") != "independent-approved":
            errs.append("owner gate requires review=independent-approved")
    return errs


def _is_delivery_control_path(rel, gate_prefixes):
    if any(rel == p or (p.endswith("/") and rel.startswith(p)) for p in gate_prefixes):
        return True
    if rel.startswith("tests/") and not rel.startswith("tests/ci/"):
        name = PurePosixPath(rel).name
        return name == "AGENTS.md" or bool(POLICY_NAMES.fullmatch(name))
    return policy_path(rel)


DEPENDENCY_PATHS = frozenset((
    "Dockerfile", "pyproject.toml", "uv.lock", "package.json", "package-lock.json",
    "pnpm-lock.yaml", "yarn.lock", "go.mod", "go.sum", "Cargo.toml", "Cargo.lock",
))


def _integration_paths(repo, base, head):
    # Include reverted changes. Do not silently truncate incomplete ancestry.
    paths = set()
    sha = head
    for _ in range(100):
        if sha == base:
            return paths
        parent = git(repo, "rev-parse", "--verify", sha + "^1").decode().strip()
        paths.update(changed(repo, parent, sha))
        sha = parent
    if sha != base:
        raise Hold("integration history exceeds authorization bound")
    return paths


def _owner_chain(repo, policy, base, head, lookup, *, dependency=False):
    """Require positive evidence for each first-parent integration."""
    try:
        fleet = read_json(trusted_file(FLEET), 65536)
        owners = fleet.get("owner_logins")
        if not isinstance(owners, list) or not owners or fleet["autonomy_paused"] is not False:
            return []
        if fleet["tiers"][policy["repo"]] not in ("tier1", "tier2"):
            return []
        if "renovate-bot" in owners:
            return []
        if dependency:
            if (fleet.get("renovate_logins") != ["renovate-bot"]
                    or fleet["tiers"][policy["repo"]] != "tier1"
                    or policy["repo"].lower().split("/")[-1] in {
                        "operator-config", "docker-stacks", "ci-publisher", "ci-cd-template", "renovate-config"}
                    or autonomy(policy, "deploy")):
                return []
            owners = fleet["renovate_logins"]
        evidence = []
        sha = head
        while sha != base:
            if len(evidence) >= 100:
                return []
            pr = lookup(sha)
            login = pr["merged_by"]["login"]
            if (pr["merged"] is not True or pr["merge_commit_sha"] != sha
                    or pr["base"]["ref"] != "main" or type(pr["number"]) is not int
                    or not isinstance(login, str) or not login or login not in owners):
                return []
            evidence.append({"number": pr["number"], "merged_by": login, "sha": sha})
            sha = git(repo, "rev-parse", "--verify", sha + "^1").decode().strip()
        return evidence
    except Exception:
        # Missing history, malformed responses and API failures cannot grant access.
        return []


def evaluate_delivery_authorization(
    repo,
    policy,
    policy_sha256,
    *,
    base,
    head,
    ci_evidence=None,
    approval=None,
    lookup_pr=None,
    used_approval_ids=(),
    verified_images=None,
    baseline_images=None,
    now=None,
):
    """Evaluate whether exact revision `head` is authorized under `policy`."""
    if not SHA.fullmatch(str(head)):
        raise Hold("exact 40-char head revision required")
    if base is not None and not SHA.fullmatch(str(base)):
        raise Hold("exact 40-char base revision required")
    if base is not None:
        if base == head:
            return {
                "authorized": False,
                "decision": "denied",
                "mode": policy["mode"],
                "policy_id": policy["policy_id"],
                "policy_sha256": policy_sha256,
                "revision": head,
                "reasons": ["base and head revisions must differ"],
            }
        git(repo, "merge-base", "--is-ancestor", base, head)

    mode = policy["mode"]
    if mode == "ci-only":
        return {
            "authorized": False,
            "decision": "denied",
            "mode": mode,
            "reasons": ["project delivery policy is ci-only"],
        }

    reasons = []
    reason = autonomy(policy, "deploy")
    if reason == "autonomy-paused" and approval is None:
        return {"authorized": False, "decision": reason, "reasons": [reason], "revision": head}
    owner_prs = []
    dependency_prs = []
    owner_gate_reasons = [reason] if reason else []

    if not _head_on_policy_branch(repo, head, policy["branch"]):
        reasons.append(f"candidate revision is not reachable on policy branch '{policy['branch']}'")

    # 1. Verify native CI evidence for ALL required contexts bound to exact (repo, branch, head, tree).
    head_tree = text(git(repo, "rev-parse", f"{head}^{{tree}}"))
    required_contexts = list(policy["required_contexts"])
    if not isinstance(ci_evidence, dict):
        reasons.append("missing native CI evidence")
    else:
        if ci_evidence.get("repo") != policy["repo"]:
            reasons.append("CI evidence repository mismatch")
        if ci_evidence.get("branch") != policy["branch"]:
            reasons.append("CI evidence branch mismatch")
        if ci_evidence.get("revision") != head:
            reasons.append("CI evidence revision mismatch")
        if ci_evidence.get("tree") != head_tree:
            reasons.append("CI evidence Git tree mismatch")
        passed_contexts = ci_evidence.get("contexts")
        if not isinstance(passed_contexts, dict):
            reasons.append("CI evidence missing contexts map")
        else:
            for ctx in required_contexts:
                entry = passed_contexts.get(ctx)
                if not isinstance(entry, dict) or entry.get("result") != "success" or type(entry.get("run_id")) is not int or entry["run_id"] < 1:
                    reasons.append(f"required native CI context not passed: {ctx}")

    # 2. Validate Compose identity & security posture at head.
    compose_info = extract_compose_identity(repo, head, policy, verified_images=verified_images)
    if compose_info["violations"]:
        owner_gate_reasons.extend(compose_info["violations"])

    # 3. Load and validate delivery verification contract + anti-weakening floor.
    contract_path = policy["verification"].get("contract_path", DELIVERY_VERIFY_PATH)
    req_check_ids = tuple(policy["verification"]["required_check_ids"])
    head_contract = load_contract_at_revision(repo, head, contract_path)
    base_contract = load_contract_at_revision(repo, base, contract_path, baseline=True) if base else None
    if head_contract is None:
        reasons.append(f"missing verification contract: {contract_path}")
    else:
        weakening = detect_contract_weakening(
            base_contract, head_contract, required_check_ids=req_check_ids,
            default_timeout=policy["verification"].get("http_timeout_seconds", 10.0),
        )
        for reason in weakening:
            if reason.startswith("baseline persistence "):
                owner_gate_reasons.append(reason)
            else:
                reasons.append(reason)
        pers = head_contract["persistence"]
        if pers["mode"] == "stateful-migration" or pers["rollback_safe"] is False:
            owner_gate_reasons.append("irreversible or stateful schema migration declared")
        if base_contract is not None:
            if pers["schema_version"] != base_contract["persistence"]["schema_version"] and not pers["rollback_safe"]:
                owner_gate_reasons.append("incompatible schema_version change requires owner gate")

    # 4. Inspect Git diff for policy/security/destructive triggers; bootstrap (base=None) requires owner gate.
    if base is None:
        owner_gate_reasons.append("bootstrap deployment without prior base revision requires owner gate")
        changed_files = []
    else:
        changed_files = changed(repo, base, head)
    gates = policy.get("gates") or {}
    eligible = not owner_gate_reasons or owner_gate_reasons == ["owner-gate-required"]
    gate_prefixes = tuple(DEFAULT_OWNER_GATE_PATHS) + tuple(gates.get("owner_gate_paths") or ())
    gate_patterns = tuple(DEFAULT_OWNER_GATE_PATTERNS) + tuple(gates.get("owner_gate_patterns") or ())

    history = set(changed_files)
    if base and mode == "auto-deploy" and approval is None:
        try:
            history = _integration_paths(repo, base, head)
        except Exception:
            eligible = False
            owner_gate_reasons.append("unverified integration history")
    for rel in sorted(history):
        if PurePosixPath(rel).name in DEPENDENCY_PATHS or _is_delivery_control_path(rel, gate_prefixes):
            owner_gate_reasons.append(f"protected policy/control path changed: {rel}")
        low = rel.lower()
        if any(fnmatchcase(low, pat.lower()) for pat in gate_patterns):
            owner_gate_reasons.append(f"security or migration sensitive path changed: {rel}")

    if base is not None:
        try:
            base_compose = extract_compose_identity(repo, base, policy, verified_images=baseline_images)
            removed_vols = sorted(set(base_compose["volumes"]) - set(compose_info["volumes"]))
            if removed_vols:
                owner_gate_reasons.append("destructive volume removal detected: " + ",".join(removed_vols))
        except Hold:
            if "image_handoff" in policy:
                raise

    if reasons:
        return {
            "authorized": False,
            "decision": "denied",
            "mode": mode,
            "policy_id": policy["policy_id"],
            "policy_sha256": policy_sha256,
            "revision": head,
            "reasons": reasons + owner_gate_reasons,
            "compose": compose_info,
            "contract": head_contract,
        }

    def _check_app(require_owner):
        return _verify_approval_receipt(
            approval, policy, policy_sha256, head, compose_info["images"],
            require_owner_review=require_owner, used_approval_ids=used_approval_ids, now_ts=now,
        )

    if mode == "protected-delivery":
        app_errs = _check_app(True)
        if app_errs:
            return {
                "authorized": False, "decision": "owner-gate-required", "mode": mode,
                "policy_id": policy["policy_id"], "policy_sha256": policy_sha256, "revision": head,
                "reasons": app_errs + owner_gate_reasons, "compose": compose_info, "contract": head_contract,
            }
    elif mode == "explicit-promotion":
        app_errs = _check_app(bool(owner_gate_reasons))
        if app_errs:
            return {
                "authorized": False, "decision": "owner-gate-required" if owner_gate_reasons else "denied",
                "mode": mode, "policy_id": policy["policy_id"], "policy_sha256": policy_sha256,
                "revision": head, "reasons": app_errs + owner_gate_reasons,
                "compose": compose_info, "contract": head_contract,
            }
    elif mode == "auto-deploy" and owner_gate_reasons:
        if eligible and base and lookup_pr and approval is None and all(
            item == "owner-gate-required" or item.startswith((
                "protected policy/control path changed:", "security or migration sensitive path changed:",
            )) for item in owner_gate_reasons
        ):
            owner_prs = _owner_chain(repo, policy, base, head, lookup_pr)
            if not owner_prs and history and history <= DEPENDENCY_PATHS and not reason:
                dependency_prs = _owner_chain(repo, policy, base, head, lookup_pr, dependency=True)
        app_errs = [] if owner_prs or dependency_prs else _check_app(True)
        if app_errs:
            return {
                "authorized": False, "decision": "owner-gate-required", "mode": mode,
                "policy_id": policy["policy_id"], "policy_sha256": policy_sha256, "revision": head,
                "reasons": owner_gate_reasons + app_errs, "compose": compose_info, "contract": head_contract,
            }

    return {
        "authorized": True,
        "decision": "owner-pr-merged" if owner_prs else "renovate-dependency-pr" if dependency_prs else "authorized",
        "dependency_prs": dependency_prs,
        "owner_prs": owner_prs,
        "mode": mode,
        "policy_id": policy["policy_id"],
        "policy_sha256": policy_sha256,
        "repo": policy["repo"],
        "environment": policy["environment"],
        "stack_id": policy["komodo"]["stack_id"],
        "revision": head,
        "base": base,
        "approval_id": approval.get("id") if isinstance(approval, dict) else None,
        "changed_files": changed_files,
        "compose": compose_info,
        "contract": head_contract,
        "reasons": [],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    val = sub.add_parser("validate-policy", help="Validate an owner-approved delivery policy")
    val.add_argument("--policy", type=Path, required=True)

    ev = sub.add_parser("evaluate", help="Evaluate delivery authorization for an exact revision")
    ev.add_argument("--policy", type=Path, required=True)
    ev.add_argument("--repo", type=Path, required=True)
    ev.add_argument("--base")
    ev.add_argument("--head", required=True)
    ev.add_argument("--ci-evidence", type=Path)
    ev.add_argument("--approval", type=Path)

    args = parser.parse_args()
    try:
        if args.cmd == "validate-policy":
            policy, digest = load_delivery_policy(args.policy)
            print(json.dumps({
                "status": "valid",
                "policy_id": policy["policy_id"],
                "mode": policy["mode"],
                "repo": policy["repo"],
                "environment": policy["environment"],
                "policy_sha256": digest,
            }, sort_keys=True))
            return 0
        repo = args.repo.resolve()
        policy, digest = load_delivery_policy(args.policy, repo=repo)
        ci_ev = read_json(trusted_file(args.ci_evidence), 32768) if args.ci_evidence else None
        if args.ci_evidence:
            assert_outside_repo(args.ci_evidence, repo)
        approval = None
        if args.approval:
            assert_outside_repo(args.approval, repo)
            approval = read_json(trusted_file(args.approval), 16384)
        res = evaluate_delivery_authorization(
            repo, policy, digest,
            base=args.base, head=args.head,
            ci_evidence=ci_ev, approval=approval,
        )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["authorized"] else 1
    except (Hold, Rejected, OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"authorized": False, "decision": "denied", "reasons": [str(exc)]}, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main())
