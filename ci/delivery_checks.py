"""Engine-free validation and anti-weakening checks for project delivery contracts.

Untrusted project files under ci-local/ may only declare logical service names,
requested diagnostic capabilities, persistence metadata, and non-destructive
functional verification contracts. They never grant deployment authority,
credentials, endpoints, or environment access.
"""
import json
import re

from common import Hold, Rejected, object_keys
from doc_checks import get_blob

DELIVERY_VERIFY_PATH = "ci-local/delivery-verify.json"
OPS_DIAGNOSTICS_PATH = "ci-local/ops-diagnostics.json"

SERVICE_RE = re.compile(r"[a-z][a-z0-9_-]{0,63}")
CHECK_ID_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
HEADER_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}")
VAR_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,31}")
HTTP_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
READONLY_METHODS = ("GET", "HEAD")
RUN_ID = "VERIFY_RUN_ID"
RUN_CLEANUP_PATH = "/api/verification-runs/${VERIFY_RUN_ID}/items"
MIN_TIMEOUT, MAX_TIMEOUT = 0.5, 30
PERSISTENCE_MODES = ("stateless", "backward-compatible-state", "stateful-migration")
FORBIDDEN_HTTP_HEADERS = frozenset({
    "host",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "transfer-encoding",
    "content-length",
    "connection",
    "upgrade",
    "te",
    "forwarded",
    "x-forwarded-host",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-real-ip",
    "x-api-key",
    "x-api-secret",
})
ALL_DIAGNOSTIC_CAPABILITIES = (
    "availability",
    "error_rate",
    "latency",
    "resource_utilization",
    "operational_errors",
    "deployment_identity",
    "post_deploy_recovery",
    "app_logs",
    "deploy_logs",
    "container_status",
    "container_resources",
    "trace_by_id",
    "trace_search",
)


def _check_http_path(path):
    if (not isinstance(path, str) or not path.startswith("/") or len(path) > 256
            or any(c in path for c in ("\r", "\n", "\0", " ", "\\", "#", "\t"))
            or "://" in path or path.startswith("//")):
        raise Rejected("verification path must be a relative HTTP path starting with /")
    pure_path = path.split("?", 1)[0]
    if any(seg in ("..", ".") for seg in pure_path.split("/") if seg):
        raise Rejected("verification path must not contain dot traversal segments")


def _check_json_assertions(obj, field):
    if field not in obj:
        return
    val = obj[field]
    if not isinstance(val, dict) or not val or len(val) > 32:
        raise Rejected(f"{field} must be a non-empty bounded mapping")
    for k, v in val.items():
        if not isinstance(k, str) or not 1 <= len(k) <= 128 or isinstance(v, (dict, list)):
            raise Rejected(f"{field} entries must map field paths to scalar values")


def _check_timeout(obj):
    if "timeout_seconds" in obj and (type(obj["timeout_seconds"]) not in (int, float) or not MIN_TIMEOUT <= obj["timeout_seconds"] <= MAX_TIMEOUT):
        raise Rejected("invalid timeout_seconds")


def _check_body_contains(obj):
    if "body_contains" in obj and (not isinstance(obj["body_contains"], str) or not 1 <= len(obj["body_contains"]) <= 200):
        raise Rejected("invalid body_contains")


def _check_step_headers(hdrs, *, reserved_header=None):
    if not isinstance(hdrs, dict) or len(hdrs) > 16:
        raise Rejected("invalid headers in functional step")
    reserved_lower = reserved_header.lower() if isinstance(reserved_header, str) else None
    seen = set()
    for k, v in hdrs.items():
        if not isinstance(k, str) or not HEADER_RE.fullmatch(k) or not isinstance(v, str) or len(v) > 256 or "\r" in v or "\n" in v:
            raise Rejected("invalid headers in functional step")
        kl = k.lower()
        if kl in FORBIDDEN_HTTP_HEADERS or (reserved_lower and kl == reserved_lower) or kl in seen:
            raise Rejected(f"forbidden or duplicate HTTP header in functional step: {k}")
        seen.add(kl)


def _check_step_assertions(step):
    _check_json_assertions(step, "json_equals")
    if "json_present" in step:
        jp = step["json_present"]
        if not isinstance(jp, list) or not 1 <= len(jp) <= 32 or any(not isinstance(x, str) or not 1 <= len(x) <= 128 for x in jp):
            raise Rejected("invalid json_present list")
    _check_body_contains(step)
    if "capture_json" in step:
        cap = step["capture_json"]
        if (not isinstance(cap, dict) or len(cap) > 8
                or any(not isinstance(k, str) or not VAR_NAME_RE.fullmatch(k)
                       or not isinstance(v, str) or not 1 <= len(v) <= 128
                       for k, v in cap.items())):
            raise Rejected("invalid capture_json mapping")


def _validate_readiness_check(item):
    allowed = {"id", "method", "path", "expected_status", "json_equals", "body_contains", "timeout_seconds"}
    required = {"id", "method", "path", "expected_status"}
    if not isinstance(item, dict) or set(item) - allowed or not required.issubset(item):
        raise Rejected("invalid readiness check schema")
    if not isinstance(item["id"], str) or not CHECK_ID_RE.fullmatch(item["id"]):
        raise Rejected("invalid readiness check id")
    if item["method"] not in READONLY_METHODS:
        raise Rejected("readiness checks must use read-only HTTP methods")
    _check_http_path(item["path"])
    if type(item["expected_status"]) is not int or not 100 <= item["expected_status"] <= 599:
        raise Rejected("invalid expected_status")
    _check_json_assertions(item, "json_equals")
    _check_body_contains(item)
    _check_timeout(item)


def _validate_functional_step(step, *, allow_writes, reserved_header=None):
    allowed = {
        "name", "method", "path", "headers", "json_body", "expected_status",
        "json_equals", "json_present", "body_contains", "capture_json",
        "cleanup", "timeout_seconds",
    }
    required = {"name", "method", "path", "expected_status"}
    if not isinstance(step, dict) or set(step) - allowed or not required.issubset(step):
        raise Rejected("invalid functional check step schema")
    if not isinstance(step["name"], str) or not CHECK_ID_RE.fullmatch(step["name"]):
        raise Rejected("invalid functional step name")
    if step["method"] not in HTTP_METHODS:
        raise Rejected("unsupported HTTP method in functional step")
    if not allow_writes and step["method"] not in READONLY_METHODS:
        raise Rejected("write HTTP method requires isolated_test_data=true and test_identity_header")
    _check_http_path(step["path"])
    if type(step["expected_status"]) is not int or not 100 <= step["expected_status"] <= 599:
        raise Rejected("invalid expected_status in functional step")
    if "headers" in step:
        _check_step_headers(step["headers"], reserved_header=reserved_header)
    if "json_body" in step and not isinstance(step["json_body"], (dict, list)):
        raise Rejected("json_body must be a JSON object or list")
    _check_step_assertions(step)
    if "cleanup" in step and type(step["cleanup"]) is not bool:
        raise Rejected("cleanup must be boolean")
    _check_timeout(step)


def _validate_persistence(pers):
    if (not object_keys(pers, "mode schema_version rollback_safe")
            or pers["mode"] not in PERSISTENCE_MODES
            or type(pers["schema_version"]) is not int or pers["schema_version"] < 0
            or type(pers["rollback_safe"]) is not bool):
        raise Rejected("invalid persistence declaration in delivery verification contract")
    if pers["mode"] == "stateful-migration" and pers["rollback_safe"] is True:
        raise Rejected("stateful-migration cannot declare rollback_safe=true without verified restore contract")


def _validate_revision_check(rev):
    rev_allowed = {"method", "path", "expected_status", "json_field", "header_name", "timeout_seconds"}
    if (not isinstance(rev, dict) or set(rev) - rev_allowed
            or not {"method", "path", "expected_status"}.issubset(rev)
            or rev["method"] not in READONLY_METHODS
            or type(rev["expected_status"]) is not int or not 100 <= rev["expected_status"] <= 599):
        raise Rejected("invalid revision_check in delivery verification contract")
    _check_http_path(rev["path"])
    if not rev.get("json_field") and not rev.get("header_name"):
        raise Rejected("revision_check must specify json_field or header_name")
    if "json_field" in rev and (not isinstance(rev["json_field"], str) or not 1 <= len(rev["json_field"]) <= 128):
        raise Rejected("invalid revision_check.json_field")
    if "header_name" in rev and (not isinstance(rev["header_name"], str) or not HEADER_RE.fullmatch(rev["header_name"])):
        raise Rejected("invalid revision_check.header_name")
    _check_timeout(rev)


def _validate_functional_check(check, seen_ids, *, baseline):
    allowed_fc = {"id", "kind", "isolated_test_data", "test_identity_header", "steps"}
    if (not isinstance(check, dict) or set(check) - allowed_fc
            or not {"id", "kind", "steps"}.issubset(check)
            or not isinstance(check["id"], str) or not CHECK_ID_RE.fullmatch(check["id"])
            or check["kind"] != "http-sequence"
            or not isinstance(check["steps"], list) or not 1 <= len(check["steps"]) <= 16):
        raise Rejected("invalid functional_check definition")
    if check["id"] in seen_ids:
        raise Rejected(f"duplicate verification check id: {check['id']}")
    seen_ids.add(check["id"])
    isolated = check.get("isolated_test_data", False)
    if type(isolated) is not bool:
        raise Rejected("isolated_test_data must be boolean")
    hdr = check.get("test_identity_header")
    if isolated:
        if not isinstance(hdr, str) or not HEADER_RE.fullmatch(hdr) or hdr.lower() in FORBIDDEN_HTTP_HEADERS:
            raise Rejected("isolated_test_data=true requires a valid non-forbidden test_identity_header")
    elif hdr is not None and (not isinstance(hdr, str) or not HEADER_RE.fullmatch(hdr) or hdr.lower() in FORBIDDEN_HTTP_HEADERS):
        raise Rejected("invalid test_identity_header")
    writes_used = False
    cleanup_present = False
    run_cleanup = False
    cleanup_writes = False
    seen_steps = set()
    for step in check["steps"]:
        _validate_functional_step(step, allow_writes=isolated, reserved_header=hdr)
        if step["name"] in seen_steps:
            raise Rejected(f"duplicate step name '{step['name']}' in functional check '{check['id']}'")
        seen_steps.add(step["name"])
        if not baseline and RUN_ID in step.get("capture_json", {}):
            raise Rejected("functional steps cannot overwrite the verifier run identity")
        if step.get("cleanup", False):
            cleanup_present = True
            if step["method"] not in READONLY_METHODS:
                cleanup_writes = True
                if not baseline and step["method"] != "DELETE":
                    raise Rejected("mutating functional cleanup must use DELETE")
            if (step["method"] == "DELETE" and step["path"] == RUN_CLEANUP_PATH
                    and not {"headers", "json_body", "capture_json"}.intersection(step)
                    and 200 <= step["expected_status"] < 300
                    and step.get("json_equals", {}).get("cleaned") is True):
                run_cleanup = True
        elif step["method"] not in READONLY_METHODS:
            writes_used = True
    if (writes_used or (cleanup_writes and not baseline)) and not (cleanup_present if baseline else run_cleanup):
        raise Rejected(f"functional check '{check['id']}' requires run-scoped cleanup")

def _validate_metrics_checks(mc):
    allowed_mc = {"enabled", "max_error_rate", "max_p95_seconds", "max_restarts", "fail_on_log_errors"}
    if not isinstance(mc, dict) or set(mc) - allowed_mc or type(mc.get("enabled")) is not bool:
        raise Rejected("invalid metrics_checks section")
    if "max_error_rate" in mc and (type(mc["max_error_rate"]) not in (int, float) or not 0.0 <= mc["max_error_rate"] <= 1.0):
        raise Rejected("invalid max_error_rate")
    if "max_p95_seconds" in mc and (type(mc["max_p95_seconds"]) not in (int, float) or not 0.01 <= mc["max_p95_seconds"] <= 60.0):
        raise Rejected("invalid max_p95_seconds")
    if "max_restarts" in mc and (type(mc["max_restarts"]) is not int or not 0 <= mc["max_restarts"] <= 10):
        raise Rejected("invalid max_restarts")
    if "fail_on_log_errors" in mc and type(mc["fail_on_log_errors"]) is not bool:
        raise Rejected("invalid fail_on_log_errors")


def validate_delivery_contract(contract, *, baseline=False):
    """Validate project-owned ci-local/delivery-verify.json."""
    allowed_top = {
        "schema", "service", "persistence", "revision_check",
        "readiness_checks", "functional_checks", "metrics_checks",
    }
    required_top = {"schema", "service", "persistence", "revision_check", "readiness_checks", "functional_checks"}
    if not isinstance(contract, dict) or set(contract) - allowed_top or not required_top.issubset(contract):
        raise Rejected("invalid delivery verification contract top-level schema")
    if type(contract["schema"]) is not int or contract["schema"] != 1:
        raise Rejected("delivery verification contract requires schema=1")
    if not isinstance(contract["service"], str) or not SERVICE_RE.fullmatch(contract["service"]):
        raise Rejected("invalid service name in delivery verification contract")
    _validate_persistence(contract["persistence"])
    _validate_revision_check(contract["revision_check"])

    readiness = contract["readiness_checks"]
    if not isinstance(readiness, list) or not 1 <= len(readiness) <= 16:
        raise Rejected("readiness_checks must contain 1..16 entries")
    seen_ids = set()
    for item in readiness:
        _validate_readiness_check(item)
        if item["id"] in seen_ids:
            raise Rejected(f"duplicate verification check id: {item['id']}")
        seen_ids.add(item["id"])

    functional = contract["functional_checks"]
    if not isinstance(functional, list) or not 1 <= len(functional) <= 16:
        raise Rejected("functional_checks must contain 1..16 entries")
    for check in functional:
        _validate_functional_check(check, seen_ids, baseline=baseline)

    if "metrics_checks" in contract:
        _validate_metrics_checks(contract["metrics_checks"])
    return contract


def validate_ops_diagnostics_declaration(decl):
    """Validate project-owned ci-local/ops-diagnostics.json."""
    if (not object_keys(decl, "schema service capabilities")
            or type(decl["schema"]) is not int or decl["schema"] != 1
            or not isinstance(decl["service"], str) or not SERVICE_RE.fullmatch(decl["service"])
            or not isinstance(decl["capabilities"], list) or not decl["capabilities"]
            or len(decl["capabilities"]) > len(ALL_DIAGNOSTIC_CAPABILITIES)
            or len(set(decl["capabilities"])) != len(decl["capabilities"])
            or any(c not in ALL_DIAGNOSTIC_CAPABILITIES for c in decl["capabilities"])):
        raise Rejected("invalid project operational diagnostics declaration")
    return decl


def _timeout_relaxed(base, head, default_timeout):
    if base.get("timeout_seconds") == head.get("timeout_seconds"):
        return False
    # CI cannot see the policy default: accept only changes safe for every valid policy.
    return head.get("timeout_seconds", MAX_TIMEOUT if default_timeout is None else default_timeout) > base.get(
        "timeout_seconds", MIN_TIMEOUT if default_timeout is None else default_timeout)


def _check_readiness_weakening(base_checks, head_readiness, reasons, default_timeout):
    for base_rc in base_checks:
        cid = base_rc["id"]
        if cid not in head_readiness:
            reasons.append(f"baseline readiness check removed: {cid}")
            continue
        cur = head_readiness[cid]
        if (cur["method"] != base_rc["method"]
                or cur["path"] != base_rc["path"]
                or cur["expected_status"] != base_rc["expected_status"]):
            reasons.append(f"baseline readiness check altered: {cid}")
        if _timeout_relaxed(base_rc, cur, default_timeout):
            reasons.append(f"baseline readiness timeout relaxed: {cid}")
        if "body_contains" in base_rc and cur.get("body_contains") != base_rc["body_contains"]:
            reasons.append(f"baseline readiness body_contains weakened: {cid}")
        base_eq = base_rc.get("json_equals") or {}
        cur_eq = cur.get("json_equals") or {}
        if any(k not in cur_eq or cur_eq[k] != v for k, v in base_eq.items()):
            reasons.append(f"baseline readiness assertions weakened: {cid}")


def _check_step_assertions_weakening(cid, sname, bstep, cstep, reasons):
    cur_eq = cstep.get("json_equals") or {}
    for k, v in (bstep.get("json_equals") or {}).items():
        if k not in cur_eq or cur_eq[k] != v:
            reasons.append(f"baseline functional assertion weakened: {cid}/{sname}:{k}")
    cur_present = cstep.get("json_present") or []
    for field in (bstep.get("json_present") or []):
        if field not in cur_present:
            reasons.append(f"baseline functional field check removed: {cid}/{sname}:{field}")


def _check_functional_step_weakening(cid, bstep, cstep, reasons, default_timeout):
    sname = bstep["name"]
    if _timeout_relaxed(bstep, cstep, default_timeout):
        reasons.append(f"baseline functional timeout relaxed: {cid}/{sname}")
    for field in ("method", "path", "expected_status", "json_body", "body_contains", "capture_json"):
        if field in bstep and cstep.get(field) != bstep[field]:
            reasons.append(f"baseline functional step {field} altered: {cid}/{sname}")
    if bool(cstep.get("cleanup", False)) != bool(bstep.get("cleanup", False)):
        reasons.append(f"baseline functional step cleanup flag altered: {cid}/{sname}")
    base_hdrs = {k.lower(): v for k, v in (bstep.get("headers") or {}).items()}
    cur_hdrs = {k.lower(): v for k, v in (cstep.get("headers") or {}).items()}
    if any(cur_hdrs.get(k) != v for k, v in base_hdrs.items()):
        reasons.append(f"baseline functional headers altered: {cid}/{sname}")
    _check_step_assertions_weakening(cid, sname, bstep, cstep, reasons)


def _check_one_functional_weakening(base_fc, cur, reasons, default_timeout):
    cid = base_fc["id"]
    if bool(base_fc.get("isolated_test_data", False)) and not bool(cur.get("isolated_test_data", False)):
        reasons.append(f"baseline functional check disabled isolated_test_data: {cid}")
    if base_fc.get("test_identity_header") and cur.get("test_identity_header") != base_fc.get("test_identity_header"):
        reasons.append(f"baseline functional check altered test_identity_header: {cid}")
    cur_by_name = {s["name"]: (idx, s) for idx, s in enumerate(cur["steps"])}
    last_idx = -1
    for bstep in base_fc["steps"]:
        sname = bstep["name"]
        if sname not in cur_by_name:
            reasons.append(f"baseline functional step removed: {cid}/{sname}")
            continue
        idx, cstep = cur_by_name[sname]
        if idx < last_idx:
            reasons.append(f"baseline functional step reordered: {cid}/{sname}")
        last_idx = idx
        _check_functional_step_weakening(cid, bstep, cstep, reasons, default_timeout)


def _check_functional_weakening(base_checks, head_functional, reasons, default_timeout):
    for base_fc in base_checks:
        cid = base_fc["id"]
        if cid not in head_functional:
            reasons.append(f"baseline functional check removed: {cid}")
            continue
        _check_one_functional_weakening(base_fc, head_functional[cid], reasons, default_timeout)


def _check_metrics_weakening(base_mc, head_mc, reasons):
    if base_mc.get("enabled") and not head_mc.get("enabled"):
        reasons.append("metrics_checks disabled")
    if base_mc.get("enabled") and head_mc.get("enabled"):
        for key in ("max_error_rate", "max_p95_seconds", "max_restarts"):
            if key in base_mc and (key not in head_mc or head_mc[key] > base_mc[key]):
                reasons.append(f"metrics threshold relaxed: {key}")
        if base_mc.get("fail_on_log_errors") and not head_mc.get("fail_on_log_errors"):
            reasons.append("fail_on_log_errors disabled")


def detect_contract_weakening(base_contract, head_contract, *, required_check_ids=(), default_timeout=None):
    """Return a list of anti-weakening violations if head relaxes base or policy floor."""
    reasons = []
    if head_contract is None:
        if base_contract is not None or required_check_ids:
            reasons.append("delivery verification contract removed")
        return reasons

    head_readiness = {c["id"]: c for c in head_contract["readiness_checks"]}
    head_functional = {c["id"]: c for c in head_contract["functional_checks"]}
    head_all_ids = set(head_readiness) | set(head_functional)
    for req_id in required_check_ids:
        if req_id not in head_all_ids:
            reasons.append(f"required policy check removed: {req_id}")
    if base_contract is None:
        return reasons

    if head_contract["service"] != base_contract["service"]:
        reasons.append("service identity changed in verification contract")
    if head_contract["revision_check"] != base_contract["revision_check"]:
        reasons.append("revision_check altered")
    base_pers, head_pers = base_contract["persistence"], head_contract["persistence"]
    for key in ("mode", "schema_version"):
        if base_pers[key] != head_pers[key]:
            reasons.append(f"baseline persistence {key} altered")
    if base_pers["rollback_safe"] and not head_pers["rollback_safe"]:
        reasons.append("baseline persistence rollback safety removed")
    _check_readiness_weakening(base_contract["readiness_checks"], head_readiness, reasons, default_timeout)
    _check_functional_weakening(base_contract["functional_checks"], head_functional, reasons, default_timeout)
    _check_metrics_weakening(base_contract.get("metrics_checks") or {}, head_contract.get("metrics_checks") or {}, reasons)
    return reasons


def _load_json_blob(root, tree, rel_path):
    if rel_path not in tree:
        return None
    raw = get_blob(root, tree, rel_path)
    if len(raw) > 65536:
        raise Rejected(f"{rel_path} exceeds 64 KiB limit")
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise Rejected(f"{rel_path} is not valid JSON") from exc


def check_delivery_contracts(root, before_tree, after_tree):
    """Run deterministic CI validation for delivery-verify.json and ops-diagnostics.json."""
    if OPS_DIAGNOSTICS_PATH in after_tree:
        validate_ops_diagnostics_declaration(_load_json_blob(root, after_tree, OPS_DIAGNOSTICS_PATH))

    base_contract = None
    head_contract = None
    if DELIVERY_VERIFY_PATH in before_tree:
        try:
            base_contract = validate_delivery_contract(_load_json_blob(root, before_tree, DELIVERY_VERIFY_PATH), baseline=True)
        except (Hold, Rejected):
            base_contract = None
    if DELIVERY_VERIFY_PATH in after_tree:
        head_contract = validate_delivery_contract(_load_json_blob(root, after_tree, DELIVERY_VERIFY_PATH))
    elif DELIVERY_VERIFY_PATH in before_tree:
        raise Rejected("delivery verification contract cannot be deleted without policy approval")

    if base_contract is not None or head_contract is not None:
        weakening = detect_contract_weakening(base_contract, head_contract)
        if weakening:
            raise Rejected("delivery verification contract weakened: " + "; ".join(weakening))
