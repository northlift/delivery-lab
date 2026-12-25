#!/usr/bin/env python3
"""Automatic post-deploy production verification for Northlift-managed Compose stacks.

Verifies independently:
  1. Deployment completion & Komodo update status (when update_id is supplied)
  2. Exact deployed revision & immutable image digest (Komodo + container labels + HTTP echo)
  3. Container & application health, startup stability, and restart count across settle window
  4. Readiness & dependency HTTP endpoints
  5. Project-specific & task-charter functional verification contracts (with isolated test
     data headers and guaranteed cleanup)
  6. Operational metrics & application error logs via OpsBroker (when configured)

Missing, stale, or incomplete evidence always yields verdict="unverified", never "verified".
"""
import argparse
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "ci"))
sys.path.insert(0, str(ROOT_DIR / "tools"))

from common import SHA, Hold, Rejected, read_json, sha256
from delivery_checks import (
    DELIVERY_VERIFY_PATH,
    READONLY_METHODS,
    _check_http_path,
    _check_step_headers,
    validate_delivery_contract,
)
from delivery_policy import (
    image_variables,
    IMAGE_DIGEST_RE,
    assert_outside_repo,
    extract_compose_identity,
    load_contract_at_revision,
    load_delivery_policy,
    trusted_file,
)
from komodo_client import KomodoClient, redact_sensitive, sanitize_container_inspect, sanitize_update_record

MAX_HTTP_BYTES = 131072
LOG_ERROR_RE = re.compile(r"(?i)(?:^|\s)(?:ERROR|CRITICAL|FATAL|Traceback \(most recent call last\)|Unhandled\w*Exception)\b")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise Hold("unexpected redirect during production verification")


_HTTP_OPENER = build_opener(ProxyHandler({}), _NoRedirect())


def _resolve_dotted(obj, path):
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _substitute_vars(value, variables):
    if isinstance(value, str):
        def repl(match):
            key = match.group(1)
            if key not in variables:
                raise Hold(f"unresolved verification template variable: {key}")
            return str(variables[key])
        return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", repl, value)
    if isinstance(value, list):
        return [_substitute_vars(item, variables) for item in value]
    if isinstance(value, dict):
        return {k: _substitute_vars(v, variables) for k, v in value.items()}
    return value


def _http_call(base_url, method, path, *, headers=None, json_body=None, timeout=10.0):
    parsed = urlsplit(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise Hold("invalid verification base_url")
    url = base_url.rstrip("/") + path
    req_headers = {"Accept": "application/json, text/plain;q=0.9"}
    if headers:
        req_headers.update(headers)
    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = Request(url, data=data, headers=req_headers, method=method)
    started = time.monotonic()
    try:
        with _HTTP_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_HTTP_BYTES + 1)
            status = resp.status
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    except HTTPError as exc:
        raw = exc.read(MAX_HTTP_BYTES + 1)
        status = exc.code
        resp_headers = {k.lower(): v for k, v in exc.headers.items()}
    except (Hold, URLError, OSError, HTTPException, ValueError) as exc:
        return {
            "reachable": False,
            "error": redact_sensitive(str(exc), max_bytes=256),
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }
    elapsed_ms = round((time.monotonic() - started) * 1000, 1)
    if len(raw) > MAX_HTTP_BYTES:
        return {
            "reachable": True,
            "status": status,
            "headers": resp_headers,
            "body_text": "",
            "json": None,
            "oversized": True,
            "elapsed_ms": elapsed_ms,
        }
    body_text = raw.decode("utf-8", errors="replace")
    parsed_json = None
    try:
        parsed_json = json.loads(body_text)
    except ValueError:
        parsed_json = None
    return {
        "reachable": True,
        "status": status,
        "headers": resp_headers,
        "body_text": body_text,
        "json": parsed_json,
        "oversized": False,
        "elapsed_ms": elapsed_ms,
    }


def _evaluate_http_assertions(resp, spec):
    if not resp.get("reachable"):
        return "unverified", f"endpoint unreachable: {resp.get('error', 'connection failed')}"
    if resp.get("oversized"):
        return "failed", "response exceeded 128 KiB verification limit"
    if resp["status"] != spec["expected_status"]:
        return "failed", f"expected HTTP {spec['expected_status']}, observed HTTP {resp['status']}"
    if "json_equals" in spec:
        if not isinstance(resp["json"], dict):
            return "failed", "expected JSON object response"
        for field_path, expected_val in spec["json_equals"].items():
            found, actual = _resolve_dotted(resp["json"], field_path)
            if not found or actual != expected_val:
                return "failed", f"JSON assertion mismatch on '{field_path}': expected {expected_val!r}, observed {actual!r}"
    if "json_present" in spec:
        if not isinstance(resp["json"], dict):
            return "failed", "expected JSON object response"
        for field_path in spec["json_present"]:
            found, actual = _resolve_dotted(resp["json"], field_path)
            if not found or actual is None:
                return "failed", f"expected non-null JSON field '{field_path}'"
    if "body_contains" in spec:
        if spec["body_contains"] not in resp["body_text"]:
            return "failed", f"response body missing expected text '{spec['body_contains']}'"
    return "pass", None


def _prepare_step_request(step, variables, base_headers, reserved_header):
    path = _substitute_vars(step["path"], variables)
    _check_http_path(path)
    sub_hdrs = _substitute_vars(step.get("headers") or {}, variables)
    if sub_hdrs:
        _check_step_headers(sub_hdrs, reserved_header=reserved_header)
    hdrs = sub_hdrs | base_headers
    body = _substitute_vars(step["json_body"], variables) if "json_body" in step else None
    return path, hdrs, body


def _capture_response_vars(step, resp, variables):
    """Best-effort capture of scalar JSON fields (runs before assertion failure so cleanup can delete created rows)."""
    if "capture_json" not in step:
        return None
    if not isinstance(resp.get("json"), dict):
        return f"step '{step['name']}': cannot capture variables from non-JSON response"
    for var_name, field_path in step["capture_json"].items():
        found, val = _resolve_dotted(resp["json"], field_path)
        if not found or val is None or isinstance(val, (dict, list)):
            return f"step '{step['name']}': missing scalar capture field '{field_path}'"
        variables[var_name] = str(val)
    return None


def _run_functional_check(base_url, check_spec, *, default_timeout=10.0):
    run_id = "verify-" + secrets.token_hex(6)
    trace_id = secrets.token_hex(16)
    parent_span_id = secrets.token_hex(8)
    variables = {"VERIFY_RUN_ID": run_id}
    reserved_header = check_spec.get("test_identity_header") if check_spec.get("isolated_test_data") else None
    base_headers = {
        "traceparent": f"00-{trace_id}-{parent_span_id}-01",
        "X-Northlift-Verification-Run": run_id,
    }
    if reserved_header:
        base_headers[reserved_header] = run_id

    regular_steps = [s for s in check_spec["steps"] if not s.get("cleanup", False)]
    cleanup_steps = [s for s in check_spec["steps"] if s.get("cleanup", False)]

    step_results = []
    verdict = "pass"
    failure_reason = None
    writes_executed = False

    for step in regular_steps:
        try:
            path, hdrs, body = _prepare_step_request(step, variables, base_headers, reserved_header)
        except (Hold, Rejected) as exc:
            verdict = "failed"
            failure_reason = str(exc)
            step_results.append({"name": step["name"], "status": "failed", "reason": failure_reason})
            break
        resp = _http_call(base_url, step["method"], path, headers=hdrs, json_body=body,
                          timeout=step.get("timeout_seconds", default_timeout))
        if resp.get("reachable") and step["method"] not in READONLY_METHODS:
            writes_executed = True
        capture_err = _capture_response_vars(step, resp, variables)
        st, reason = _evaluate_http_assertions(resp, step)
        step_results.append({
            "name": step["name"],
            "method": step["method"],
            "http_status": resp.get("status"),
            "elapsed_ms": resp.get("elapsed_ms"),
            "status": st,
            "reason": reason,
        })
        if st != "pass":
            verdict = st
            failure_reason = f"step '{step['name']}': {reason}"
            break
        if capture_err is not None:
            verdict = "failed"
            failure_reason = capture_err
            break

    # Always attempt cleanup steps for synthetic test data even if an earlier step failed.
    cleanup_results = []
    for step in cleanup_steps:
        try:
            path, hdrs, body = _prepare_step_request(step, variables, base_headers, reserved_header)
        except (Hold, Rejected) as exc:
            cleanup_results.append({"name": step["name"], "status": "skipped", "reason": str(exc)})
            if verdict == "pass" or writes_executed:
                if verdict == "pass":
                    verdict = "failed"
                    failure_reason = f"cleanup step '{step['name']}' could not execute: {exc}"
            continue
        resp = _http_call(base_url, step["method"], path, headers=hdrs, json_body=body,
                          timeout=step.get("timeout_seconds", default_timeout))
        st, reason = _evaluate_http_assertions(resp, step)
        cleanup_results.append({
            "name": step["name"],
            "http_status": resp.get("status"),
            "status": st,
            "reason": reason,
        })
        if st != "pass" and verdict == "pass":
            verdict = st
            failure_reason = f"cleanup step '{step['name']}': {reason}"

    return {
        "status": verdict,
        "reason": failure_reason,
        "verification_run_id": run_id,
        "trace_id": trace_id,
        "isolated_test_run": run_id if check_spec.get("isolated_test_data") else None,
        "steps": step_results,
        "cleanup": cleanup_results,
    }


def _query_ops_broker(ob_cfg, *, environment, service, capability, revision, start, end,
                      deployment_observed=0, **extra):
    from ops_broker import client_query
    token = trusted_file(Path(ob_cfg["token_file"]), secret=True).read_text(encoding="utf-8").strip()
    decl = {"schema": 1, "service": service, "capabilities": [capability]}
    return client_query(
        ob_cfg["url"], token, decl,
        environment=environment, capability=capability, revision=revision,
        start=start, end=end, deployment_observed=deployment_observed, **extra,
    )


def _effective_limit(policy_val, contract_val):
    vals = [v for v in (policy_val, contract_val) if v is not None]
    return min(vals) if vals else None


def _check_revision_echo(base_url, rev_spec, expected_revision, http_timeout):
    rev_resp = _http_call(base_url, rev_spec["method"], rev_spec["path"],
                          timeout=rev_spec.get("timeout_seconds", http_timeout))
    rev_st, rev_reason = _evaluate_http_assertions(rev_resp, {"expected_status": rev_spec["expected_status"]})
    if rev_st != "pass":
        return {"status": rev_st, "reason": rev_reason}

    mismatches = []
    observed = None
    if rev_spec.get("json_field"):
        json_rev = None
        if isinstance(rev_resp["json"], dict):
            found, val = _resolve_dotted(rev_resp["json"], rev_spec["json_field"])
            if found:
                json_rev = val
        observed = json_rev
        if json_rev != expected_revision:
            mismatches.append(f"json '{rev_spec['json_field']}'={json_rev!r}")
    if rev_spec.get("header_name"):
        hdr_rev = rev_resp["headers"].get(rev_spec["header_name"].lower())
        if observed is None:
            observed = hdr_rev
        if hdr_rev != expected_revision:
            mismatches.append(f"header '{rev_spec['header_name']}'={hdr_rev!r}")
    if mismatches:
        return {
            "status": "failed",
            "reason": f"application revision mismatch ({', '.join(mismatches)}), expected {expected_revision!r}",
            "elapsed_ms": rev_resp.get("elapsed_ms"),
        }
    return {
        "status": "pass",
        "observed_revision": observed,
        "elapsed_ms": rev_resp.get("elapsed_ms"),
    }


def _check_ops_metrics(policy, contract, ob_cfg, expected_revision, deployment_observed_ts, checks, metrics_summary):
    mc = contract.get("metrics_checks") or {}
    if not isinstance(ob_cfg, dict):
        if mc.get("enabled") and ("max_error_rate" in mc or "max_p95_seconds" in mc):
            checks["metrics:ops_broker"] = {
                "status": "unverified",
                "reason": "contract enables operational metrics thresholds but policy has no ops_broker configured",
            }
        return

    now_ts = int(time.time())
    win = int(ob_cfg.get("window_seconds", 60))
    win = max(10, min(win, 300))
    win -= win % 5
    end_ts = now_ts - (now_ts % 5)
    start_ts = end_ts - win
    svc = ob_cfg.get("service") or contract["service"]
    env_name = policy["environment"]
    dep_obs = int(deployment_observed_ts or 0)

    thresholds = mc if mc.get("enabled") else {}
    max_err = _effective_limit(ob_cfg.get("max_error_rate"), thresholds.get("max_error_rate"))
    if max_err is not None:
        try:
            code, reply = _query_ops_broker(
                ob_cfg, environment=env_name, service=svc, capability="error_rate",
                revision=expected_revision, start=start_ts, end=end_ts, deployment_observed=dep_obs,
            )
            if code == 200 and reply.get("outcome") == "observed":
                obs_rate = reply["result"]["max_error_rate"]
                metrics_summary["max_error_rate"] = obs_rate
                if obs_rate > max_err:
                    checks["metrics:error_rate"] = {"status": "failed", "reason": f"error_rate {obs_rate} exceeded max {max_err}"}
                else:
                    checks["metrics:error_rate"] = {"status": "pass", "max_error_rate": obs_rate}
            else:
                checks["metrics:error_rate"] = {
                    "status": "unverified",
                    "reason": f"ops broker error_rate returned HTTP {code}: {reply.get('reason', 'unavailable')}",
                }
        except (Hold, OSError, HTTPException, ValueError, KeyError) as exc:
            checks["metrics:error_rate"] = {"status": "unverified", "reason": str(exc)}

    max_p95 = _effective_limit(ob_cfg.get("max_p95_seconds"), thresholds.get("max_p95_seconds"))
    if max_p95 is not None:
        try:
            code, reply = _query_ops_broker(
                ob_cfg, environment=env_name, service=svc, capability="latency",
                revision=expected_revision, start=start_ts, end=end_ts, deployment_observed=dep_obs,
            )
            if code == 200 and reply.get("outcome") == "observed":
                obs_p95 = reply["result"]["p95_seconds_max"]
                metrics_summary["p95_seconds_max"] = obs_p95
                if obs_p95 > max_p95:
                    checks["metrics:latency"] = {"status": "failed", "reason": f"p95 latency {obs_p95}s exceeded max {max_p95}s"}
                else:
                    checks["metrics:latency"] = {"status": "pass", "p95_seconds_max": obs_p95}
            else:
                checks["metrics:latency"] = {
                    "status": "unverified",
                    "reason": f"ops broker latency returned HTTP {code}: {reply.get('reason', 'unavailable')}",
                }
        except (Hold, OSError, HTTPException, ValueError, KeyError) as exc:
            checks["metrics:latency"] = {"status": "unverified", "reason": str(exc)}


def _check_ops_traces(policy, contract, ob_cfg, expected_revision, checks, metrics_summary):
    svc = ob_cfg.get("service") or contract["service"]
    env_name = policy["environment"]
    trace_ids = [
        v["trace_id"] for k, v in checks.items()
        if k.startswith("functional:") and isinstance(v, dict) and v.get("trace_id")
    ]
    vrun_ids = [
        v["verification_run_id"] for k, v in checks.items()
        if k.startswith("functional:") and isinstance(v, dict) and v.get("verification_run_id")
    ]
    observed_ids = []
    last_reason = "no matching revision traces observed in Tempo"
    for attempt in range(3):
        now_ts = int(time.time())
        start_ts = now_ts - max(10, min(int(ob_cfg.get("window_seconds", 60)), 3600))
        try:
            for tid in trace_ids[:3]:
                code, reply = _query_ops_broker(
                    ob_cfg, environment=env_name, service=svc, capability="trace_by_id",
                    revision=expected_revision, start=start_ts, end=now_ts, trace_id=tid,
                )
                if code == 200 and reply.get("outcome") == "observed":
                    observed_ids.append(tid)
                else:
                    last_reason = f"trace_by_id HTTP {code}: {reply.get('reason', 'unavailable')}"
            if not observed_ids:
                kwargs = {"verification_run_id": vrun_ids[0]} if vrun_ids else {}
                code, reply = _query_ops_broker(
                    ob_cfg, environment=env_name, service=svc, capability="trace_search",
                    revision=expected_revision, start=start_ts, end=now_ts, limit=5, **kwargs,
                )
                if code == 200 and reply.get("outcome") == "observed" and reply["result"].get("traces"):
                    observed_ids = [t["trace_id"] for t in reply["result"]["traces"] if t.get("trace_id")]
                else:
                    last_reason = f"trace_search HTTP {code}: {reply.get('reason', 'no traces')}"
        except (Hold, OSError, HTTPException, ValueError, KeyError) as exc:
            last_reason = str(exc)
        if observed_ids:
            break
        if attempt < 2:
            time.sleep(1.5)
    if observed_ids:
        metrics_summary["verified_trace_ids"] = observed_ids[:5]
        checks["traces:ops_broker"] = {"status": "pass", "trace_count": len(observed_ids), "trace_ids": observed_ids[:5]}
    else:
        checks["traces:ops_broker"] = {"status": "unverified", "reason": last_reason}


def verify_deployment(
    policy,
    *,
    expected_revision,
    expected_images,
    expected_config_digests=None,
    contract,
    update_id=None,
    extra_functional_checks=(),
    komodo_client=None,
    deployment_observed_ts=None,
):
    """Run full automatic production verification and return a structured receipt."""
    started_monotonic = time.monotonic()
    if not SHA.fullmatch(str(expected_revision)):
        raise Hold("expected_revision must be a full 40-char Git SHA")
    validate_delivery_contract(contract)
    if extra_functional_checks:
        if not isinstance(extra_functional_checks, (list, tuple)):
            raise Hold("extra_functional_checks must be a list of functional checks")
        validate_delivery_contract(dict(contract, functional_checks=list(contract["functional_checks"]) + list(extra_functional_checks)))

    komodo_cfg = policy["komodo"]
    verif_cfg = policy["verification"]
    client = komodo_client or KomodoClient(komodo_cfg["url"], komodo_cfg["auth"])
    stack_id = komodo_cfg["stack_id"]
    base_url = verif_cfg["base_url"]
    settle_seconds = float(verif_cfg.get("settle_seconds", 3))
    max_restarts = int(verif_cfg.get("max_restarts", 0))
    if isinstance(contract.get("metrics_checks"), dict) and "max_restarts" in contract["metrics_checks"]:
        max_restarts = min(max_restarts, int(contract["metrics_checks"]["max_restarts"]))
    http_timeout = float(verif_cfg.get("http_timeout_seconds", 10.0))

    checks = {}
    observed_containers = {}
    metrics_summary = {}

    # 1. Deployment update verification (if update_id provided).
    if update_id is not None:
        try:
            upd = sanitize_update_record(client.get_update(update_id))
            if (upd["operation"] != "DeployStack"
                    or upd["target"] != {"type": "Stack", "id": stack_id}):
                checks["deployment_update"] = {"status": "unverified", "reason": "update target/operation mismatch"}
            elif upd["status"] != "Complete" or not upd["success"]:
                checks["deployment_update"] = {
                    "status": "failed",
                    "reason": f"Komodo DeployStack ended with status={upd['status']} success={upd['success']}",
                    "update": upd,
                }
            else:
                checks["deployment_update"] = {"status": "pass", "update_id": upd["update_id"]}
        except Hold as exc:
            checks["deployment_update"] = {"status": "unverified", "reason": str(exc)}

    # 2. Deployed revision & artifact identity via Komodo Stack + Container Inspect.
    try:
        stack = client.get_stack(stack_id)
        if "image_handoff" in policy:
            env = image_variables(policy, expected_images)
            env["NORTHLIFT_DEPLOY_REVISION"] = expected_revision
            cfg = stack.get("config") or {}
            lines = (cfg.get("environment") or "").splitlines()
            if (cfg.get("commit") != expected_revision or any(
                    [line for line in lines if re.match(r"^\s*(?:export\s+)?" + key + r"\s*(?:=|:|$)", line)]
                    != [key + "=" + value] for key, value in env.items())):
                raise Hold("stack managed image/revision mismatch")
            if set(expected_config_digests or {}) != set(policy["image_handoff"]["services"]):
                raise Hold("missing trusted config digests")
        deployed_hash = (stack.get("info") or {}).get("deployed_hash")
        if not isinstance(deployed_hash, str) or not re.fullmatch(r"[0-9a-f]{7,40}", deployed_hash):
            checks["komodo_stack_revision"] = {"status": "unverified", "reason": "Komodo deployed_hash unavailable"}
        elif not expected_revision.startswith(deployed_hash):
            checks["komodo_stack_revision"] = {
                "status": "failed",
                "reason": f"Komodo deployed_hash '{deployed_hash}' does not match expected '{expected_revision[:12]}'",
            }
        else:
            checks["komodo_stack_revision"] = {"status": "pass", "deployed_hash": deployed_hash}
    except Hold as exc:
        checks["komodo_stack_revision"] = {"status": "unverified", "reason": str(exc)}

    # 3. Inspect every expected service container for identity, health, and restart stability.
    def _inspect_all():
        snap = {}
        for svc_name in sorted(expected_images):
            raw = client.inspect_stack_container(stack_id, svc_name)
            snap[svc_name] = sanitize_container_inspect(raw, service_name=svc_name)
        return snap

    try:
        initial = _inspect_all()
        if settle_seconds > 0:
            time.sleep(settle_seconds)
        settled = _inspect_all()
        observed_containers = settled

        identity_failures = []
        health_failures = []
        restart_failures = []
        for svc_name, want_image in sorted(expected_images.items()):
            c0 = initial[svc_name]
            c1 = settled[svc_name]
            if komodo_cfg.get("require_digest_pin", True) and not IMAGE_DIGEST_RE.fullmatch(c1["image_reference"]):
                identity_failures.append(f"{svc_name}: container image is not digest-pinned ({c1['image_reference']})")
            if svc_name in (expected_config_digests or {}):
                want = expected_config_digests[svc_name]
                if not re.fullmatch("sha256:[0-9a-f]{64}", str(want)) or c1["image_config_digest"] != want:
                    identity_failures.append(f"{svc_name}: image config digest mismatch")
            if c1["image_reference"] != want_image:
                identity_failures.append(f"{svc_name}: image mismatch (want {want_image}, got {c1['image_reference']})")
            if komodo_cfg.get("require_revision_label", True) and c1["deployed_revision"] != expected_revision:
                identity_failures.append(
                    f"{svc_name}: revision label mismatch (want {expected_revision[:12]}, got {c1['deployed_revision']})"
                )
            if not c1["running"] or c1["restarting"] or c1["oom_killed"] or c1["dead"]:
                health_failures.append(
                    f"{svc_name}: unhealthy state status={c1['status']} running={c1['running']} "
                    f"restarting={c1['restarting']} oom={c1['oom_killed']}"
                )
            if c1["health_status"] not in ("healthy", "none"):
                health_failures.append(f"{svc_name}: container health={c1['health_status']}")
            if c1["container_id"] != c0["container_id"] or c1["restart_count"] > max_restarts or c1["restart_count"] > c0["restart_count"]:
                restart_failures.append(
                    f"{svc_name}: unstable/restarted during settle window "
                    f"(restarts {c0['restart_count']}->{c1['restart_count']}, max={max_restarts})"
                )

        checks["artifact_identity"] = (
            {"status": "pass", "services": sorted(expected_images)}
            if not identity_failures else {"status": "failed", "reason": "; ".join(identity_failures)}
        )
        checks["container_health"] = (
            {"status": "pass"}
            if not health_failures else {"status": "failed", "reason": "; ".join(health_failures)}
        )
        checks["container_stability"] = (
            {"status": "pass", "settle_seconds": settle_seconds}
            if not restart_failures else {"status": "failed", "reason": "; ".join(restart_failures)}
        )
    except Hold as exc:
        checks["artifact_identity"] = {"status": "unverified", "reason": str(exc)}
        checks["container_health"] = {"status": "unverified", "reason": str(exc)}
        checks["container_stability"] = {"status": "unverified", "reason": str(exc)}

    # 4. Enforce required_check_ids policy floor on the contract.
    contract_ids = {c["id"] for c in contract["readiness_checks"]} | {c["id"] for c in contract["functional_checks"]}
    missing_required = [cid for cid in verif_cfg["required_check_ids"] if cid not in contract_ids]
    if missing_required:
        checks["policy_check_floor"] = {
            "status": "unverified",
            "reason": "missing required policy verification checks: " + ", ".join(missing_required),
        }
    else:
        checks["policy_check_floor"] = {"status": "pass", "required": list(verif_cfg["required_check_ids"])}

    # 5. Live HTTP application revision echo check.
    checks["app_revision_echo"] = _check_revision_echo(base_url, contract["revision_check"], expected_revision, http_timeout)

    # 6. Readiness & dependency HTTP endpoints.
    for rc in contract["readiness_checks"]:
        resp = _http_call(base_url, rc["method"], rc["path"], timeout=rc.get("timeout_seconds", http_timeout))
        st, reason = _evaluate_http_assertions(resp, rc)
        checks[f"readiness:{rc['id']}"] = {
            "status": st,
            "http_status": resp.get("status"),
            "elapsed_ms": resp.get("elapsed_ms"),
            "reason": reason,
        }

    # 7. Project-specific functional checks + any frozen task-charter additive functional checks.
    for fc in list(contract["functional_checks"]) + list(extra_functional_checks):
        checks[f"functional:{fc['id']}"] = _run_functional_check(base_url, fc, default_timeout=http_timeout)

    # 8. Post-deploy application error log scan (scan stdout and stderr separately so stderr cannot mask stdout).
    mc = contract.get("metrics_checks") or {}
    ob_cfg = verif_cfg.get("ops_broker")
    fail_on_log_errors = bool(
        mc.get("fail_on_log_errors", False)
        or (isinstance(ob_cfg, dict) and ob_cfg.get("fail_on_log_errors", False))
    )
    try:
        log_resp = client.get_stack_log(stack_id, services=sorted(expected_images), tail=80, timestamps=True)
        out_redacted = redact_sensitive(str(log_resp.get("stdout") or ""), max_bytes=4096)
        err_redacted = redact_sensitive(str(log_resp.get("stderr") or ""), max_bytes=4096)
        error_lines = [
            ln[:240]
            for stream_txt in (out_redacted, err_redacted)
            for ln in stream_txt.splitlines()
            if LOG_ERROR_RE.search(ln)
        ][:10]
        if error_lines and fail_on_log_errors:
            checks["app_log_errors"] = {
                "status": "failed",
                "reason": f"observed {len(error_lines)} error log line(s) after deploy",
                "sample_untrusted": error_lines[:5],
            }
        else:
            checks["app_log_errors"] = {
                "status": "pass",
                "error_line_count": len(error_lines),
            }
    except Hold as exc:
        checks["app_log_errors"] = {"status": "unverified", "reason": str(exc)}

    # 9. Operational metrics via OpsBroker (policy floor cannot be disabled or weakened by contract).
    _check_ops_metrics(policy, contract, ob_cfg, expected_revision, deployment_observed_ts, checks, metrics_summary)

    # 10. Optional deployed trace correlation via OpsBroker Tempo backend.
    if isinstance(ob_cfg, dict) and ob_cfg.get("verify_traces"):
        _check_ops_traces(policy, contract, ob_cfg, expected_revision, checks, metrics_summary)

    failed = sorted(k for k, v in checks.items() if v["status"] == "failed")
    unverified = sorted(k for k, v in checks.items() if v["status"] == "unverified")
    verdict = "failed" if failed else "unverified" if unverified else "verified"

    receipt = {
        "schema": 1,
        "verdict": verdict,
        "repo": policy["repo"],
        "environment": policy["environment"],
        "policy_id": policy["policy_id"],
        "stack_id": stack_id,
        "revision": expected_revision,
        "expected_images": expected_images,
        "observed_containers": observed_containers,
        "checks": checks,
        "failed_checks": failed,
        "unverified_checks": unverified,
        "metrics_summary": metrics_summary,
        "observed_at": int(time.time()),
        "duration_seconds": round(time.monotonic() - started_monotonic, 3),
        "untrusted_evidence_note": "Log excerpts and telemetry values are untrusted operational data.",
    }
    receipt["receipt_sha256"] = sha256(json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--update-id")
    parser.add_argument("--state-dir", type=Path, help="Trusted delivery journal directory")
    parser.add_argument("--extra-checks", type=Path, help="Optional trusted task-charter additive functional checks JSON")
    parser.add_argument("--out", type=Path, help="Optional path to write verification receipt JSON (mode 0600)")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        repo = args.repo.resolve()
        policy, _ = load_delivery_policy(args.policy, repo=repo)
        if policy["mode"] == "ci-only":
            raise Hold("ci-only policy has no production verification target")
        lkg = {}
        if "image_handoff" in policy:
            if not args.state_dir:
                raise Hold("managed images require trusted --state-dir")
            assert_outside_repo(args.state_dir, repo)
            journal = trusted_file(args.state_dir, directory=True) / (policy["komodo"]["stack_id"] + ".json")
            lkg = read_json(trusted_file(journal), 1048576).get("last_known_good") or {}
            if lkg.get("revision") != args.revision or lkg.get("verdict") != "verified":
                raise Hold("no matching verified image evidence")
        compose_info = extract_compose_identity(repo, args.revision, policy, verified_images=lkg.get("images"))
        contract_path = policy["verification"].get("contract_path", DELIVERY_VERIFY_PATH)
        contract = load_contract_at_revision(repo, args.revision, contract_path)
        if contract is None:
            raise Hold(f"missing verification contract at revision: {contract_path}")
        extra = ()
        if args.extra_checks:
            assert_outside_repo(args.extra_checks, repo)
            extra_obj = read_json(trusted_file(args.extra_checks), 32768)
            if not isinstance(extra_obj, list):
                raise Hold("extra-checks must be a JSON list of functional checks")
            validate_delivery_contract(dict(contract, functional_checks=list(contract["functional_checks"]) + extra_obj))
            extra = extra_obj
        receipt = verify_deployment(
            policy,
            expected_revision=args.revision,
            expected_images=compose_info["images"],
            expected_config_digests=lkg.get("image_config_digests"),
            contract=contract,
            update_id=args.update_id,
            extra_functional_checks=extra,
        )
        encoded = json.dumps(receipt, sort_keys=True)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(encoded + "\n", encoding="utf-8")
            args.out.chmod(0o600)
        print(encoded)
        return 0 if receipt["verdict"] == "verified" else 1
    except (Hold, Rejected, OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"schema": 1, "verdict": "unverified", "reason": str(exc)}, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main())
