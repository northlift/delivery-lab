"""Closed-template, grant-scoped Grafana Tempo trace query engine for OpsBroker.

Executes only strictly parameterized TraceQL searches and trace-by-ID lookups
anchored to the caller's authorized (environment, service, revision) grant.
Never accepts raw TraceQL from callers, enforces response size/span caps,
verifies resource provenance on every returned batch, and redacts sensitive
attributes and token patterns before returning untrusted telemetry.
"""
import base64
import json
import math
from pathlib import Path
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request

from common import Hold, object_keys
from ops_snapshot import SERVICE
from otel_local import _exception_summary, decode_any_value, nano_to_sec, redact_text, sanitize_attrs

TEMPO_CAPABILITIES = ("trace_by_id", "trace_search")
MAX_TEMPO_WINDOW = 86400
MAX_TEMPO_BYTES = 524288
MAX_TRACE_SPANS = 64
MAX_SEARCH_LIMIT = 20

TRACE_ID_RE = re.compile(r"[0-9a-fA-F]{32}")
SPAN_ID_RE = re.compile(r"[0-9a-fA-F]{16}")
SPAN_NAME_RE = re.compile(r"[A-Za-z0-9_.:/ -]{1,96}")
VERIFY_RUN_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def validate_tempo_backend(tempo):
    """Validate operator-owned trusted Tempo backend configuration."""
    allowed = {"url", "auth", "max_window_seconds", "services"}
    if not isinstance(tempo, dict) or set(tempo) - allowed or not {"url", "auth"}.issubset(tempo):
        raise Hold("invalid tempo backend specification")
    parsed = urlsplit(str(tempo["url"]))
    if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.username or parsed.password:
        raise Hold("tempo backend URL must be explicit http(s) without embedded credentials")
    auth = tempo["auth"]
    if not isinstance(auth, dict) or auth.get("kind") not in ("none", "file", "openbao-kv"):
        raise Hold("unsupported tempo backend auth specification")
    if auth["kind"] == "none" and not object_keys(auth, "kind"):
        raise Hold("invalid tempo auth=none config")
    if auth["kind"] == "file" and (not object_keys(auth, "kind path") or not Path(str(auth["path"])).is_absolute()):
        raise Hold("tempo auth=file requires an absolute path")
    if auth["kind"] == "openbao-kv":
        allowed_ob = {"kind", "path", "field", "addr", "approle_dir", "token_cache"}
        if set(auth) - allowed_ob or not {"kind", "path", "field", "addr"}.issubset(auth):
            raise Hold("tempo auth=openbao-kv requires path, field, and addr")
        for opt_p in ("approle_dir", "token_cache"):
            if opt_p in auth and (not isinstance(auth[opt_p], str) or not Path(auth[opt_p]).is_absolute()):
                raise Hold(f"tempo auth=openbao-kv.{opt_p} must be an absolute path")
        a_parsed = urlsplit(str(auth["addr"]))
        if a_parsed.scheme not in ("http", "https") or not a_parsed.netloc or a_parsed.username or a_parsed.password:
            raise Hold("tempo auth=openbao-kv requires explicit http(s) addr without embedded credentials")
    if "max_window_seconds" in tempo:
        mw = tempo["max_window_seconds"]
        if type(mw) is not int or not 60 <= mw <= MAX_TEMPO_WINDOW:
            raise Hold("tempo max_window_seconds must be an integer between 60 and 86400")
    if "services" in tempo and tempo["services"] is not None:
        if not isinstance(tempo["services"], dict):
            raise Hold("tempo services map must be an object")
        for scope_key, entry in tempo["services"].items():
            if (not isinstance(scope_key, str) or ":" not in scope_key
                    or not isinstance(entry, dict) or not object_keys(entry, "service_names")
                    or not isinstance(entry["service_names"], list) or not entry["service_names"]
                    or len(entry["service_names"]) > 8
                    or any(not isinstance(s, str) or not SERVICE.fullmatch(s) for s in entry["service_names"])):
                raise Hold(f"invalid tempo service mapping for {scope_key}")


def _allowed_service_names(tempo_cfg, grant):
    scope_key = f"{grant['environment']}:{grant['service']}"
    mapping = (tempo_cfg.get("services") or {}).get(scope_key)
    if isinstance(mapping, dict) and mapping.get("service_names"):
        return list(dict.fromkeys(mapping["service_names"]))
    return [grant["service"]]


def _normalize_id(raw, expected_hex_len):
    if not isinstance(raw, str) or not raw:
        return ""
    cleaned = raw.strip()
    if 1 <= len(cleaned) <= expected_hex_len and re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        if len(cleaned) == expected_hex_len or (expected_hex_len == 32 and len(cleaned) >= 16):
            return cleaned.lower().zfill(expected_hex_len)
    try:
        decoded = base64.b64decode(cleaned, validate=True)
    except ValueError:
        return ""
    if len(decoded) * 2 == expected_hex_len:
        return decoded.hex()
    return ""


def _query_tempo_json(tempo_cfg, path, params, *, opener, auth_header_fn):
    base_url = str(tempo_cfg["url"]).rstrip("/")
    query = ("?" + urlencode(params)) if params else ""
    url = f"{base_url}{path}{query}"
    headers = {"Accept": "application/json"} | auth_header_fn(tempo_cfg["auth"])
    req = Request(url, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=4.0) as resp:
            if resp.status != 200:
                raise Hold(f"tempo query returned HTTP {resp.status}")
            raw = resp.read(MAX_TEMPO_BYTES + 1)
    except HTTPError as exc:
        if exc.code == 404:
            return None
        raise Hold(f"tempo query rejected with HTTP {exc.code}") from None
    except (URLError, OSError) as exc:
        raise Hold("tempo backend unavailable") from exc
    if len(raw) > MAX_TEMPO_BYTES:
        raise Hold("tempo response exceeded size limit")
    try:
        obj = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise Hold("invalid JSON from tempo backend") from exc
    if not isinstance(obj, dict):
        raise Hold("unexpected tempo response structure")
    return obj


def build_traceql(service_names, environment, revision, req):
    """Construct a closed, grant-anchored TraceQL expression from validated parameters."""
    if len(service_names) == 1:
        svc_clause = f'resource.service.name = "{service_names[0]}"'
    else:
        svc_clause = "(" + " || ".join(f'resource.service.name = "{s}"' for s in service_names) + ")"
    env_clause = f'(resource.deployment.environment.name = "{environment}" || resource.deployment.environment = "{environment}")'
    rev_clause = f'(resource.service.version = "{revision}" || resource.northlift.revision = "{revision}")'
    clauses = [svc_clause, env_clause, rev_clause]

    if req.get("errors_only") is True:
        clauses.append("status = error")
    elif "errors_only" in req and type(req["errors_only"]) is not bool:
        raise Hold("errors_only must be boolean")

    if "min_duration_ms" in req and req["min_duration_ms"] is not None:
        val = req["min_duration_ms"]
        if type(val) not in (int, float) or not math.isfinite(val) or not 0 <= val <= 600000:
            raise Hold("min_duration_ms must be between 0 and 600000")
        clauses.append(f"duration >= {int(round(val))}ms")

    if "span_name" in req and req["span_name"] is not None:
        sname = req["span_name"]
        if not isinstance(sname, str) or not SPAN_NAME_RE.fullmatch(sname):
            raise Hold("invalid span_name filter")
        clauses.append(f'name = "{sname}"')

    if "http_status_code" in req and req["http_status_code"] is not None:
        code = req["http_status_code"]
        if type(code) is not int or not 100 <= code <= 599:
            raise Hold("http_status_code must be an integer between 100 and 599")
        clauses.append(f"(span.http.response.status_code = {code} || span.http.status_code = {code})")

    if "verification_run_id" in req and req["verification_run_id"] is not None:
        vrun = req["verification_run_id"]
        if not isinstance(vrun, str) or not VERIFY_RUN_RE.fullmatch(vrun):
            raise Hold("invalid verification_run_id filter")
        clauses.append(
            f'(span.northlift.verification_run = "{vrun}" || resource.northlift.verification_run = "{vrun}")'
        )

    return "{ " + " && ".join(clauses) + " }"


SCOPE_RESOURCE_KEYS = frozenset({
    "service.name",
    "deployment.environment.name",
    "deployment.environment",
    "service.version",
    "northlift.revision",
    "northlift.verification_run",
})


def _extract_scope_attrs(raw_attrs):
    """Extract only scope/correlation resource keys from up to 128 OTLP attributes without MAX_ATTRS truncation."""
    found = {}
    if isinstance(raw_attrs, dict):
        items = list(raw_attrs.items())[:128]
    elif isinstance(raw_attrs, list):
        items = [
            (entry["key"], decode_any_value(entry.get("value")))
            for entry in raw_attrs[:128]
            if isinstance(entry, dict) and isinstance(entry.get("key"), str)
        ]
    else:
        return found
    for key, val in items:
        if key in SCOPE_RESOURCE_KEYS and isinstance(val, str):
            found[key] = val
    return found


def _batch_matches_scope(scope_attrs, allowed_services, environment, revision):
    svc = scope_attrs.get("service.name")
    env_matches = environment in (
        scope_attrs.get("deployment.environment.name"),
        scope_attrs.get("deployment.environment"),
    )
    rev_matches = revision in (
        scope_attrs.get("service.version"),
        scope_attrs.get("northlift.revision"),
    )
    return svc in allowed_services and env_matches and rev_matches


def _parse_trace_batches(payload, expected_tid, allowed_services, environment, revision):
    batches = payload.get("batches") or payload.get("resourceSpans") or []
    if not isinstance(batches, list):
        raise Hold("invalid trace batches from tempo")
    spans = []
    matched_services = set()
    verification_runs = set()
    truncated = False
    for batch in batches[:64]:
        if not isinstance(batch, dict):
            continue
        scope_attrs = _extract_scope_attrs((batch.get("resource") or {}).get("attributes", []))
        if not _batch_matches_scope(scope_attrs, allowed_services, environment, revision):
            continue
        svc = str(scope_attrs["service.name"])
        matched_services.add(svc)
        if isinstance(scope_attrs.get("northlift.verification_run"), str):
            verification_runs.add(scope_attrs["northlift.verification_run"])
        scope_list = batch.get("scopeSpans") or batch.get("instrumentationLibrarySpans") or []
        for ss in scope_list[:32]:
            if not isinstance(ss, dict):
                continue
            for sp in (ss.get("spans") or [])[:128]:
                if not isinstance(sp, dict):
                    continue
                if len(spans) >= MAX_TRACE_SPANS:
                    truncated = True
                    break
                tid = _normalize_id(sp.get("traceId"), 32)
                sid = _normalize_id(sp.get("spanId"), 16)
                if tid != expected_tid or not sid:
                    continue
                pid = _normalize_id(sp.get("parentSpanId"), 16) or None
                start_s = nano_to_sec(sp.get("startTimeUnixNano"), 0.0)
                end_s = nano_to_sec(sp.get("endTimeUnixNano"), start_s)
                dur_ms = max(0.0, round((end_s - start_s) * 1000.0, 3))
                status_obj = sp.get("status") if isinstance(sp.get("status"), dict) else {}
                raw_code = status_obj.get("code", 0)
                status_code = (
                    "ERROR" if raw_code in (2, "STATUS_CODE_ERROR", "ERROR")
                    else "OK" if raw_code in (1, "STATUS_CODE_OK", "OK")
                    else "UNSET"
                )
                err_msg = redact_text(status_obj.get("message", "")) if status_obj.get("message") else _exception_summary(sp)
                attrs = sanitize_attrs(sp.get("attributes", []))
                if isinstance(attrs.get("northlift.verification_run"), str):
                    verification_runs.add(attrs["northlift.verification_run"])
                spans.append({
                    "trace_id": tid,
                    "span_id": sid,
                    "parent_span_id": pid,
                    "service": svc,
                    "name": redact_text(sp.get("name", "span"))[:96],
                    "start": start_s,
                    "end": end_s,
                    "duration_ms": dur_ms,
                    "status": status_code,
                    "error_message": err_msg,
                    "attributes": attrs,
                })
    return spans, sorted(matched_services), sorted(verification_runs), truncated


def execute_tempo_capability(policy, grant, req, *, opener, auth_header_fn):
    """Execute trace_by_id or bounded parameterized trace_search against Tempo."""
    tempo_cfg = policy.get("tempo")
    if not isinstance(tempo_cfg, dict):
        raise Hold("tempo backend not configured in broker policy")
    allowed_services = _allowed_service_names(tempo_cfg, grant)
    environment = grant["environment"]
    revision = req["revision"]
    cap = req["capability"]

    if cap == "trace_by_id":
        raw_tid = req.get("trace_id")
        if not isinstance(raw_tid, str) or not TRACE_ID_RE.fullmatch(raw_tid):
            raise Hold("trace_by_id requires a 32-hex trace_id")
        tid = raw_tid.lower()
        payload = _query_tempo_json(tempo_cfg, f"/api/traces/{tid}", None, opener=opener, auth_header_fn=auth_header_fn)
        if payload is None:
            raise Hold("trace not found")
        spans, services, vruns, truncated = _parse_trace_batches(payload, tid, allowed_services, environment, revision)
        if not spans:
            raise Hold("trace does not match authorized service, environment, or revision")
        spans.sort(key=lambda s: (s["start"], s["parent_span_id"] is not None))
        total_ms = round((max(s["end"] for s in spans) - min(s["start"] for s in spans)) * 1000.0, 3)
        total_ms = round(max([total_ms] + [s["duration_ms"] for s in spans]), 3)
        slowest = max(spans, key=lambda s: s["duration_ms"])
        error_spans = [
            {"service": s["service"], "name": s["name"], "span_id": s["span_id"],
             "duration_ms": s["duration_ms"], "error_message": s["error_message"],
             "attributes": s["attributes"]}
            for s in spans if s["status"] == "ERROR"
        ]
        return {
            "trace_id": tid,
            "environment": environment,
            "services": services,
            "revision": revision,
            "span_count": len(spans),
            "truncated": truncated,
            "duration_ms": total_ms,
            "has_error": bool(error_spans),
            "error_components": sorted({s["service"] for s in error_spans}),
            "slowest_span": {"service": slowest["service"], "name": slowest["name"], "duration_ms": slowest["duration_ms"]},
            "error_spans": error_spans[:8],
            "verification_run_ids": vruns[:8],
            "spans": spans,
        }

    if cap == "trace_search":
        limit = req.get("limit", 10)
        if type(limit) is not int or not 1 <= limit <= MAX_SEARCH_LIMIT:
            raise Hold(f"limit must be an integer between 1 and {MAX_SEARCH_LIMIT}")
        traceql = build_traceql(allowed_services, environment, revision, req)
        params = {"q": traceql, "start": str(req["start"]), "end": str(req["end"]), "limit": str(limit)}
        payload = _query_tempo_json(tempo_cfg, "/api/search", params, opener=opener, auth_header_fn=auth_header_fn)
        if payload is None:
            raise Hold("tempo search endpoint unavailable")
        raw_traces = payload.get("traces") or []
        if not isinstance(raw_traces, list):
            raise Hold("invalid traces list from tempo search")
        out = []
        for item in raw_traces[:limit]:
            if not isinstance(item, dict):
                continue
            tid = _normalize_id(str(item.get("traceID") or ""), 32)
            if not tid:
                continue
            root_svc = redact_text(item.get("rootServiceName") or "")[:64]
            root_name = redact_text(item.get("rootTraceName") or "")[:96]
            dur_ms = item.get("durationMs", 0)
            try:
                dur_val = round(float(dur_ms), 3) if dur_ms is not None else 0.0
                if not math.isfinite(dur_val):
                    dur_val = 0.0
            except (ValueError, TypeError):
                dur_val = 0.0
            span_set = item.get("spanSet") if isinstance(item.get("spanSet"), dict) else {}
            matched = span_set.get("matched", len(span_set.get("spans") or []))
            out.append({
                "trace_id": tid,
                "root_service": root_svc,
                "root_name": root_name,
                "start_time": nano_to_sec(item.get("startTimeUnixNano"), 0.0),
                "duration_ms": dur_val,
                "matched_spans": int(matched) if isinstance(matched, int) else 0,
            })
        return {
            "environment": environment,
            "service": grant["service"],
            "revision": revision,
            "trace_count": len(out),
            "traces": out,
        }

    raise Hold("unsupported tempo capability")
