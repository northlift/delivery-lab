#!/usr/bin/env python3
"""Minimal, fail-closed Komodo 2.3.4 HTTP client and log/container sanitizer.

Shared by delivery orchestration, production verification, ops_broker, and
ops_bootstrap. Never follows HTTP redirects, never uses ambient proxies, strips
container environment secrets on inspect, and redacts sensitive log patterns.
"""
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "ci"))
sys.path.insert(0, str(ROOT_DIR / "tools"))

from common import Hold, read_json
from delivery_policy import OID_RE, REVISION_LABEL, trusted_file

MAX_KOMODO_BYTES = 4 * 1024 * 1024
ALLOWED_CONTAINER_LABELS = (
    REVISION_LABEL,
    "com.docker.compose.project",
    "com.docker.compose.service",
    "com.docker.compose.container-number",
    "com.docker.compose.image",
    "org.opencontainers.image.revision",
    "org.opencontainers.image.version",
)

# Sensitive-data scrubbing patterns applied to all untrusted operational logs/errors.
_SECRET_PATTERNS = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^:@/\s\"']+):([^@/\s\"']+)@"), r"\1[REDACTED]:[REDACTED]@"),
    (re.compile(r"(?i)(\"?authorization\"?\s*[:=]\s*[\"']?(?:bearer|basic|token)\s+)[^\s\"'`,;}{]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b((?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\"?(?:x-api-key|x-api-secret|api[_-]?key|api[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|session[_-]?id|password|passwd|secret|token|cookie|set-cookie)\"?\s*[:=]\s*[\"']?)[^\s\"'`,;&}{]+"), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|(?:hvs|hvb|s)\.[A-Za-z0-9._-]{12,})\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), "[REDACTED_KEY]"),
)


def redact_sensitive(text, *, max_bytes=16384):
    """Scrub secret-like material, strip control chars (except newline/tab), and cap byte length."""
    if not isinstance(text, str):
        return ""
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", cleaned)
    for pattern, repl in _SECRET_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    encoded = cleaned.encode("utf-8", errors="replace")
    if len(encoded) > max_bytes:
        # Keep the tail of logs (most recent errors) when truncating.
        encoded = b"[...truncated...]\n" + encoded[-(max_bytes - 18):]
        cleaned = encoded.decode("utf-8", errors="replace")
    return cleaned


def sanitize_container_inspect(inspect_obj, *, service_name=None):
    """Project Docker/Komodo container inspect JSON onto a strict, secret-free allowlist.

    NEVER returns Config.Env, Mounts, Args, Entrypoint, or arbitrary labels.
    """
    if not isinstance(inspect_obj, dict):
        raise Hold("invalid container inspect response")
    state = inspect_obj.get("State") or {}
    health = state.get("Health") or {}
    config = inspect_obj.get("Config") or {}
    raw_labels = config.get("Labels") or {}
    safe_labels = {
        k: str(raw_labels[k])[:256]
        for k in ALLOWED_CONTAINER_LABELS
        if isinstance(raw_labels, dict) and k in raw_labels and raw_labels[k] is not None
    }
    health_log = health.get("Log") or []
    last_health_exit = None
    if isinstance(health_log, list) and health_log:
        last_item = health_log[-1]
        if isinstance(last_item, dict) and type(last_item.get("ExitCode")) is int:
            last_health_exit = last_item["ExitCode"]
    return {
        "service": service_name or safe_labels.get("com.docker.compose.service"),
        "container_id": str(inspect_obj.get("Id") or "")[:64],
        "name": str(inspect_obj.get("Name") or "").lstrip("/")[:128],
        "status": str(state.get("Status") or "unknown")[:32],
        "running": bool(state.get("Running", False)),
        "restarting": bool(state.get("Restarting", False)),
        "oom_killed": bool(state.get("OOMKilled", False)),
        "dead": bool(state.get("Dead", False)),
        "exit_code": state.get("ExitCode") if type(state.get("ExitCode")) is int else None,
        "restart_count": inspect_obj.get("RestartCount") if type(inspect_obj.get("RestartCount")) is int else 0,
        "started_at": str(state.get("StartedAt") or "")[:64],
        "health_status": str(health.get("Status") or "none")[:32],
        "health_failing_streak": health.get("FailingStreak") if type(health.get("FailingStreak")) is int else 0,
        "last_health_exit_code": last_health_exit,
        "image_config_digest": str(inspect_obj.get("Image") or "")[:128],
        "image_reference": str(config.get("Image") or "")[:256],
        "deployed_revision": safe_labels.get(REVISION_LABEL),
        "labels": safe_labels,
    }


def sanitize_update_record(update_obj, *, max_stage_bytes=2048):
    """Return a bounded, secret-redacted projection of a Komodo Update object."""
    if not isinstance(update_obj, dict):
        raise Hold("invalid Komodo update record")
    oid = update_obj.get("_id")
    if isinstance(oid, dict):
        oid = oid.get("$oid")
    elif not oid:
        oid = update_obj.get("id")
    stages = []
    for log_row in (update_obj.get("logs") or [])[:24]:
        if not isinstance(log_row, dict):
            continue
        stages.append({
            "stage": str(log_row.get("stage") or "")[:128],
            "success": bool(log_row.get("success", False)),
            "start_ts": log_row.get("start_ts"),
            "end_ts": log_row.get("end_ts"),
            "stdout": redact_sensitive(str(log_row.get("stdout") or ""), max_bytes=max_stage_bytes),
            "stderr": redact_sensitive(str(log_row.get("stderr") or ""), max_bytes=max_stage_bytes),
        })
    return {
        "update_id": str(oid or "")[:64],
        "operation": str(update_obj.get("operation") or "")[:64],
        "status": str(update_obj.get("status") or "")[:32],
        "success": bool(update_obj.get("success", False)),
        "target": update_obj.get("target") if isinstance(update_obj.get("target"), dict) else None,
        "start_ts": update_obj.get("start_ts"),
        "end_ts": update_obj.get("end_ts"),
        "stages": stages,
    }


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise Hold("unexpected HTTP redirect from Komodo")


def _extract_oid(value):
    if isinstance(value, dict):
        oid = value.get("_id", value.get("id"))
        if isinstance(oid, dict):
            return oid.get("$oid")
        return oid if isinstance(oid, str) else None
    return value if isinstance(value, str) else None


class KomodoClient:
    """Strict, no-redirect client for Komodo 2.3.4 Core HTTP RPC API."""

    def __init__(self, base_url, auth_cfg):
        parsed = urlsplit(str(base_url))
        if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.username or parsed.password:
            raise Hold("Komodo URL must be explicit http(s) without embedded credentials")
        self.base_url = str(base_url).rstrip("/")
        self.auth_cfg = auth_cfg
        self._opener = build_opener(ProxyHandler({}), _NoRedirect())
        self._cached_jwt = None

    def _auth_headers(self):
        from openbao_auth import kv_get, resolve_token, validate_secret_header_value
        kind = self.auth_cfg["kind"]
        if kind == "inline":
            key = self.auth_cfg.get("key")
            secret = self.auth_cfg.get("secret")
            if not isinstance(key, str) or not key or not isinstance(secret, str) or not secret:
                raise Hold("inline Komodo credentials missing key/secret")
            return {
                "X-Api-Key": validate_secret_header_value(key, label="Komodo API key"),
                "X-Api-Secret": validate_secret_header_value(secret, label="Komodo API secret"),
            }
        if kind == "file":
            creds = read_json(trusted_file(Path(self.auth_cfg["path"]), secret=True), 4096)
            key = creds.get("key") if isinstance(creds, dict) else None
            secret = creds.get("secret") if isinstance(creds, dict) else None
            if not isinstance(key, str) or not key or not isinstance(secret, str) or not secret:
                raise Hold("Komodo API key file missing key/secret")
            return {
                "X-Api-Key": validate_secret_header_value(key, label="Komodo API key"),
                "X-Api-Secret": validate_secret_header_value(secret, label="Komodo API secret"),
            }
        if kind == "openbao-kv":
            addr = str(self.auth_cfg["addr"])
            approle_dir = Path(self.auth_cfg["approle_dir"]) if self.auth_cfg.get("approle_dir") else None
            token_cache = Path(self.auth_cfg["token_cache"]) if self.auth_cfg.get("token_cache") else None
            tok = resolve_token(addr, approle_dir=approle_dir, token_cache_file=token_cache)
            data = kv_get(addr, tok, str(self.auth_cfg["path"]))
            key = data.get(str(self.auth_cfg["key_field"]))
            secret = data.get(str(self.auth_cfg["secret_field"]))
            if not isinstance(key, str) or not key or not isinstance(secret, str) or not secret:
                raise Hold("OpenBao Komodo credential fields missing")
            return {
                "X-Api-Key": validate_secret_header_value(key, label="Komodo API key"),
                "X-Api-Secret": validate_secret_header_value(secret, label="Komodo API secret"),
            }
        if kind == "env-file-login":
            if self._cached_jwt is None:
                path = trusted_file(Path(self.auth_cfg["path"]), secret=True)
                username = "northlift"
                password = None
                for line in path.read_text(encoding="utf-8").splitlines():
                    if line.startswith("KOMODO_INIT_ADMIN_USERNAME="):
                        username = line.partition("=")[2].strip().strip("\"'")
                    elif line.startswith("KOMODO_INIT_ADMIN_PASSWORD="):
                        password = line.partition("=")[2].strip().strip("\"'")
                if not password:
                    raise Hold("Komodo env login file missing password")
                resp = self._raw_call("auth/login", "LoginLocalUser", {"username": username, "password": password}, headers={})
                jwt = (resp.get("data") or {}).get("jwt") if isinstance(resp, dict) else None
                if not isinstance(jwt, str) or not jwt:
                    raise Hold("Komodo login did not return JWT")
                self._cached_jwt = validate_secret_header_value(jwt, label="Komodo JWT")
            return {"Authorization": self._cached_jwt}
        raise Hold(f"unsupported Komodo auth kind: {kind}")

    def _raw_call(self, route, kind, params, *, headers, timeout=30):
        req_headers = {"Content-Type": "application/json", "Accept": "application/json"} | headers
        body = json.dumps({"type": kind, "params": params}).encode("utf-8")
        req = Request(f"{self.base_url}/{route.lstrip('/')}", data=body, headers=req_headers, method="POST")
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                raw = resp.read(MAX_KOMODO_BYTES + 1)
        except HTTPError as exc:
            err_detail = ""
            try:
                err_raw = exc.read(512)
                parsed_err = json.loads(err_raw) if err_raw else {}
                if isinstance(parsed_err, dict) and isinstance(parsed_err.get("error"), str):
                    err_detail = ": " + redact_sensitive(parsed_err["error"], max_bytes=200)
            except (OSError, ValueError, HTTPException):
                pass
            finally:
                try:
                    exc.close()
                except OSError:
                    pass
            raise Hold(f"Komodo {route}/{kind} returned HTTP {exc.code}{err_detail}") from None
        except (URLError, OSError, HTTPException, ValueError):
            raise Hold(f"Komodo {route}/{kind} unreachable") from None
        if len(raw) > MAX_KOMODO_BYTES:
            raise Hold("Komodo response exceeded size limit")
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except ValueError:
            raise Hold(f"Komodo {route}/{kind} returned non-JSON payload") from None

    def call(self, route, kind, params, *, timeout=30):
        return self._raw_call(route, kind, params, headers=self._auth_headers(), timeout=timeout)

    def get_stack(self, stack_id):
        return self.call("read", "GetStack", {"stack": stack_id})

    def list_stack_services(self, stack_id):
        return self.call("read", "ListStackServices", {"stack": stack_id})

    def inspect_stack_container(self, stack_id, service):
        return self.call("read", "InspectStackContainer", {"stack": stack_id, "service": service})

    def get_stack_log(self, stack_id, *, services=None, tail=100, timestamps=True):
        bounded_tail = max(1, min(int(tail), 200))
        return self.call("read", "GetStackLog", {
            "stack": stack_id,
            "services": list(services or []),
            "tail": bounded_tail,
            "timestamps": bool(timestamps),
        })

    def list_updates(self, *, target_type="Stack", target_id=None, page=0):
        query = {}
        if target_id is not None:
            query["target"] = {"type": target_type, "id": target_id}
        res = self.call("read", "ListUpdates", {"query": query, "page": int(page)})
        if isinstance(res, dict) and isinstance(res.get("updates"), list):
            return res["updates"]
        return res if isinstance(res, list) else []

    def get_update(self, update_id):
        return self.call("read", "GetUpdate", {"id": update_id})

    def update_stack(self, stack_id, config):
        return self.call("write", "UpdateStack", {"id": stack_id, "config": config})

    def deploy_stack(self, stack_id):
        return self.call("execute", "DeployStack", {"stack": stack_id}, timeout=75)

    def wait_for_deploy(self, stack_id, update, *, timeout=120):
        oid = _extract_oid(update)
        if not oid or not OID_RE.fullmatch(oid):
            raise Hold("invalid Komodo deployment update ID")
        if (update.get("operation") != "DeployStack"
                or update.get("target") != {"type": "Stack", "id": stack_id}):
            raise Hold("unexpected Komodo deployment update target or operation")
        deadline = time.monotonic() + timeout
        current = update
        while current.get("status") in ("Queued", "InProgress"):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Hold("Komodo deployment update timed out")
            time.sleep(min(1.0, remaining))
            current = self.get_update(oid)
            if (_extract_oid(current) != oid
                    or current.get("operation") != "DeployStack"
                    or current.get("target") != {"type": "Stack", "id": stack_id}):
                raise Hold("Komodo deployment update identity drifted")
        return sanitize_update_record(current)
