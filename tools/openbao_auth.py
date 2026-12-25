#!/usr/bin/env python3
"""Minimal, fail-closed OpenBao HTTP v1 client for AppRole auth, renewal, and KV v2.

Designed for separately trusted operator/broker/delivery services:
  - Uses explicit http(s) URLs with proxy bypass and redirect refusal.
  - Authenticates via AppRole (`role-id` + `secret-id` in mode-0600/0700 files)
    or an existing `BAO_TOKEN` / `BAO_TOKEN_PATH`.
  - Automatically renews cached short-lived tokens (`lookup-self` + `renew-self`)
    and re-authenticates via AppRole when expired or non-renewable.
  - Never prints tokens, secret IDs, or KV secret values to stdout/stderr.
"""
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "ci"))
sys.path.insert(0, str(ROOT_DIR / "tools"))

from common import Hold
from delivery_policy import trusted_file

MAX_OPENBAO_BYTES = 131072
KV_SEG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
MOUNT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise Hold("unexpected HTTP redirect from OpenBao")


def _validate_addr(addr: str) -> str:
    parsed = urlsplit(str(addr))
    if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.username or parsed.password:
        raise Hold("OpenBao addr must be explicit http(s) without embedded credentials")
    return str(addr).rstrip("/")


def normalize_kv_v2_path(kv_path: str) -> tuple[str, str]:
    """Split a KV v2 path (with or without '/data/') into (mount, sub_path)."""
    if not isinstance(kv_path, str):
        raise Hold("OpenBao KV path must be a string")
    parts = [p for p in kv_path.strip("/").split("/") if p]
    if len(parts) < 2 or not MOUNT_RE.fullmatch(parts[0]):
        raise Hold("OpenBao KV v2 path must include mount and secret path")
    mount = parts[0]
    rest = parts[2:] if len(parts) >= 3 and parts[1] in ("data", "metadata") else parts[1:]
    if not rest or any(not KV_SEG_RE.fullmatch(seg) or seg in (".", "..") for seg in rest):
        raise Hold("OpenBao KV v2 path contains invalid segment")
    return mount, "/".join(rest)


def _opener(ca_bundle: Path | None = None):
    handlers = [ProxyHandler({}), _NoRedirect()]
    if ca_bundle is not None:
        handlers.append(HTTPSHandler(context=ssl.create_default_context(cafile=str(ca_bundle))))
    return build_opener(*handlers)


def validate_secret_header_value(value: str, *, label: str = "credential") -> str:
    """Reject empty, whitespace-containing, or control-character credential values before HTTP/Git use."""
    if not isinstance(value, str) or not value or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value):
        raise Hold(f"invalid {label} format")
    return value


def _http_json(
    addr: str,
    method: str,
    api_path: str,
    *,
    token: str | None = None,
    payload: dict | None = None,
    timeout: float = 8.0,
    ca_bundle: Path | None = None,
) -> tuple[int, dict]:
    base = _validate_addr(addr)
    headers = {"Accept": "application/json"}
    if token is not None:
        headers["X-Vault-Token"] = validate_secret_header_value(token, label="OpenBao token")
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = Request(f"{base}{api_path}", data=data, headers=headers, method=method)
    try:
        with _opener(ca_bundle).open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_OPENBAO_BYTES + 1)
            status = resp.status
    except HTTPError as exc:
        code = exc.code
        try:
            exc.close()
        except OSError:
            pass
        return code, {}
    except (URLError, OSError, HTTPException, ValueError):
        raise Hold(f"OpenBao request {method} {api_path} unreachable") from None
    if len(raw) > MAX_OPENBAO_BYTES:
        raise Hold("OpenBao response exceeded size limit")
    if not raw.strip():
        return status, {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        raise Hold("OpenBao returned invalid JSON") from None
    if not isinstance(parsed, dict):
        raise Hold("OpenBao returned unexpected JSON structure")
    return status, parsed


def _write_private_text(path: Path, text: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    trusted_file(path.parent, directory=True)
    if path.exists() or path.is_symlink():
        trusted_file(path, secret=True)
    tmp = path.with_name(f".{path.name}.tmp-{secrets.token_hex(6)}")
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def login_approle(
    addr: str,
    *,
    role_id_file: Path,
    secret_id_file: Path,
    mount: str = "approle",
    ca_bundle: Path | None = None,
) -> dict:
    """Authenticate to OpenBao AppRole and return short-lived token metadata."""
    if not MOUNT_RE.fullmatch(mount):
        raise Hold("invalid OpenBao AppRole mount name")
    role_id = validate_secret_header_value(
        trusted_file(role_id_file, secret=True).read_text(encoding="utf-8").strip(),
        label="OpenBao role-id",
    )
    secret_id = validate_secret_header_value(
        trusted_file(secret_id_file, secret=True).read_text(encoding="utf-8").strip(),
        label="OpenBao secret-id",
    )
    status, body = _http_json(
        addr, "POST", f"/v1/auth/{mount}/login",
        payload={"role_id": role_id, "secret_id": secret_id},
        ca_bundle=ca_bundle,
    )
    auth = body.get("auth") if status == 200 else None
    client_token = auth.get("client_token") if isinstance(auth, dict) else None
    if not isinstance(client_token, str) or not client_token:
        raise Hold(f"OpenBao AppRole login failed (HTTP {status})")
    validate_secret_header_value(client_token, label="OpenBao token")
    return {
        "token": client_token,
        "lease_duration": int(auth.get("lease_duration") or 0),
        "renewable": bool(auth.get("renewable", False)),
        "policies": list(auth.get("policies") or ()),
    }


def lookup_self(addr: str, token: str, *, ca_bundle: Path | None = None) -> dict | None:
    """Inspect current OpenBao token TTL/renewability; return None if invalid/expired."""
    status, body = _http_json(addr, "GET", "/v1/auth/token/lookup-self", token=token, ca_bundle=ca_bundle)
    if status != 200 or not isinstance(body.get("data"), dict):
        return None
    data = body["data"]
    return {
        "ttl": int(data.get("ttl") or 0),
        "renewable": bool(data.get("renewable", False)),
        "policies": list(data.get("policies") or ()),
        "display_name": str(data.get("display_name") or ""),
    }


def renew_self(addr: str, token: str, *, increment: int | None = None, ca_bundle: Path | None = None) -> dict | None:
    """Renew current OpenBao token lease; return updated metadata or None on failure."""
    payload = {"increment": int(increment)} if increment is not None else {}
    status, body = _http_json(
        addr, "POST", "/v1/auth/token/renew-self",
        token=token, payload=payload, ca_bundle=ca_bundle,
    )
    auth = body.get("auth") if status == 200 else None
    if not isinstance(auth, dict):
        return None
    return {
        "lease_duration": int(auth.get("lease_duration") or 0),
        "renewable": bool(auth.get("renewable", False)),
        "policies": list(auth.get("policies") or ()),
    }


def revoke_self(addr: str, token: str, *, ca_bundle: Path | None = None) -> bool:
    """Revoke the supplied OpenBao token immediately."""
    status, _ = _http_json(addr, "POST", "/v1/auth/token/revoke-self", token=token, ca_bundle=ca_bundle)
    return status in (200, 204)


def _try_cached_token(addr: str, token_cache: Path | None, min_ttl: int, ca_bundle: Path | None) -> str | None:
    if token_cache is None:
        return None
    if not (token_cache.exists() or token_cache.is_symlink()):
        return None
    # Fail closed if the cache file is a symlink or has unsafe ownership/permissions.
    cached = trusted_file(token_cache, secret=True).read_text(encoding="utf-8").strip()
    if not cached:
        return None
    try:
        validate_secret_header_value(cached, label="OpenBao token")
    except Hold:
        return None
    info = lookup_self(addr, cached, ca_bundle=ca_bundle)
    if info is None:
        return None
    if info["ttl"] >= min_ttl:
        return cached
    if info["renewable"] and info["ttl"] > 0:
        renewed = renew_self(addr, cached, ca_bundle=ca_bundle)
        if renewed and renewed["lease_duration"] >= min_ttl:
            return cached
    return None


def resolve_token(
    addr: str,
    *,
    approle_dir: Path | None = None,
    token_cache_file: Path | None = None,
    min_ttl: int = 120,
    mount: str = "approle",
    ca_bundle: Path | None = None,
) -> str:
    """Resolve a valid OpenBao token via AppRole (with renewal) or BAO_TOKEN/BAO_TOKEN_PATH."""
    if approle_dir is not None:
        adir = trusted_file(Path(approle_dir), directory=True)
        cache_path = Path(token_cache_file) if token_cache_file is not None else None
        reused = _try_cached_token(addr, cache_path, min_ttl, ca_bundle)
        if reused:
            return reused
        fresh = login_approle(
            addr,
            role_id_file=adir / "role-id",
            secret_id_file=adir / "secret-id",
            mount=mount,
            ca_bundle=ca_bundle,
        )
        if cache_path is not None:
            _write_private_text(cache_path, fresh["token"] + "\n")
        return fresh["token"]
    env_tok = os.environ.get("BAO_TOKEN", "").strip()
    if env_tok:
        return validate_secret_header_value(env_tok, label="OpenBao token")
    tok_path = os.environ.get("BAO_TOKEN_PATH", "").strip()
    if tok_path:
        tok = trusted_file(Path(tok_path), secret=True).read_text(encoding="utf-8").strip()
        if tok:
            return validate_secret_header_value(tok, label="OpenBao token")
    raise Hold("OpenBao token unavailable: configure approle_dir, BAO_TOKEN_PATH, or BAO_TOKEN")


def kv_get_optional(addr: str, token: str, kv_path: str, *, ca_bundle: Path | None = None) -> dict | None:
    """Read a KV v2 secret record; return None on HTTP 404, raise Hold on all other errors."""
    mount, sub = normalize_kv_v2_path(kv_path)
    status, body = _http_json(addr, "GET", f"/v1/{mount}/data/{sub}", token=token, ca_bundle=ca_bundle)
    if status == 404:
        return None
    if status != 200:
        raise Hold(f"OpenBao KV get failed (HTTP {status})")
    outer = body.get("data")
    data = outer.get("data") if isinstance(outer, dict) else None
    if not isinstance(data, dict):
        raise Hold("OpenBao KV v2 record missing data payload")
    return data


def kv_get(addr: str, token: str, kv_path: str, *, ca_bundle: Path | None = None) -> dict:
    """Read a KV v2 secret record and return its data mapping."""
    mount, sub = normalize_kv_v2_path(kv_path)
    status, body = _http_json(addr, "GET", f"/v1/{mount}/data/{sub}", token=token, ca_bundle=ca_bundle)
    if status != 200:
        raise Hold(f"OpenBao KV get failed (HTTP {status})")
    outer = body.get("data")
    data = outer.get("data") if isinstance(outer, dict) else None
    if not isinstance(data, dict):
        raise Hold("OpenBao KV v2 secret payload missing data object")
    return data


def kv_put(
    addr: str,
    token: str,
    kv_path: str,
    data: dict,
    *,
    cas: int | None = None,
    ca_bundle: Path | None = None,
) -> dict:
    """Write a KV v2 secret record (never exposing values in argv or logs)."""
    if not isinstance(data, dict) or not data:
        raise Hold("OpenBao KV put requires non-empty data mapping")
    mount, sub = normalize_kv_v2_path(kv_path)
    payload = {"data": data}
    if cas is not None:
        payload["options"] = {"cas": int(cas)}
    status, body = _http_json(
        addr, "POST", f"/v1/{mount}/data/{sub}",
        token=token, payload=payload, ca_bundle=ca_bundle,
    )
    if status not in (200, 204):
        raise Hold(f"OpenBao KV put failed (HTTP {status})")
    meta = body.get("data") if isinstance(body.get("data"), dict) else {}
    return {"version": meta.get("version"), "created_time": meta.get("created_time")}


def kv_delete(addr: str, token: str, kv_path: str, *, ca_bundle: Path | None = None) -> bool:
    """Soft-delete latest KV v2 secret version (returns True on 200/204)."""
    mount, sub = normalize_kv_v2_path(kv_path)
    status, _ = _http_json(addr, "DELETE", f"/v1/{mount}/data/{sub}", token=token, ca_bundle=ca_bundle)
    return status in (200, 204)
