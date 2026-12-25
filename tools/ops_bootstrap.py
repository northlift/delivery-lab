#!/usr/bin/env python3
"""Programmatic, zero-secret-leakage credential and policy bootstrap for OpsBroker.

Generates short-lived scoped broker tokens in memory, stores ONLY SHA-256 digests
in the trusted mode-0600 broker policy, optionally writes secrets to OpenBao KV v2
over the OpenBao HTTP v1 API (never CLI args, stdout, or logs), provisions
least-privilege Komodo 2.3.4 read-only Service Users (Read + [Logs, Inspect] on
one Stack ID), and verifies Grafana admin recovery credentials before allowing
anonymous-Admin removal.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "ci"))
sys.path.insert(0, str(ROOT_DIR / "tools"))

from common import Hold, read_json
from delivery_policy import OID_RE, trusted_file
from komodo_client import KomodoClient
from safe_files import private
from openbao_auth import (
    kv_delete, kv_get, kv_get_optional, kv_put, login_approle, lookup_self, renew_self, resolve_token, revoke_self,
)
from ops_broker import ALL_CAPABILITIES, validate_policy


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = build_opener(ProxyHandler({}), _NoRedirect())


def _write_private(path: Path, data: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    trusted_file(path.parent, directory=True)
    tmp = path.with_name(f".{path.name}.tmp-{secrets.token_hex(6)}")
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def write_secret_to_openbao(
    kv_path: str,
    payload: dict,
    *,
    addr: str,
    approle_dir: Path | None = None,
    token_cache: Path | None = None,
) -> dict:
    """Write secret JSON to OpenBao KV v2 over HTTP — never via CLI arguments or stdout."""
    tok = resolve_token(addr, approle_dir=approle_dir, token_cache_file=token_cache)
    return kv_put(addr, tok, kv_path, payload)


def read_secret_from_openbao(
    kv_path: str,
    *,
    addr: str,
    approle_dir: Path | None = None,
    token_cache: Path | None = None,
) -> dict:
    """Read a KV v2 secret from OpenBao over HTTP."""
    tok = resolve_token(addr, approle_dir=approle_dir, token_cache_file=token_cache)
    return kv_get(addr, tok, kv_path)


def provision_grant(
    *,
    policy_path: Path,
    token_out_path: Path | None,
    openbao_kv_path: str | None,
    openbao_addr: str,
    backend_url: str | None,
    backend_auth: dict | None,
    grant_id: str,
    environment: str,
    service: str,
    capabilities: list[str],
    max_window_seconds: int = 300,
    ttl_seconds: int = 3600,
    komodo_cfg: dict | None = None,
    tempo_cfg: dict | None = None,
    audit_log_path: str | None = None,
    merge_existing: bool = False,
    openbao_approle_dir: Path | None = None,
    openbao_token_cache: Path | None = None,
) -> dict:
    """Generate a scoped broker token programmatically without printing it."""
    if not 60 <= ttl_seconds <= 86400:
        raise Hold("token TTL must be between 60 and 86400 seconds")
    if token_out_path is None and openbao_kv_path is None:
        raise Hold("specify --token-out and/or --openbao-kv-path to persist generated credential")
    raw_token = secrets.token_urlsafe(32)
    token_sha256 = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now = int(time.time())
    expires = now + ttl_seconds

    new_grant = {
        "id": grant_id,
        "token_sha256": token_sha256,
        "environment": environment,
        "service": service,
        "capabilities": capabilities,
        "max_window_seconds": max_window_seconds,
        "expires": expires,
    }

    if merge_existing and policy_path.exists():
        policy = read_json(private(policy_path), 65536)
        grants = [g for g in policy.get("grants", []) if g.get("id") != grant_id and g.get("expires", 0) > now]
        grants.append(new_grant)
        policy["grants"] = grants
        if backend_url is not None:
            policy["backend"] = {"kind": "prometheus-http", "url": backend_url, "auth": backend_auth or {"kind": "none"}}
        if komodo_cfg is not None:
            prev_k = policy.get("komodo")
            if isinstance(prev_k, dict) and isinstance(prev_k.get("stacks"), dict):
                merged_stacks = dict(prev_k["stacks"])
                merged_stacks.update(komodo_cfg.get("stacks") or {})
                merged_k = dict(prev_k)
                merged_k["url"] = komodo_cfg["url"]
                if "auth" in komodo_cfg and "auth" not in prev_k:
                    merged_k["auth"] = komodo_cfg["auth"]
                merged_k["stacks"] = merged_stacks
                policy["komodo"] = merged_k
            else:
                policy["komodo"] = komodo_cfg
        if tempo_cfg is not None:
            policy["tempo"] = tempo_cfg
        if audit_log_path is not None:
            policy["audit_log"] = audit_log_path
    else:
        policy = {"schema": 1, "grants": [new_grant]}
        if backend_url is not None:
            policy["backend"] = {
                "kind": "prometheus-http",
                "url": backend_url,
                "auth": backend_auth or {"kind": "none"},
            }
        if komodo_cfg is not None:
            policy["komodo"] = komodo_cfg
        if tempo_cfg is not None:
            policy["tempo"] = tempo_cfg
        if audit_log_path is not None:
            policy["audit_log"] = audit_log_path

    validate_policy(policy)
    stored_in = []
    if openbao_kv_path is not None:
        kv_payload = {
            "grant_id": grant_id,
            "environment": environment,
            "service": service,
            "capabilities": capabilities,
            "token_sha256": token_sha256,
            "expires": expires,
        }
        if token_out_path is None:
            kv_payload["token"] = raw_token
        if backend_url is not None:
            kv_payload["backend_url"] = backend_url
        write_secret_to_openbao(
            openbao_kv_path, kv_payload, addr=openbao_addr,
            approle_dir=openbao_approle_dir, token_cache=openbao_token_cache,
        )
        stored_in.append("openbao-kv")
    if token_out_path is not None:
        _write_private(token_out_path, raw_token + "\n")
        stored_in.append("private-file")
    _write_private(policy_path, json.dumps(policy, indent=2, sort_keys=True) + "\n")
    return {
        "schema": 1,
        "status": "provisioned",
        "grant_id": grant_id,
        "environment": environment,
        "service": service,
        "capabilities": capabilities,
        "expires": expires,
        "token_sha256_prefix": token_sha256[:12],
        "stored_in": stored_in,
        "policy_path": str(policy_path),
    }


def provision_komodo_reader(
    *,
    komodo_url: str,
    admin_auth: dict,
    username: str,
    stack_id: str,
    key_name: str,
    key_out_path: Path | None,
    openbao_kv_path: str | None = None,
    openbao_addr: str = "http://127.0.0.1:8200",
    other_stack_id: str | None = None,
    verify_boundaries: bool = True,
    openbao_approle_dir: Path | None = None,
    openbao_token_cache: Path | None = None,
) -> dict:
    """Provision a stack-scoped read-only Komodo 2.3.4 Service User (Read + [Logs, Inspect]).

    Never grants admin, Server, Execute, Write, or Terminal permissions. Optionally
    verifies positive read/logs access and negative mutation/cross-stack denials
    using the minted credential itself.
    """
    if not OID_RE.fullmatch(stack_id):
        raise Hold("stack_id must be a 24-hex Komodo OID")
    if key_out_path is None and openbao_kv_path is None:
        raise Hold("specify --key-out and/or --openbao-kv-path to store the Komodo reader key")

    admin = KomodoClient(komodo_url, admin_auth)
    users = admin.call("read", "ListUsers", {})
    existing = next((u for u in (users if isinstance(users, list) else []) if u.get("username") == username), None)
    if existing is None:
        created = admin.call("write", "CreateServiceUser", {"username": username, "description": f"Northlift read-only ops reader for stack {stack_id}"})
        uid = created.get("_id", {}).get("$oid") if isinstance(created.get("_id"), dict) else created.get("_id")
    else:
        if existing.get("admin") is True or existing.get("super_admin") is True:
            raise Hold("refusing to reuse an admin/super_admin Komodo user as a scoped ops reader")
        all_perms = existing.get("all")
        if isinstance(all_perms, dict) and any(v not in (None, "", "None", {}) for v in all_perms.values()):
            raise Hold("refusing to reuse Komodo user with global base permissions")
        cfg = existing.get("config")
        if isinstance(cfg, dict) and cfg.get("type") not in (None, "Service"):
            raise Hold("refusing to reuse a non-Service Komodo user as a scoped ops reader")
        uid = existing.get("_id", {}).get("$oid") if isinstance(existing.get("_id"), dict) else existing.get("_id")
        if not isinstance(uid, str) or not OID_RE.fullmatch(uid):
            raise Hold("could not resolve Komodo service user ID")
        perms = admin.call("read", "ListUserTargetPermissions", {"user_target": {"type": "User", "id": uid}})
        if not isinstance(perms, list):
            raise Hold("failed to verify existing Komodo user target permissions")
        for p in perms:
            rt = p.get("resource_target") if isinstance(p, dict) else None
            if rt and rt != {"type": "Stack", "id": stack_id}:
                raise Hold(f"refusing to reuse Komodo user with existing permissions on another target: {rt}")
    if not isinstance(uid, str) or not OID_RE.fullmatch(uid):
        raise Hold("could not resolve Komodo service user ID")

    # Assign ONLY Read + [Logs, Inspect] on the single target Stack ID.
    admin.call("write", "UpdatePermissionOnTarget", {
        "user_target": {"type": "User", "id": uid},
        "resource_target": {"type": "Stack", "id": stack_id},
        "permission": {"level": "Read", "specific": ["Logs", "Inspect"]},
    })

    # Mint a fresh API key for this service user (expires=0 or operator-rotated).
    minted = admin.call("write", "CreateApiKeyForServiceUser", {
        "user_id": uid,
        "name": key_name,
        "expires": 0,
    })
    api_key = minted.get("key")
    api_secret = minted.get("secret")
    if not isinstance(api_key, str) or not api_key or not isinstance(api_secret, str) or not api_secret:
        raise Hold("Komodo did not return service user API key/secret")

    def _revoke_key():
        try:
            admin.call("write", "DeleteApiKeyForServiceUser", {"key": api_key})
        except Hold:
            pass

    def _is_permission_denied(msg: str) -> bool:
        low = msg.lower()
        return (
            "http 401" in low
            or "http 403" in low
            or "does not have required permissions" in low
        )

    def _assert_denied(fn, label):
        try:
            fn()
        except Hold as exc:
            msg = str(exc)
            if _is_permission_denied(msg):
                return "pass"
            _revoke_key()
            raise Hold(f"unexpected error during RBAC negative check ({label}): {msg}") from None
        _revoke_key()
        raise Hold(f"SECURITY VIOLATION: read-only Komodo reader was permitted to {label}!")

    def _assert_deploy_denied(scoped_client):
        try:
            upd = scoped_client.deploy_stack(stack_id)
        except Hold as exc:
            msg = str(exc)
            if _is_permission_denied(msg):
                return "pass"
            _revoke_key()
            raise Hold(f"unexpected error during RBAC negative check (DeployStack): {msg}") from None
        # Komodo 2.3.4 /execute returns HTTP 200 with an async Update that fails immediately at
        # stage "Task Error" with "does not have required permissions" before any deploy stage runs.
        try:
            done = scoped_client.wait_for_deploy(stack_id, upd, timeout=15)
        except Hold as exc:
            _revoke_key()
            raise Hold(f"unexpected error awaiting DeployStack RBAC check: {exc}") from None
        stages = done.get("stages") or []
        if (done.get("success") is False
                and stages
                and all((s.get("stage") or "") == "Task Error" for s in stages)
                and any("does not have required permissions" in (s.get("stderr") or "").lower() for s in stages)):
            return "pass"
        _revoke_key()
        raise Hold("SECURITY VIOLATION: read-only Komodo reader was permitted to DeployStack!")

    boundary_checks = {}
    if verify_boundaries:
        # Always verify boundaries BEFORE persisting credentials, using in-memory inline auth.
        scoped = KomodoClient(komodo_url, {"kind": "inline", "key": api_key, "secret": api_secret})
        try:
            scoped.get_stack(stack_id)
            boundary_checks["target_read"] = "pass"
            scoped.get_stack_log(stack_id, tail=5)
            boundary_checks["target_logs"] = "pass"
        except Hold:
            _revoke_key()
            raise
        boundary_checks["deploy_denied"] = _assert_deploy_denied(scoped)
        boundary_checks["write_denied"] = _assert_denied(
            lambda: scoped.update_stack(stack_id, {"description": "should-fail"}), "UpdateStack"
        )
        if other_stack_id and OID_RE.fullmatch(other_stack_id) and other_stack_id != stack_id:
            boundary_checks["cross_stack_denied"] = _assert_denied(
                lambda: scoped.get_stack(other_stack_id), "read another stack"
            )

    prev_openbao = None
    prev_file_text = None
    stored_in = []
    cred_payload = {
        "key": api_key,
        "secret": api_secret,
        "key_name": key_name,
        "username": username,
        "stack_id": stack_id,
        "rotated_at": int(time.time()),
    }

    def _rollback_storage() -> None:
        if "openbao-kv" in stored_in and openbao_kv_path is not None:
            try:
                tok_rb = resolve_token(openbao_addr, approle_dir=openbao_approle_dir, token_cache_file=openbao_token_cache)
                if prev_openbao is not None:
                    kv_put(openbao_addr, tok_rb, openbao_kv_path, prev_openbao)
                else:
                    kv_delete(openbao_addr, tok_rb, openbao_kv_path)
            except Hold:
                pass
        if "private-file" in stored_in and key_out_path is not None:
            try:
                if prev_file_text is not None:
                    _write_private(key_out_path, prev_file_text)
                else:
                    key_out_path.unlink(missing_ok=True)
            except (Hold, OSError):
                pass
        _revoke_key()

    try:
        if openbao_kv_path is not None:
            tok = resolve_token(openbao_addr, approle_dir=openbao_approle_dir, token_cache_file=openbao_token_cache)
            prev_openbao = kv_get_optional(openbao_addr, tok, openbao_kv_path)
        if key_out_path is not None and key_out_path.exists():
            prev_file_text = private(key_out_path).read_text(encoding="utf-8")
        if openbao_kv_path is not None:
            write_secret_to_openbao(
                openbao_kv_path, cred_payload, addr=openbao_addr,
                approle_dir=openbao_approle_dir, token_cache=openbao_token_cache,
            )
            stored_in.append("openbao-kv")
        if key_out_path is not None:
            _write_private(key_out_path, json.dumps(cred_payload, sort_keys=True) + "\n")
            stored_in.append("private-file")
        if verify_boundaries:
            _verify_stored_reader(
                komodo_url=komodo_url,
                stack_id=stack_id,
                key_out_path=key_out_path,
                openbao_kv_path=openbao_kv_path,
                openbao_addr=openbao_addr,
                approle_dir=openbao_approle_dir,
                token_cache=openbao_token_cache,
            )
    except (Hold, OSError):
        _rollback_storage()
        raise

    return {
        "schema": 1,
        "status": "provisioned",
        "username": username,
        "user_id": uid,
        "stack_id": stack_id,
        "permission": {"level": "Read", "specific": ["Logs", "Inspect"]},
        "key_prefix": api_key[:8],
        "key_sha256": hashlib.sha256(api_key.encode("utf-8")).hexdigest(),
        "stored_in": stored_in,
        "boundary_checks": boundary_checks,
    }


def _previous_reader_key(
    *,
    key_out_path: Path | None,
    openbao_kv_path: str | None,
    openbao_addr: str,
    approle_dir: Path | None,
    token_cache: Path | None,
) -> str | None:
    if openbao_kv_path is not None:
        tok = resolve_token(openbao_addr, approle_dir=approle_dir, token_cache_file=token_cache)
        prev = kv_get_optional(openbao_addr, tok, openbao_kv_path)
        if isinstance(prev, dict) and isinstance(prev.get("key"), str) and prev["key"]:
            return prev["key"]
    if key_out_path is not None and key_out_path.exists():
        prev = read_json(private(key_out_path), 4096)
        if isinstance(prev, dict) and isinstance(prev.get("key"), str) and prev["key"]:
            return prev["key"]
    return None


def _verify_stored_reader(
    *,
    komodo_url: str,
    stack_id: str,
    key_out_path: Path | None,
    openbao_kv_path: str | None,
    openbao_addr: str,
    approle_dir: Path | None,
    token_cache: Path | None,
) -> None:
    if openbao_kv_path is not None:
        auth = {
            "kind": "openbao-kv",
            "addr": openbao_addr,
            "path": openbao_kv_path,
            "key_field": "key",
            "secret_field": "secret",
        }
        if approle_dir is not None:
            auth["approle_dir"] = str(approle_dir.resolve())
        if token_cache is not None:
            auth["token_cache"] = str(token_cache.resolve())
        KomodoClient(komodo_url, auth).get_stack(stack_id)
    if key_out_path is not None:
        KomodoClient(komodo_url, {"kind": "file", "path": str(key_out_path.resolve())}).get_stack(stack_id)


def rotate_komodo_reader(
    *,
    komodo_url: str,
    admin_auth: dict,
    username: str,
    stack_id: str,
    key_name_prefix: str = "northlift-ops-broker-ro",
    key_out_path: Path | None = None,
    openbao_kv_path: str | None = None,
    openbao_addr: str = "http://127.0.0.1:8200",
    other_stack_id: str | None = None,
    verify_boundaries: bool = True,
    openbao_approle_dir: Path | None = None,
    openbao_token_cache: Path | None = None,
) -> dict:
    """Rotate a scoped Komodo reader API key safely: mint, verify, store, readback, then revoke old."""
    prev_key = _previous_reader_key(
        key_out_path=key_out_path,
        openbao_kv_path=openbao_kv_path,
        openbao_addr=openbao_addr,
        approle_dir=openbao_approle_dir,
        token_cache=openbao_token_cache,
    )
    new_key_name = f"{key_name_prefix}-{int(time.time())}-{secrets.token_hex(3)}"
    result = provision_komodo_reader(
        komodo_url=komodo_url,
        admin_auth=admin_auth,
        username=username,
        stack_id=stack_id,
        key_name=new_key_name,
        key_out_path=key_out_path,
        openbao_kv_path=openbao_kv_path,
        openbao_addr=openbao_addr,
        other_stack_id=other_stack_id,
        verify_boundaries=verify_boundaries,
        openbao_approle_dir=openbao_approle_dir,
        openbao_token_cache=openbao_token_cache,
    )
    revoked_previous = False
    if prev_key and hashlib.sha256(prev_key.encode("utf-8")).hexdigest() != result["key_sha256"]:
        admin = KomodoClient(komodo_url, admin_auth)
        admin.call("write", "DeleteApiKeyForServiceUser", {"key": prev_key})
        revoked_previous = True
    result["status"] = "rotated"
    result["key_name"] = new_key_name
    result["revoked_previous"] = revoked_previous
    result["previous_key_prefix"] = prev_key[:8] if prev_key else None
    return result


def revoke_grant(
    *,
    policy_path: Path,
    grant_id: str,
    openbao_kv_path: str | None = None,
    openbao_addr: str = "http://127.0.0.1:8200",
    openbao_approle_dir: Path | None = None,
    openbao_token_cache: Path | None = None,
) -> dict:
    """Revoke an OpsBroker grant from the trusted policy and optionally delete its OpenBao KV record."""
    policy = read_json(private(policy_path), 65536)
    now = int(time.time())
    before = list(policy.get("grants") or [])
    remaining = [g for g in before if g.get("id") != grant_id and int(g.get("expires") or 0) > now]
    removed = len(before) - len(remaining)
    policy["grants"] = remaining
    validate_policy(policy)
    _write_private(policy_path, json.dumps(policy, indent=2, sort_keys=True) + "\n")
    kv_deleted = False
    if openbao_kv_path is not None:
        tok = resolve_token(openbao_addr, approle_dir=openbao_approle_dir, token_cache_file=openbao_token_cache)
        kv_deleted = kv_delete(openbao_addr, tok, openbao_kv_path)
    return {
        "schema": 1,
        "status": "revoked",
        "grant_id": grant_id,
        "removed_count": removed,
        "remaining_grants": len(remaining),
        "openbao_kv_deleted": kv_deleted,
    }


def check_openbao_auth(addr: str, *, approle_dir: Path, mount: str = "approle") -> dict:
    """Verify OpenBao AppRole login, lookup-self, lease renewal, and immediate self-revocation."""
    adir = trusted_file(approle_dir, directory=True)
    login = login_approle(
        addr,
        role_id_file=adir / "role-id",
        secret_id_file=adir / "secret-id",
        mount=mount,
    )
    tok = login["token"]
    try:
        info = lookup_self(addr, tok)
        if info is None:
            raise Hold("OpenBao lookup-self failed for freshly minted AppRole token")
        renewed = None
        if info["renewable"]:
            renewed = renew_self(addr, tok)
            if renewed is None:
                raise Hold("OpenBao renew-self failed for renewable AppRole token")
    finally:
        revoked = revoke_self(addr, tok)
    post_revoke = lookup_self(addr, tok)
    if not revoked or post_revoke is not None:
        raise Hold("OpenBao self-revocation verification failed")
    return {
        "schema": 1,
        "status": "verified",
        "policies": info["policies"],
        "initial_ttl": info["ttl"],
        "renewable": info["renewable"],
        "renewed_ttl": renewed["lease_duration"] if renewed else None,
        "revoked": True,
    }


def verify_grafana_admin(grafana_url: str, username: str, password_file: Path) -> dict:
    """Verify Grafana admin recovery login BEFORE disabling anonymous Admin access."""
    parsed = urlsplit(str(grafana_url))
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise Hold("grafana_url must be explicit http(s)")
    password = private(password_file).read_text(encoding="utf-8").strip()
    if not password:
        raise Hold("empty Grafana admin password file")
    cred = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    url = grafana_url.rstrip("/") + "/api/user"
    req = Request(url, headers={"Authorization": f"Basic {cred}", "Accept": "application/json"}, method="GET")
    try:
        with _OPENER.open(req, timeout=5.0) as resp:
            body = json.loads(resp.read(16384))
            if resp.status != 200 or body.get("login") != username or not body.get("isGrafanaAdmin"):
                raise Hold("Grafana user verified as non-admin or login mismatch")
            return {"status": "verified-admin", "login": body["login"], "org_id": body.get("orgId")}
    except (HTTPError, URLError, OSError, ValueError) as exc:
        raise Hold("Grafana admin verification failed; do NOT disable anonymous access until recovered") from exc


def _build_komodo_cfg(args) -> dict | None:
    if not args.komodo_url:
        return None
    if not args.stack_id or not args.allowed_service:
        raise Hold("--komodo-url requires --stack-id and --allowed-service")
    if args.komodo_openbao_path:
        k_auth = {
            "kind": "openbao-kv",
            "addr": args.openbao_addr,
            "path": args.komodo_openbao_path,
            "key_field": "key",
            "secret_field": "secret",
        }
        if args.openbao_approle_dir:
            k_auth["approle_dir"] = str(args.openbao_approle_dir.resolve())
        if args.openbao_token_cache:
            k_auth["token_cache"] = str(args.openbao_token_cache.resolve())
    elif args.komodo_auth_file:
        k_auth = {"kind": "file", "path": str(args.komodo_auth_file.resolve())}
    else:
        raise Hold("--komodo-url requires --komodo-auth-file or --komodo-openbao-path")
    return {
        "url": args.komodo_url,
        "stacks": {
            f"{args.environment}:{args.service}": {
                "stack_id": args.stack_id,
                "allowed_services": args.allowed_service,
                "auth": k_auth,
            }
        },
    }


def _resolve_admin_auth(args) -> dict:
    if args.admin_key_file:
        return {"kind": "file", "path": str(args.admin_key_file.resolve())}
    if args.admin_env_file:
        return {"kind": "env-file-login", "path": str(args.admin_env_file.resolve())}
    raise Hold("specify --admin-key-file or --admin-env-file")


def _add_openbao_args(p) -> None:
    p.add_argument("--openbao-kv-path")
    p.add_argument("--openbao-addr", default=os.environ.get("BAO_ADDR", "http://127.0.0.1:8200"))
    p.add_argument("--openbao-approle-dir", type=Path)
    p.add_argument("--openbao-token-cache", type=Path)


def _dispatch_cli(args) -> dict:
    if args.cmd in ("provision-grant", "rotate-grant"):
        auth = ({"kind": "file", "path": str(args.backend_auth_file.resolve())}
                if args.backend_auth_file else {"kind": "none"})
        return provision_grant(
            policy_path=args.policy_out,
            token_out_path=args.token_out,
            openbao_kv_path=args.openbao_kv_path,
            openbao_addr=args.openbao_addr,
            backend_url=args.backend_url,
            backend_auth=auth if args.backend_url else None,
            grant_id=args.grant_id,
            environment=args.environment,
            service=args.service,
            capabilities=args.capability,
            max_window_seconds=args.max_window_seconds,
            ttl_seconds=args.ttl_seconds,
            komodo_cfg=_build_komodo_cfg(args),
            audit_log_path=str(args.audit_log.resolve()) if args.audit_log else None,
            merge_existing=(args.cmd == "rotate-grant"),
            openbao_approle_dir=args.openbao_approle_dir,
            openbao_token_cache=args.openbao_token_cache,
        )
    if args.cmd == "revoke-grant":
        return revoke_grant(
            policy_path=args.policy_out,
            grant_id=args.grant_id,
            openbao_kv_path=args.openbao_kv_path,
            openbao_addr=args.openbao_addr,
            openbao_approle_dir=args.openbao_approle_dir,
            openbao_token_cache=args.openbao_token_cache,
        )
    if args.cmd == "provision-komodo-reader":
        return provision_komodo_reader(
            komodo_url=args.komodo_url,
            admin_auth=_resolve_admin_auth(args),
            username=args.username,
            stack_id=args.stack_id,
            key_name=args.key_name,
            key_out_path=args.key_out,
            openbao_kv_path=args.openbao_kv_path,
            openbao_addr=args.openbao_addr,
            other_stack_id=args.other_stack_id,
            verify_boundaries=not args.skip_boundary_verify,
            openbao_approle_dir=args.openbao_approle_dir,
            openbao_token_cache=args.openbao_token_cache,
        )
    if args.cmd == "rotate-komodo-reader":
        return rotate_komodo_reader(
            komodo_url=args.komodo_url,
            admin_auth=_resolve_admin_auth(args),
            username=args.username,
            stack_id=args.stack_id,
            key_name_prefix=args.key_name,
            key_out_path=args.key_out,
            openbao_kv_path=args.openbao_kv_path,
            openbao_addr=args.openbao_addr,
            other_stack_id=args.other_stack_id,
            verify_boundaries=not args.skip_boundary_verify,
            openbao_approle_dir=args.openbao_approle_dir,
            openbao_token_cache=args.openbao_token_cache,
        )
    if args.cmd == "check-openbao-auth":
        return check_openbao_auth(args.openbao_addr, approle_dir=args.openbao_approle_dir, mount=args.mount)
    return verify_grafana_admin(args.grafana_url, args.username, args.password_file)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    for cmd_name in ("provision-grant", "rotate-grant"):
        prov = sub.add_parser(cmd_name, help="Generate or rotate a scoped broker token and write private policy")
        prov.add_argument("--policy-out", type=Path, required=True)
        prov.add_argument("--token-out", type=Path)
        _add_openbao_args(prov)
        prov.add_argument("--backend-url")
        prov.add_argument("--backend-auth-file", type=Path)
        prov.add_argument("--komodo-url")
        prov.add_argument("--komodo-auth-file", type=Path)
        prov.add_argument("--komodo-openbao-path")
        prov.add_argument("--stack-id")
        prov.add_argument("--allowed-service", action="append", default=[])
        prov.add_argument("--audit-log", type=Path)
        prov.add_argument("--grant-id", required=True)
        prov.add_argument("--environment", required=True)
        prov.add_argument("--service", required=True)
        prov.add_argument("--capability", action="append", choices=ALL_CAPABILITIES, required=True)
        prov.add_argument("--max-window-seconds", type=int, default=300)
        prov.add_argument("--ttl-seconds", type=int, default=3600)

    rev = sub.add_parser("revoke-grant", help="Revoke an OpsBroker grant and optionally delete its OpenBao KV record")
    rev.add_argument("--policy-out", type=Path, required=True)
    rev.add_argument("--grant-id", required=True)
    _add_openbao_args(rev)

    for cmd_name in ("provision-komodo-reader", "rotate-komodo-reader"):
        krd = sub.add_parser(cmd_name, help="Provision or rotate a stack-scoped read-only Komodo 2.3.4 Service User")
        krd.add_argument("--komodo-url", required=True)
        krd.add_argument("--admin-key-file", type=Path)
        krd.add_argument("--admin-env-file", type=Path)
        krd.add_argument("--username", required=True)
        krd.add_argument("--stack-id", required=True)
        krd.add_argument("--key-name", default="northlift-ops-broker-ro")
        krd.add_argument("--key-out", type=Path)
        _add_openbao_args(krd)
        krd.add_argument("--other-stack-id")
        krd.add_argument("--skip-boundary-verify", action="store_true")

    chk = sub.add_parser("check-openbao-auth", help="Verify OpenBao AppRole login, renewal, and self-revocation")
    chk.add_argument("--openbao-addr", default=os.environ.get("BAO_ADDR", "http://127.0.0.1:8200"))
    chk.add_argument("--openbao-approle-dir", type=Path, required=True)
    chk.add_argument("--mount", default="approle")

    vga = sub.add_parser("verify-grafana-admin", help="Verify Grafana admin login before hardening")
    vga.add_argument("--grafana-url", required=True)
    vga.add_argument("--username", default="admin")
    vga.add_argument("--password-file", type=Path, required=True)

    args = parser.parse_args()
    os.umask(0o077)
    try:
        print(json.dumps(_dispatch_cli(args), sort_keys=True))
        return 0
    except (Hold, OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main())
