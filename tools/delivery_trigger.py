#!/usr/bin/env python3
"""Policy-bound Forgejo webhook receiver and worker for automatic delivery & replay.

Closes the gap between an authorized merge on Forgejo and autonomous delivery:
  - `receive`: accepts signed Forgejo `push` webhooks from allowed peers, checks
    `X-Forgejo-Event`/`X-Gitea-Event == push` and constant-time HMAC-SHA256, and
    spools verified events into a bounded inbox (`0700`/`0600` single-UID or
    `0770`/`0640` group-handoff mode with zero world access).
  - `worker`: verifies live Forgejo branch protection + required status-check
    contexts + authentic Forgejo Actions `target_url` runs for the exact merge
    revision, fetches the trusted Git ref without placing tokens on `argv`,
    invokes `tools/delivery.py` (`execute_delivery`, comparing against actual
    deployed state so post-rollback repair PRs succeed), and runs
    `tools/paseo_feedback.py` (`replay_pending`) on every tick.
"""
import argparse
import base64
import fcntl
import hashlib
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import io
import zipfile
import os
from pathlib import Path
import re
import signal
import ssl
import stat
import subprocess
import sys
from tempfile import NamedTemporaryFile
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "ci"))
sys.path.insert(0, str(ROOT_DIR / "tools"))

from common import HEX, SHA, Hold, read_json
from delivery import execute_delivery
from delivery_policy import assert_outside_repo, load_delivery_policy, trusted_file
from openbao_auth import kv_get, normalize_kv_v2_path, resolve_token, validate_secret_header_value
from paseo_feedback import dispatch_event, relay_event, replay_pending, replay_relay_outbox
from report import REPOSITORY

MAX_WEBHOOK_BYTES = 262144
MAX_FORGEJO_BYTES = 1048576
MAX_SPOOL_ITEMS = 64
ZERO_SHA = "0" * 40
BRANCH_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,79}")
WEBHOOK_PATH_RE = re.compile(r"/[A-Za-z0-9._/-]{1,120}")
GIT_USER_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise Hold("unexpected HTTP redirect from Forgejo")


def _check_abs_path(val, label: str) -> None:
    if not isinstance(val, str) or not Path(val).is_absolute():
        raise Hold(f"{label} must be an absolute path")


def _check_http_url(val, label: str) -> str:
    parsed = urlsplit(str(val))
    if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.username or parsed.password:
        raise Hold(f"{label} must be explicit http(s) without embedded credentials")
    return str(val).rstrip("/")


def _check_branch_name(branch, label: str) -> None:
    if (
        not isinstance(branch, str)
        or not BRANCH_RE.fullmatch(branch)
        or ".." in branch
        or branch.endswith("/")
        or "//" in branch
    ):
        raise Hold(f"invalid {label}")


def _check_spool_dir(path: Path, *, group_handoff: bool, is_subdir: bool = False) -> Path:
    if not group_handoff:
        return trusted_file(path, directory=True)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode):
        raise Hold(f"spool directory must be a real directory: {path}")
    if st.st_mode & 0o007:
        raise Hold(f"spool directory must not be world-accessible: {path}")
    pst = path.parent.lstat()
    if is_subdir:
        # processed/ and failed/ live inside the 2770 group-handoff inbox directory.
        if not stat.S_ISDIR(pst.st_mode) or (pst.st_mode & 0o007):
            raise Hold(f"spool parent directory untrusted: {path.parent}")
        if pst.st_uid not in (os.getuid(), 0) and pst.st_gid not in (os.getegid(), *os.getgroups()):
            raise Hold(f"spool parent directory has unexpected owner/group: {path.parent}")
    elif pst.st_uid not in (os.getuid(), 0) or ((pst.st_mode & 0o022) and not (pst.st_uid == 0 and (pst.st_mode & stat.S_ISVTX))):
        raise Hold(f"spool parent directory untrusted: {path.parent}")
    if st.st_uid not in (os.getuid(), 0) and st.st_gid not in (os.getegid(), *os.getgroups()):
        raise Hold(f"spool directory has unexpected owner/group: {path}")
    return path


def _check_spool_file(path: Path, *, group_handoff: bool) -> Path:
    if not group_handoff:
        return trusted_file(path, secret=True)
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise Hold(f"spool entry must be a regular non-symlink file: {path}")
    if st.st_mode & 0o007:
        raise Hold(f"spool entry must not be world-accessible: {path}")
    if st.st_uid not in (os.getuid(), 0) and st.st_gid not in (os.getegid(), *os.getgroups()):
        raise Hold(f"spool entry has unexpected owner/group: {path}")
    return path


def _ensure_spool_dir(path: Path, *, group_handoff: bool, is_subdir: bool = False) -> Path:
    dir_mode = 0o770 if group_handoff else 0o700
    created = not path.exists()
    path.mkdir(mode=dir_mode, parents=True, exist_ok=True)
    if created and group_handoff:
        os.chmod(path, dir_mode)
    return _check_spool_dir(path, group_handoff=group_handoff, is_subdir=is_subdir)


def _atomic_write_json(path: Path, obj: dict, *, group_handoff: bool = False, is_subdir: bool = False) -> None:
    file_mode = 0o640 if group_handoff else 0o600
    _ensure_spool_dir(path.parent, group_handoff=group_handoff, is_subdir=is_subdir)
    with NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as stream:
        tmp = Path(stream.name)
        os.chmod(tmp, file_mode)
        stream.write((json.dumps(obj, sort_keys=True, indent=2) + "\n").encode("utf-8"))
        stream.flush()
        os.fsync(stream.fileno())
    try:
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def _validate_forgejo_auth(auth) -> None:
    if not isinstance(auth, dict) or auth.get("kind") not in ("file", "openbao-kv"):
        raise Hold("forgejo_auth kind must be file or openbao-kv")
    if auth["kind"] == "file":
        if set(auth) != {"kind", "path"}:
            raise Hold("forgejo_auth file requires only kind and path")
        _check_abs_path(auth["path"], "forgejo_auth.path")
        return
    allowed = {"kind", "addr", "path", "field", "approle_dir", "token_cache"}
    required = {"kind", "addr", "path", "field"}
    if set(auth) - allowed or not required.issubset(auth):
        raise Hold("forgejo_auth openbao-kv requires addr, path, and field")
    _check_http_url(auth["addr"], "forgejo_auth.addr")
    normalize_kv_v2_path(auth["path"])
    if not isinstance(auth["field"], str) or not auth["field"].strip():
        raise Hold("forgejo_auth.field must be non-empty")
    for opt in ("approle_dir", "token_cache"):
        if opt in auth:
            _check_abs_path(auth[opt], f"forgejo_auth.{opt}")


def _validate_target(target: dict, *, mode: str) -> None:
    if mode == "receive":
        allowed = {"repo", "branch"}
        required = {"repo", "branch"}
    else:
        allowed = {"repo", "branch", "policy_path", "git_repo_dir", "git_remote_url", "git_username", "extra_checks_path"}
        required = {"repo", "branch", "policy_path", "git_repo_dir"}
    if not isinstance(target, dict) or set(target) - allowed or not required.issubset(target):
        raise Hold("invalid trigger target entry")
    if not isinstance(target["repo"], str) or not REPOSITORY.fullmatch(target["repo"]):
        raise Hold("invalid target.repo")
    _check_branch_name(target["branch"], "target.branch")
    if mode == "receive":
        return
    _check_abs_path(target["policy_path"], "target.policy_path")
    _check_abs_path(target["git_repo_dir"], "target.git_repo_dir")
    if target.get("extra_checks_path") is not None:
        _check_abs_path(target["extra_checks_path"], "target.extra_checks_path")
    if target.get("git_remote_url") is not None:
        _check_http_url(target["git_remote_url"], "target.git_remote_url")
    if target.get("git_username") is not None:
        if not isinstance(target["git_username"], str) or not GIT_USER_RE.fullmatch(target["git_username"]):
            raise Hold("invalid target.git_username")


def _validate_optional_fields(cfg: dict, *, mode: str) -> None:
    _check_abs_path(cfg["inbox_dir"], "inbox_dir")
    if mode in ("receive", "full"):
        _check_abs_path(cfg["webhook_secret_file"], "webhook_secret_file")
        if cfg.get("webhook_path") is not None:
            wp = cfg["webhook_path"]
            if not isinstance(wp, str) or not WEBHOOK_PATH_RE.fullmatch(wp) or ".." in wp:
                raise Hold("invalid webhook_path")
    if mode in ("worker", "full"):
        _check_abs_path(cfg["delivery_state_dir"], "delivery_state_dir")
        for opt in ("paseo_feedback_dir", "ca_bundle"):
            if cfg.get(opt) is not None:
                _check_abs_path(cfg[opt], opt)
        if cfg.get("feedback_relay") is not None:
            fr = cfg["feedback_relay"]
            fr_allowed = {"url", "secret_file", "outbox_dir", "timeout_seconds"}
            if not isinstance(fr, dict) or set(fr) - fr_allowed or not {"url", "secret_file", "outbox_dir"}.issubset(fr):
                raise Hold("invalid feedback_relay config")
            _check_http_url(fr["url"], "feedback_relay.url")
            _check_abs_path(fr["secret_file"], "feedback_relay.secret_file")
            _check_abs_path(fr["outbox_dir"], "feedback_relay.outbox_dir")
            if "timeout_seconds" in fr and (type(fr["timeout_seconds"]) is not int or not 1 <= fr["timeout_seconds"] <= 60):
                raise Hold("feedback_relay.timeout_seconds must be an int between 1 and 60")
        if "pending_timeout_seconds" in cfg:
            pt = cfg["pending_timeout_seconds"]
            if type(pt) is not int or not 10 <= pt <= 3600:
                raise Hold("pending_timeout_seconds must be an int between 10 and 3600")
    if "spool_group_handoff" in cfg and type(cfg["spool_group_handoff"]) is not bool:
        raise Hold("spool_group_handoff must be boolean")


def validate_trigger_config(cfg: dict, *, mode: str = "full", synced=False) -> dict:
    """Validate operator-owned trigger config for `receive`, `worker`, or combined `full` mode."""
    if mode not in ("receive", "worker", "full"):
        raise Hold("invalid trigger config validation mode")
    if mode == "receive":
        allowed = {"schema", "webhook_secret_file", "allowed_peers", "inbox_dir", "webhook_path", "spool_group_handoff", "targets"}
        required = {"schema", "webhook_secret_file", "allowed_peers", "inbox_dir", "targets"}
    elif mode == "worker":
        allowed = {
            "schema", "forgejo_url", "forgejo_auth", "inbox_dir", "delivery_state_dir",
            "paseo_feedback_dir", "feedback_relay", "ca_bundle", "pending_timeout_seconds", "spool_group_handoff", "targets",
        }
        required = {"schema", "forgejo_url", "forgejo_auth", "inbox_dir", "delivery_state_dir", "targets"}
    else:
        allowed = {
            "schema", "forgejo_url", "forgejo_auth", "webhook_secret_file", "allowed_peers",
            "inbox_dir", "delivery_state_dir", "paseo_feedback_dir", "feedback_relay", "ca_bundle",
            "pending_timeout_seconds", "webhook_path", "spool_group_handoff", "targets",
        }
        required = {"schema", "forgejo_url", "forgejo_auth", "webhook_secret_file", "allowed_peers", "inbox_dir", "delivery_state_dir", "targets"}
    if mode == "receive":
        allowed.add("organization")
        if isinstance(cfg, dict) and cfg.get("organization", "northlift") != "northlift":
            raise Hold("unsupported webhook organization")
    if not isinstance(cfg, dict) or set(cfg) - allowed or not required.issubset(cfg):
        raise Hold("invalid delivery trigger config schema")
    if type(cfg["schema"]) is not int or cfg["schema"] != 1:
        raise Hold("delivery trigger config requires schema=1")
    if mode in ("worker", "full"):
        _check_http_url(cfg["forgejo_url"], "forgejo_url")
        _validate_forgejo_auth(cfg["forgejo_auth"])
    if mode in ("receive", "full"):
        peers = cfg["allowed_peers"]
        if not isinstance(peers, list) or not peers or any(not isinstance(p, str) or not p.strip() for p in peers):
            raise Hold("allowed_peers must be a non-empty list of IP strings")
    _validate_optional_fields(cfg, mode=mode)
    targets = cfg["targets"]
    if not isinstance(targets, list) or (not targets and not synced):
        raise Hold("targets must be a non-empty list")
    for tgt in targets:
        _validate_target(tgt, mode=mode)
    return cfg


def load_trigger_config(path: Path, *, mode: str = "full") -> dict:
    cfg = read_json(trusted_file(path, secret=True), 65536)
    if mode in ("receive", "worker") and path == Path("/etc/northlift-delivery") / (
            "receiver.json" if mode == "receive" else "worker.json"):
        from delivery_gitops import overlay
        return overlay(cfg, mode)
    return validate_trigger_config(cfg, mode=mode)


def _resolve_forgejo_token(auth: dict, *, ca_bundle: Path | None = None) -> str:
    if auth["kind"] == "file":
        tok = trusted_file(Path(auth["path"]), secret=True).read_text(encoding="utf-8").strip()
        return validate_secret_header_value(tok, label="Forgejo token")
    addr = str(auth["addr"])
    adir = Path(auth["approle_dir"]) if auth.get("approle_dir") else None
    tcache = Path(auth["token_cache"]) if auth.get("token_cache") else None
    bao_tok = resolve_token(addr, approle_dir=adir, token_cache_file=tcache, ca_bundle=ca_bundle)
    data = kv_get(addr, bao_tok, str(auth["path"]), ca_bundle=ca_bundle)
    tok = data.get(str(auth["field"]))
    if not isinstance(tok, str):
        raise Hold("Forgejo token missing in OpenBao KV record")
    return validate_secret_header_value(tok.strip(), label="Forgejo token")


def _forgejo_get_json(cfg: dict, api_path: str, token: str, *, archive=False):
    clean_tok = validate_secret_header_value(token, label="Forgejo token")
    handlers = [ProxyHandler({}), _NoRedirect()]
    if cfg.get("ca_bundle"):
        handlers.append(HTTPSHandler(context=ssl.create_default_context(cafile=str(cfg["ca_bundle"]))))
    opener = build_opener(*handlers)
    url = str(cfg["forgejo_url"]).rstrip("/") + "/api/v1" + api_path
    req = Request(url, headers={"Authorization": f"token {clean_tok}", "Accept": "application/octet-stream" if archive else "application/json"}, method="GET")
    try:
        with opener.open(req, timeout=12.0) as resp:
            limit = 16 * MAX_FORGEJO_BYTES if archive else MAX_FORGEJO_BYTES
            raw = resp.read(limit + 1)
            if resp.status != 200:
                raise Hold(f"Forgejo GET {api_path} returned HTTP {resp.status}")
    except HTTPError as exc:
        code = exc.code
        try:
            exc.close()
        except OSError:
            pass
        raise Hold(f"Forgejo GET {api_path} returned HTTP {code}") from None
    except (URLError, OSError, HTTPException, ValueError):
        raise Hold(f"Forgejo GET {api_path} unreachable") from None
    if len(raw) > limit:
        raise Hold("Forgejo API response exceeded size limit")
    try:
        return raw if archive else json.loads(raw)
    except ValueError:
        raise Hold(f"Forgejo GET {api_path} returned invalid JSON") from None


def _verify_hmac(secret_file: Path, raw_body: bytes, signature_hdr: str | None) -> None:
    secret = trusted_file(secret_file, secret=True).read_bytes().strip()
    if not secret or not isinstance(signature_hdr, str):
        raise Hold("missing webhook secret or signature")
    sig = signature_hdr.strip().removeprefix("sha256=")
    if not HEX.fullmatch(sig):
        raise Hold("malformed webhook HMAC signature")
    expected = hmac.new(secret, raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise Hold("webhook HMAC signature mismatch")


def verify_forgejo_webhook(cfg: dict, raw_body: bytes, signature_hdr: str | None) -> dict | None:
    """Verify Forgejo push webhook HMAC-SHA256 and match against an enrolled target."""
    _verify_hmac(Path(cfg["webhook_secret_file"]), raw_body, signature_hdr)
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Hold("invalid webhook JSON body") from None
    if not isinstance(payload, dict):
        raise Hold("webhook payload must be a JSON object")
    repo_obj = payload.get("repository")
    repo = repo_obj.get("full_name") if isinstance(repo_obj, dict) else None
    ref = payload.get("ref")
    after = payload.get("after")
    before = payload.get("before")
    if not isinstance(repo, str) or not isinstance(ref, str) or not isinstance(after, str):
        raise Hold("webhook missing repository.full_name, ref, or after")
    if cfg.get("organization") and REPOSITORY.fullmatch(repo) and SHA.fullmatch(after):
        if not repo.startswith(cfg["organization"] + "/"):
            return None
        if after == ZERO_SHA or not any(t["repo"] == repo and ref == "refs/heads/" + t["branch"]
                                       for t in cfg["targets"]):
            return None
    if not SHA.fullmatch(after) or after == ZERO_SHA:
        raise Hold("webhook after revision must be a non-zero 40-hex SHA")
    matched = next((t for t in cfg["targets"] if t["repo"] == repo and ref == f"refs/heads/{t['branch']}"), None)
    if matched is None:
        raise Hold("webhook repo/ref not enrolled in trigger config")
    return {
        "schema": 1,
        "delivery_id": f"hook-{after[:12]}",
        "repo": repo,
        "branch": matched["branch"],
        "ref": ref,
        "before": before if isinstance(before, str) and SHA.fullmatch(before) and before != ZERO_SHA else None,
        "after": after,
        "received_at": int(time.time()),
    }


def spool_webhook_event(cfg: dict, item: dict) -> tuple[str, Path]:
    """Idempotently spool a verified webhook event into inbox_dir (bounded queue)."""
    group_handoff = bool(cfg.get("spool_group_handoff", False))
    inbox = _ensure_spool_dir(Path(cfg["inbox_dir"]), group_handoff=group_handoff, is_subdir=False)
    processed = _ensure_spool_dir(inbox / "processed", group_handoff=group_handoff, is_subdir=True)
    fd = os.open(inbox, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        return _enqueue(inbox, processed, item, group_handoff)
    finally:
        os.close(fd)


def _enqueue(inbox, processed, item, group_handoff):
    safe_repo = item["repo"].replace("/", "__")
    safe_branch = item["branch"].replace("/", "__")
    fname = f"{safe_repo}__{safe_branch}__{item['after']}.json"
    dest = inbox / fname
    if dest.exists() or dest.is_symlink() or (processed / fname).exists() or (inbox / "failed" / fname).exists():
        return "duplicate", dest
    if sum(1 for _ in inbox.glob("*.json")) >= MAX_SPOOL_ITEMS:
        raise Hold("webhook spool full")
    _atomic_write_json(dest, item, group_handoff=group_handoff, is_subdir=False)
    return "spooled", dest


def make_receiver_server(cfg: dict, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """Create a hardened HTTP receiver that accepts only verified Forgejo push webhooks."""
    hook_path = cfg.get("webhook_path") or "/hooks/forgejo/push"
    peers = set(cfg["allowed_peers"])
    spool_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(5)
            super().setup()

        def log_message(self, *_args):
            pass

        def _reply(self, code: int, body: dict):
            raw = json.dumps(body, sort_keys=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_bounded_body(self) -> tuple[int | None, bytes | None]:
            if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length") or []) != 1:
                return 400, None
            try:
                length = int(self.headers["Content-Length"])
            except ValueError:
                return 400, None
            if not 0 < length <= MAX_WEBHOOK_BYTES:
                return 413, None
            return None, self.rfile.read(length)

        def do_POST(self):
            if self.client_address[0] not in peers or self.path != hook_path:
                self._reply(403, {"status": "denied"})
                return
            event_hdr = (self.headers.get("X-Forgejo-Event") or self.headers.get("X-Gitea-Event") or "").strip()
            if event_hdr != "push":
                self._reply(400, {"status": "unsupported-event"})
                return
            err_code, raw = self._read_bounded_body()
            if err_code is not None:
                self._reply(err_code, {"status": "invalid-request"})
                return
            sig = self.headers.get("X-Forgejo-Signature") or self.headers.get("X-Gitea-Signature")
            try:
                item = verify_forgejo_webhook(cfg, raw, sig)
                if item is None:
                    self._reply(202, {"status": "ignored"})
                    return
                with spool_lock:
                    status, _ = spool_webhook_event(cfg, item)
            except Hold as exc:
                if "spool full" in str(exc):
                    self._reply(503, {"status": "rejected", "reason": "spool-full"})
                else:
                    self._reply(403, {"status": "rejected"})
                return
            self._reply(202, {"status": status, "delivery_id": item["delivery_id"], "after": item["after"]})

    return ThreadingHTTPServer((host, port), Handler)


def _git_fetch_branch(target: dict, token: str | None, ca_bundle: str | None) -> None:
    repo_dir = Path(target["git_repo_dir"])
    branch = target["branch"]
    remote_ref = f"refs/heads/{branch}:refs/heads/{branch}"
    remote = target.get("git_remote_url") or "origin"
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    git_cfg = [("http.followRedirects", "false")]
    if ca_bundle:
        git_cfg.append(("http.sslCAInfo", str(ca_bundle)))
    if token:
        clean_tok = validate_secret_header_value(token, label="Forgejo token")
        user = target.get("git_username") or "x-access-token"
        b64 = base64.b64encode(f"{user}:{clean_tok}".encode("utf-8")).decode("ascii")
        git_cfg.append(("http.extraHeader", f"Authorization: Basic {b64}"))
    # Pass auth/TLS settings via GIT_CONFIG_* env vars (never argv / /proc/pid/cmdline).
    env["GIT_CONFIG_COUNT"] = str(len(git_cfg))
    for idx, (k, v) in enumerate(git_cfg):
        env[f"GIT_CONFIG_KEY_{idx}"] = k
        env[f"GIT_CONFIG_VALUE_{idx}"] = v
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "fetch", "--no-tags", "--no-recurse-submodules", "--force", "--", remote, remote_ref],
        capture_output=True, text=True, timeout=30, env=env,
    )
    if proc.returncode != 0:
        raise Hold(f"git fetch failed for {target['repo']}@{branch}")


def _commit_parents(repo_dir: Path, sha: str) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-list", "--parents", "-n", "1", sha],
        capture_output=True, text=True, timeout=10,
    )
    if proc.returncode != 0:
        raise Hold(f"revision {sha[:12]} missing in trusted clone")
    return proc.stdout.strip().split()[1:]


def _git_tree(repo_dir: Path, sha: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", f"{sha}^{{tree}}"], capture_output=True, text=True, timeout=10)
    if proc.returncode != 0 or not SHA.fullmatch(proc.stdout.strip()):
        raise Hold(f"could not resolve Git tree for {sha[:12]}")
    return proc.stdout.strip()


def _extract_authentic_run_id(forgejo_url: str, repo: str, row: dict) -> int:
    turl = str(row.get("target_url") or "")
    rel_prefix = f"/{repo}/actions/runs/"
    abs_prefix = f"{forgejo_url.rstrip('/')}/{repo}/actions/runs/"
    if turl.startswith(rel_prefix):
        tail = turl[len(rel_prefix):]
    elif turl.startswith(abs_prefix):
        tail = turl[len(abs_prefix):]
    else:
        return 0
    m = re.match(r"(\d+)(?:/|\?|$)", tail)
    if not m:
        return 0
    val = int(m.group(1))
    return val if val >= 1 else 0


def _collect_statuses(forgejo_url: str, repo: str, status_obj: dict) -> dict[str, dict]:
    out = {}
    if not isinstance(status_obj, dict):
        return out
    for row in (status_obj.get("statuses") or []):
        if not isinstance(row, dict):
            continue
        ctx = row.get("context")
        st = row.get("status")
        if isinstance(ctx, str) and isinstance(st, str) and ctx not in out:
            out[ctx] = {
                "result": st,
                "run_id": _extract_authentic_run_id(forgejo_url, repo, row),
                "target_url": row.get("target_url"),
            }
    return out


def _resolve_ci_contexts(cfg: dict, target: dict, policy: dict, after: str, token: str) -> dict[str, dict]:
    repo = target["repo"]
    furl = str(cfg["forgejo_url"])
    contexts = _collect_statuses(furl, repo, _forgejo_get_json(cfg, f"/repos/{repo}/commits/{after}/status", token))
    missing = [c for c in policy["required_contexts"] if c not in contexts]
    if not missing:
        return contexts
    repo_dir = Path(target["git_repo_dir"])
    parents = _commit_parents(repo_dir, after)
    if len(parents) < 2:
        return contexts
    second_parent = parents[1]
    # Only reuse PR-head CI statuses when the merge commit's tree is bit-identical to PR head's tree.
    if _git_tree(repo_dir, after) != _git_tree(repo_dir, second_parent):
        return contexts
    pulls = _forgejo_get_json(cfg, f"/repos/{repo}/pulls?state=closed&limit=20", token)
    for pr in (pulls if isinstance(pulls, list) else []):
        if (
            isinstance(pr, dict)
            and pr.get("merged") is True
            and pr.get("merge_commit_sha") == after
            and (pr.get("head") or {}).get("sha") == second_parent
            and (pr.get("base") or {}).get("ref") == target["branch"]
        ):
            pr_ctxs = _collect_statuses(furl, repo, _forgejo_get_json(cfg, f"/repos/{repo}/commits/{second_parent}/status", token))
            for ctx in missing:
                if ctx in pr_ctxs:
                    contexts[ctx] = pr_ctxs[ctx]
            break
    return contexts


def _pending_expired(readiness: str, elapsed: int, timeout: int) -> bool:
    if readiness == "pending:image-build":
        timeout = max(timeout, 1800)
    return elapsed >= timeout


def _evaluate_ci_readiness(required: list[str], contexts: dict[str, dict]) -> str:
    for ctx in required:
        entry = contexts.get(ctx) or {}
        st = entry.get("result")
        if st in ("failure", "error"):
            return f"failed:{ctx}"
        if st != "success" or type(entry.get("run_id")) is not int or entry["run_id"] < 1:
            return f"pending:{ctx}"
    return "ready"


def _verify_branch_protection(branch_info: dict, required_contexts: list[str]) -> str | None:
    # Forgejo's non-admin `/branches/{branch}` endpoint exposes protection, required CI contexts,
    # and caller push/merge rights (full force-push rules on `/branch_protections` require admin
    # and are audited separately by `tools/fleet.py`).
    if not isinstance(branch_info, dict) or branch_info.get("protected") is not True:
        return "branch-unprotected"
    if branch_info.get("user_can_push") is True or branch_info.get("user_can_merge") is True:
        return "worker-token-overprivileged"
    if branch_info.get("enable_status_check") is not True:
        return "branch-status-checks-disabled"
    live_ctxs = {c for c in (branch_info.get("status_check_contexts") or ()) if isinstance(c, str) and c}
    if not set(required_contexts).issubset(live_ctxs):
        return "branch-missing-required-contexts"
    return None


def _move_spool(spool_file: Path, dest_dir: Path, summary: dict, *, group_handoff: bool) -> None:
    _ensure_spool_dir(dest_dir, group_handoff=group_handoff, is_subdir=True)
    _atomic_write_json(dest_dir / spool_file.name, summary, group_handoff=group_handoff, is_subdir=True)
    spool_file.unlink(missing_ok=True)


def _load_extra_checks(target: dict, repo_dir: Path):
    ep_raw = target.get("extra_checks_path")
    if not ep_raw:
        return ()
    ep = Path(ep_raw)
    if not ep.exists():
        return ()
    assert_outside_repo(ep, repo_dir)
    return read_json(trusted_file(ep), 32768)


def _make_feedback_dispatcher(policy: dict, cfg: dict, transport):
    fb_cfg = policy.get("feedback") or {}
    if not fb_cfg.get("enabled"):
        return None
    relay = cfg.get("feedback_relay")
    if relay is not None and transport is None:
        return lambda ev: relay_event(
            Path(relay["outbox_dir"]),
            ev,
            url=relay["url"],
            secret_file=Path(relay["secret_file"]),
            timeout=int(relay.get("timeout_seconds") or 10),
        )
    fb_dir = fb_cfg.get("paseo_state_dir") or cfg.get("paseo_feedback_dir")
    if not fb_dir:
        return None
    if transport is not None:
        return lambda ev: dispatch_event(Path(fb_dir), ev, transport=transport)
    return lambda ev: dispatch_event(Path(fb_dir), ev)


def _matches_trigger(run, trigger):
    # Forgejo 17 HookEventType.Event() returns "" for workflow_dispatch.
    # Only the explicit raw trigger may establish dispatch in that case.
    event = run.get("event")
    if trigger == "workflow_dispatch":
        return event in ("", trigger) and run.get("trigger_event", event) == trigger
    return event == trigger and run.get("trigger_event", event) == trigger


def _matches_dispatch(run, source, after):
    try:
        event = json.loads(run.get("event_payload") or "{}")
    except (TypeError, ValueError):
        raise Hold("invalid dispatch event") from None
    return (isinstance(event, dict) and event.get("ref") in ("main", "refs/heads/main")
            and event.get("inputs") == {"source_repo": source, "source_revision": after})


def _build_evidence(cfg, policy, after, token):
    spec = policy["image_handoff"]
    publisher = spec.get("publisher")
    slug = publisher["repo"] if publisher else policy["repo"]
    revision = publisher["revision"] if publisher else after
    trigger = "workflow_dispatch" if publisher else "push"
    root = f"/repos/{slug}/actions"
    runs = _forgejo_get_json(cfg, root + "/runs?limit=50", token)
    matches = []
    for row in runs["workflow_runs"]:
        if (row.get("commit_sha") != revision or row.get("workflow_id") != Path(spec["workflow"]).name
                or not _matches_trigger(row, trigger)):
            continue
        if publisher:
            rid = row.get("id")
            if type(rid) is not int or rid <= 0:
                raise Hold("invalid publisher run ID")
            detail = _forgejo_get_json(cfg, f"{root}/runs/{rid}", token)
            if detail.get("id") != rid:
                raise Hold("publisher run ID mismatch")
            if not _matches_dispatch(detail, policy["repo"], after):
                continue
        matches.append(row)
    if not matches:
        return None
    if len(matches) != 1:
        raise Hold("ambiguous protected build")
    run = matches[0]
    rid = run.get("id")
    if type(rid) is not int or rid <= 0:
        raise Hold("invalid build ID")
    run_path = f"{root}/runs/{rid}"
    run = _forgejo_get_json(cfg, run_path, token)
    try:
        event = json.loads(run.get("event_payload") or "{}")
    except ValueError:
        raise Hold("invalid build event") from None
    if publisher:
        if ((run.get("repository") or {}).get("private") is not True
                or (run.get("repository") or {}).get("id") != publisher["id"]
                or not _matches_dispatch(run, policy["repo"], after)):
            raise Hold("untrusted publisher dispatch")
    elif not isinstance(event, dict) or event.get("ref") != "refs/heads/main" or event.get("after") != after:
        raise Hold("untrusted build run")
    if (run.get("id") != rid or run.get("commit_sha") != revision or not _matches_trigger(run, trigger)
            or run.get("workflow_id") != Path(spec["workflow"]).name
            or (run.get("repository") or {}).get("full_name") != slug):
        raise Hold("untrusted build run")
    if run.get("status") in ("waiting", "pending", "queued", "running", "in_progress", "blocked"):
        return None
    if run.get("status") != "success":
        raise Hold("protected image build failed")
    listing = _forgejo_get_json(cfg, run_path + "/artifacts", token)
    # Forgejo 17 returns an array; older adapters wrap it in "artifacts".
    artifacts = listing.get("artifacts") if isinstance(listing, dict) else listing
    if not isinstance(artifacts, list) or any(
            not isinstance(a, dict) or (isinstance(listing, list) or "run_id" in a)
            and (type(a.get("run_id")) is not int or a["run_id"] != rid) for a in artifacts):
        raise Hold("invalid artifact listing")
    ids = [a.get("id") for a in artifacts if a.get("name") == spec["artifact"] and not a.get("expired")]
    if len(ids) != 1 or type(ids[0]) is not int or ids[0] <= 0:
        raise Hold("missing or ambiguous build receipt")
    raw = _forgejo_get_json(cfg, f"{root}/artifacts/{ids[0]}/zip", token, archive=True)
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            members = sorted(z.namelist())
            if (members not in (["receipt.json", "receipt.sig"],
                                ["receipt.json", "receipt.sig", "sbom.cdx.json"])
                    or (policy.get("environment") == "production"
                        and members != ["receipt.json", "receipt.sig", "sbom.cdx.json"])
                    or any(i.file_size > (16 << 20 if i.filename == "sbom.cdx.json" else 65536)
                           for i in z.infolist())):
                raise Hold("invalid receipt archive or missing production SBOM")
            return {"run_id": rid, "receipt": z.read("receipt.json"), "signature": z.read("receipt.sig"),
                    **({"sbom": z.read("sbom.cdx.json")} if "sbom.cdx.json" in z.namelist() else {})}
    except (zipfile.BadZipFile, RuntimeError, ValueError):
        raise Hold("invalid receipt archive") from None


def protected_tip(cfg, policy, after, token):
    if policy["image_handoff"]["source_url"] != cfg["forgejo_url"].rstrip("/") + "/" + policy["repo"]:
        raise Hold("unexpected Forgejo source")
    tip = _forgejo_get_json(cfg, f"/repos/{policy['repo']}/branches/main", token)
    if ((tip.get("commit") or {}).get("id") != after
            or _verify_branch_protection(tip, list(policy["required_contexts"])) is not None):
        raise Hold("protected main tip changed")


def _check_enrollment(targets, target, repo_dir, policy_sha):
    for entry in targets:
        if dict(entry, policy_path=None) == dict(target, policy_path=None):
            _, digest = load_delivery_policy(Path(entry["policy_path"]), repo=repo_dir)
            if digest == policy_sha:
                return
    raise Hold("Git enrollment changed")


def _process_one_item(
    cfg: dict,
    spool_file: Path,
    *,
    token: str,
    transport=None,
    skip_fetch: bool = False,
) -> dict:
    group_handoff = bool(cfg.get("spool_group_handoff", False))
    failed_dir = Path(cfg["inbox_dir"]) / "failed"
    item = read_json(_check_spool_file(spool_file, group_handoff=group_handoff), 32768)
    target = next((t for t in cfg["targets"] if t["repo"] == item.get("repo") and t["branch"] == item.get("branch")), None)
    if target is None:
        res = {"status": "rejected-unknown-target", "file": spool_file.name}
        _move_spool(spool_file, failed_dir, res, group_handoff=group_handoff)
        return res
    repo_dir = Path(target["git_repo_dir"])
    policy_path = Path(target["policy_path"])
    assert_outside_repo(policy_path, repo_dir)
    policy, policy_sha = load_delivery_policy(policy_path, repo=repo_dir)
    from delivery_policy import autonomy
    reason = autonomy(policy, "deploy")
    if reason and reason != "owner-gate-required":
        return {"status": reason, "reason": reason, "after": item["after"]}
    after = item["after"]
    branch = target["branch"]

    branch_info = _forgejo_get_json(cfg, f"/repos/{target['repo']}/branches/{quote(branch, safe='')}", token)
    bp_err = _verify_branch_protection(branch_info, list(policy["required_contexts"]))
    if bp_err is not None:
        res = {"status": f"denied-{bp_err}", "repo": target["repo"], "branch": branch, "after": after}
        _move_spool(spool_file, failed_dir, res, group_handoff=group_handoff)
        return res

    if not skip_fetch:
        if not repo_dir.exists() and policy_path.parent.parent == Path("/etc/northlift-delivery/gitops"):
            subprocess.run(["git", "init", "--bare", "--quiet", str(repo_dir)], check=True, timeout=15)
        _git_fetch_branch(target, token, cfg.get("ca_bundle"))

    contexts = _resolve_ci_contexts(cfg, target, policy, after, token)
    readiness = _evaluate_ci_readiness(list(policy["required_contexts"]), contexts)
    if readiness.startswith("failed:"):
        res = {"status": "denied-ci-failed", "reason": readiness, "after": after}
        _move_spool(spool_file, failed_dir, res, group_handoff=group_handoff)
        return res
    evidence = None
    check_tip = None
    if "image_handoff" in policy and not readiness.startswith("pending:"):
        if (target["repo"] != policy["repo"] or branch != "main"
                or policy["image_handoff"]["source_url"] != cfg["forgejo_url"].rstrip("/") + "/" + target["repo"]):
            raise Hold("build source mismatch")

        def check_tip():
            if policy_path.parent.parent == Path("/etc/northlift-delivery/gitops"):
                current = load_trigger_config(Path("/etc/northlift-delivery/worker.json"), mode="worker")
                _check_enrollment(current["targets"], target, repo_dir, policy_sha)
            protected_tip(cfg, policy, after, token)

        evidence = _build_evidence(cfg, policy, after, token)
        if not evidence:
            readiness = "pending:image-build"
    if readiness.startswith("pending:"):
        timeout_s = int(cfg.get("pending_timeout_seconds") or 300)
        elapsed = int(time.time()) - int(item.get("received_at") or 0)
        if _pending_expired(readiness, elapsed, timeout_s):
            res = {"status": "timeout-ci-pending", "reason": readiness, "after": after}
            _move_spool(spool_file, failed_dir, res, group_handoff=group_handoff)
            return res
        return {"status": "deferred-ci-pending", "reason": readiness, "after": after}

    ci_evidence = {
        "schema": 1,
        "repo": target["repo"],
        "branch": branch,
        "revision": after,
        "tree": _git_tree(repo_dir, after),
        "contexts": {ctx: contexts[ctx] for ctx in policy["required_contexts"]},
        "source": "forgejo-webhook-worker",
        "observed_at": int(time.time()),
    }
    # Pass base=None so execute_delivery compares against the stack's true deployed baseline
    # (essential after automatic rollback when Forgejo's `before` is the rolled-back commit).
    delivery_res = execute_delivery(
        repo_dir,
        policy,
        policy_sha,
        state_dir=Path(cfg["delivery_state_dir"]),
        delivery_id=item["delivery_id"],
        base=None,
        head=after,
        ci_evidence=ci_evidence,
        lookup_pr=lambda sha: _forgejo_get_json(
            cfg, f"/repos/{target['repo']}/commits/{sha}/pull", token,
        ),
        build_evidence=evidence, check_tip=check_tip,
        event_timestamp=item.get("received_at"),
        extra_functional_checks=_load_extra_checks(target, repo_dir),
        feedback_dispatcher=_make_feedback_dispatcher(policy, cfg, transport),
    )
    summary = {
        "status": "processed",
        "delivery_id": item["delivery_id"],
        "repo": target["repo"],
        "after": after,
        "outcome": delivery_res.get("outcome"),
        "verdict": delivery_res.get("verdict"),
        "processed_at": int(time.time()),
    }
    _move_spool(spool_file, Path(cfg["inbox_dir"]) / "processed", summary, group_handoff=group_handoff)
    return summary


def _safe_mtime(path: Path) -> float:
    try:
        return path.lstat().st_mtime
    except OSError:
        return 0.0


def _drain_spool(cfg: dict, inbox: Path, *, transport, skip_fetch: bool, group_handoff: bool) -> list[dict]:
    spool_files = sorted(inbox.glob("*.json"), key=_safe_mtime)
    if not spool_files:
        return []
    ca_bundle = Path(cfg["ca_bundle"]) if cfg.get("ca_bundle") else None
    try:
        token = _resolve_forgejo_token(cfg["forgejo_auth"], ca_bundle=ca_bundle)
    except Hold as exc:
        return [{"status": "token-unavailable", "reason": str(exc)}]
    results = []
    failed_dir = inbox / "failed"
    for sf in spool_files:
        try:
            results.append(_process_one_item(cfg, sf, token=token, transport=transport, skip_fetch=skip_fetch))
        except (Hold, OSError, ValueError, KeyError) as exc:
            err = {"status": "quarantined", "file": sf.name, "reason": str(exc)}
            if sf.is_symlink():
                sf.unlink(missing_ok=True)
            else:
                try:
                    _move_spool(sf, failed_dir, err, group_handoff=group_handoff)
                except (Hold, OSError):
                    pass
            results.append(err)
    return results


RECEIPT_TTL = 3600


def catch_up(cfg, target, token, inbox):
    from image_provenance import verify_receipt

    repo = Path(target["git_repo_dir"])
    policy, _ = load_delivery_policy(Path(target["policy_path"]), repo=repo)
    if target["branch"] != "main" or "image_handoff" not in policy:
        return "not-applicable"
    slug = target["repo"]
    if policy["repo"] != slug or not 0 < policy["image_handoff"]["max_receipt_age_seconds"] <= RECEIPT_TTL:
        raise Hold("invalid catch-up policy")
    state = Path(cfg["delivery_state_dir"])
    journal = read_json(trusted_file(state / (policy["komodo"]["stack_id"] + ".json")), 1048576)
    base = journal["last_known_good"]["revision"]
    if not SHA.fullmatch(base) or journal.get("active") or journal.get("circuit_open"):
        return "held"
    tip = _forgejo_get_json(cfg, f"/repos/{slug}/branches/main", token)
    sha = tip["commit"]["id"]
    if not SHA.fullmatch(sha):
        raise Hold("invalid tip")
    if sha in (base, journal.get("current_revision")):
        return "current"
    name = slug.replace("/", "__") + "__main__" + sha + ".json"
    if (sha in journal.get("builds", {}) or any(row.get("revision") == sha for row in journal["completed"].values())
            or any((folder / name).exists() for folder in (inbox, inbox / "processed", inbox / "failed"))):
        return "recorded"
    protected_tip(cfg, policy, sha, token)
    evidence = _build_evidence(cfg, policy, sha, token)
    if not evidence:
        return "waiting"
    _git_fetch_branch(target, token, cfg.get("ca_bundle"))
    if subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", base, sha],
                      timeout=15, capture_output=True).returncode:
        return "held"
    try:
        verify_receipt(
            policy, sha, evidence, int(time.time()), state=state,
            require_sbom=policy.get("environment") == "production",
        )
    except Hold:
        group = bool(cfg.get("spool_group_handoff"))
        _ensure_spool_dir(inbox / "failed", group_handoff=group, is_subdir=True)
        _atomic_write_json(inbox / "failed" / name, {"status": "invalid-receipt", "after": sha},
                           group_handoff=group, is_subdir=True)
        return "invalid-receipt"
    return spool_webhook_event(cfg, dict(schema=1, repo=slug, branch="main", ref="refs/heads/main",
                                         after=sha, before=base, received_at=int(time.time()),
                                         delivery_id="hook-" + sha[:12]))[0]


def process_inbox_once(cfg: dict, *, transport=None, skip_fetch: bool = False, reconcile=False) -> dict:
    """Drain spooled Forgejo merge webhooks and replay pending Paseo feedback events."""
    group_handoff = bool(cfg.get("spool_group_handoff", False))
    inbox = _ensure_spool_dir(Path(cfg["inbox_dir"]), group_handoff=group_handoff, is_subdir=False)
    lock_fd = os.open(inbox / ".worker.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, "a") as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"schema": 1, "status": "busy", "processed": [], "replay": None}
        if reconcile:
            ca = Path(cfg["ca_bundle"]) if cfg.get("ca_bundle") else None
            token = _resolve_forgejo_token(cfg["forgejo_auth"], ca_bundle=ca)
            statuses = {}
            for target in cfg["targets"]:
                try:
                    statuses[target["repo"]] = catch_up(cfg, target, token, inbox)
                except (Hold, ValueError, OSError, TypeError, KeyError, subprocess.TimeoutExpired):
                    statuses[target["repo"]] = "held"
            return {"schema": 1, "targets": statuses}
        results = _drain_spool(cfg, inbox, transport=transport, skip_fetch=skip_fetch, group_handoff=group_handoff)
        replay_res = None
        relay_cfg = cfg.get("feedback_relay")
        if relay_cfg is not None and transport is None:
            try:
                replay_res = replay_relay_outbox(
                    Path(relay_cfg["outbox_dir"]),
                    url=relay_cfg["url"],
                    secret_file=Path(relay_cfg["secret_file"]),
                    timeout=int(relay_cfg.get("timeout_seconds") or 10),
                )
            except Hold as exc:
                replay_res = {"status": "relay-replay-hold", "reason": str(exc)}
        else:
            fb_dir = cfg.get("paseo_feedback_dir")
            if fb_dir and Path(fb_dir).exists():
                try:
                    replay_res = replay_pending(Path(fb_dir), transport=transport)
                except Hold as exc:
                    replay_res = {"status": "replay-hold", "reason": str(exc)}
        return {"schema": 1, "status": "ok", "processed": results, "replay": replay_res}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    rcv = sub.add_parser("receive", help="Serve signed Forgejo push webhook receiver")
    rcv.add_argument("--config", type=Path, required=True)
    rcv.add_argument("--host", default="127.0.0.1")
    rcv.add_argument("--port", type=int, default=18195)

    wrk = sub.add_parser("worker", help="Drain webhook inbox and replay deferred Paseo feedback")
    wrk.add_argument("--config", type=Path, required=True)
    wrk.add_argument("--catch-up", action="store_true")
    wrk.add_argument("--once", action="store_true")
    wrk.add_argument("--interval", type=int, default=10)
    wrk.add_argument("--skip-fetch", action="store_true")

    val = sub.add_parser("validate-config", help="Validate trigger config schema")
    val.add_argument("--config", type=Path, required=True)
    val.add_argument("--mode", choices=["receive", "worker", "full"], default="full")

    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.cmd == "validate-config":
            cfg = load_trigger_config(args.config, mode=args.mode)
            print(json.dumps({"schema": 1, "status": "valid", "mode": args.mode, "targets": len(cfg["targets"])}, sort_keys=True))
            return 0
        if args.cmd == "receive":
            cfg = load_trigger_config(args.config, mode="receive")
            srv = make_receiver_server(cfg, host=args.host, port=args.port)
            print(json.dumps({"listening": f"http://{args.host}:{srv.server_port}{cfg.get('webhook_path') or '/hooks/forgejo/push'}"}, sort_keys=True), flush=True)
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
            srv.serve_forever()
            return 0
        cfg = load_trigger_config(args.config, mode="worker")
        if args.catch_up:
            print(json.dumps(process_inbox_once(cfg, reconcile=True), sort_keys=True))
            return 0
        if args.once:
            print(json.dumps(process_inbox_once(cfg, skip_fetch=args.skip_fetch), sort_keys=True))
            return 0
        while True:
            out = process_inbox_once(cfg, skip_fetch=args.skip_fetch)
            if out["processed"] or (out["replay"] and (out["replay"].get("replayed") or [])):
                print(json.dumps(out, sort_keys=True), flush=True)
            time.sleep(max(2, args.interval))
    except (Hold, OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"schema": 1, "status": "error", "reason": str(exc)}, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main())
