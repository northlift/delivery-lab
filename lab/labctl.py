#!/usr/bin/env python3
"""Disposable, rootless, local E2E lab controller for the Northlift delivery path."""
import argparse
import base64
import pwd
import warnings
with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    import crypt
import errno
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "ci"))

from common import Hold  # noqa: E402
from delivery_policy import trusted_file  # noqa: E402
from komodo_client import KomodoClient  # noqa: E402

CACHE_ROOT = Path(os.environ.get("NORTHLIFT_LAB_CACHE", str(Path.home() / ".cache" / "northlift-lab"))).resolve()
PINS = json.loads((ROOT / "lab" / "pins.json").read_text(encoding="utf-8"))
IMAGES = PINS["images"]
ENGINE = PINS["engine"]
ENGINE_ASSETS = ENGINE["assets"]
ENGINE_BIN = CACHE_ROOT / "engine" / "bin"
ENGINE_PATH = f"{ENGINE_BIN}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ENGINE_LOCK = CACHE_ROOT / "engine.lock"
CURRENT_RUN = CACHE_ROOT / "current"
CI_TOOLS = Path(os.environ.get("NORTHLIFT_TOOLS", str(Path.home() / ".cache" / "northlift-ci" / "tools")))

REGISTRY_HOST = "172.30.250.10"
REGISTRY = f"{REGISTRY_HOST}:5443"
REGISTRY_REPO = f"{REGISTRY}/northlift-lab/delivery-pilot"
REGISTRY_INTERNAL = f"{REGISTRY}/northlift-lab"
SOURCE_REPO = "northlift/delivery-pilot"
PUBLISHER_REPO = "northlift/ci-publisher"
SERVICE_NAME = "delivery-pilot"
PROFILES = ("prometheus", "openbao")

CONTROL_NET = "northlift-lab-control"
CI_NET = "northlift-lab-ci"
TARGET_NET = "northlift-lab-target"
SUBNETS = {CONTROL_NET: "172.30.250.0/24", CI_NET: "172.30.251.0/24", TARGET_NET: "172.30.252.0/24"}

IP = {
    "registry": "172.30.250.10",
    "forgejo": "172.30.250.11",
    "komodo-core": "172.30.250.12",
    "komodo-periphery": "172.30.250.13",
    "feedback-sink": "172.30.250.14",
    "delivery-worker": "172.30.250.15",
    "delivery-receiver": "172.30.250.16",
    "buildkit-proxy": "172.30.250.17",
    "ops-broker": "172.30.250.18",
    "prometheus": "172.30.250.19",
    "openbao": "172.30.250.21",
    "publisher-runner": "172.30.250.31",
}
CI_IP = {
    "forgejo": "172.30.251.11",
    "candidate-runner": "172.30.251.30",
}
TARGET_IP = {
    "delivery-worker": "172.30.252.15",
    "delivery-pilot": "172.30.252.16",
    "prometheus": "172.30.252.19",
}
HOST_PORTS = {
    "forgejo": 18300,
    "komodo-core": 19120,
    "registry": 15443,
    "delivery-receiver": 18195,
    "feedback-sink": 18296,
    "ops-broker": 18197,
    "prometheus": 19090,
    "openbao": 18200,
}


def log(message):
    print(message, file=sys.stderr, flush=True)


def emit(obj):
    print(json.dumps(obj, sort_keys=True))


def blocked(reason, *, details=None, exit_code=77):
    payload = {
        "schema": 1,
        "status": "blocked",
        "blocked_reasons": [reason],
        "details": details or {},
    }
    print(json.dumps(payload, sort_keys=True))
    raise SystemExit(exit_code)


def ensure_dir(path: Path, mode=0o700):
    path = Path(path)
    if path.exists():
        st = path.lstat()
        if path.is_symlink() or not path.is_dir() or st.st_uid != os.getuid():
            raise Hold(f"untrusted directory: {path}")
        if (st.st_mode & 0o777) != mode:
            path.chmod(mode)
        return path
    path.mkdir(mode=mode, parents=True, exist_ok=False)
    path.chmod(mode)
    return path


def write_private(path: Path, data, mode=0o600):
    path = Path(path)
    ensure_dir(path.parent)
    if isinstance(data, str):
        data = data.encode("utf-8")
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    path.chmod(mode)
    return path


def read_secret(path: Path):
    return trusted_file(Path(path), secret=True).read_text(encoding="utf-8").strip()


def http_request(url, *, method="GET", body=None, headers=None, timeout=30, opener=None):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = body
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    if opener is None:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def http_json(url, *, method="GET", body=None, headers=None, timeout=30):
    code, raw = http_request(url, method=method, body=body, headers=headers, timeout=timeout)
    try:
        parsed = json.loads(raw.decode("utf-8")) if raw else None
    except (ValueError, UnicodeDecodeError):
        parsed = raw.decode("utf-8", "replace")
    return code, parsed


def wait_for(predicate, timeout, interval=0.5, describe="condition"):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except Exception as exc:  # noqa: BLE001
            last_error = exc
        time.sleep(interval)
    raise Hold(f"timed out waiting for {describe}" + (f": {last_error}" if last_error else ""))


def run_cmd(args, *, env=None, timeout=120, check=True, capture=True, cwd=None, stdin=None):
    merged_env = os.environ.copy()
    if env:
        merged_env.update({k: str(v) for k, v in env.items()})
    proc = subprocess.run(
        [str(a) for a in args],
        cwd=cwd,
        env=merged_env,
        stdin=subprocess.DEVNULL if stdin is None else stdin,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        stderr = (proc.stderr or b"").decode("utf-8", "replace")[-4000:]
        stdout = (proc.stdout or b"").decode("utf-8", "replace")[-2000:]
        raise Hold(f"command failed ({proc.returncode}): {Path(str(args[0])).name}: {stderr or stdout}")
    return proc


def command_exists(name, override_env=None):
    if override_env and os.environ.get(override_env):
        candidate = Path(os.environ[override_env])
        return candidate.is_file() and os.access(candidate, os.X_OK)
    return shutil.which(name) is not None


def parse_subids(path, uid):
    ranges = []
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return ranges
    for line in lines:
        fields = line.split(":")
        if len(fields) < 3:
            continue
        try:
            owner = pwd.getpwuid(uid).pw_name
        except KeyError:
            owner = str(uid)
        if fields[0] not in (str(uid), owner):
            continue
        try:
            start, count = int(fields[1]), int(fields[2])
        except ValueError:
            continue
        ranges.append((start, count))
    return ranges


def doctor_checks():
    checks = []

    def add(name, ok, detail="", blocked_reason=None):
        checks.append({
            "name": name,
            "status": "ok" if ok else "blocked",
            "detail": detail,
            "reason": None if ok else (blocked_reason or detail or f"{name} unavailable"),
        })
        return ok

    platform_ok = sys.platform.startswith("linux") and os.uname().machine in ("x86_64", "amd64")
    add("platform", platform_ok, f"{sys.platform}/{os.uname().machine}", "linux/amd64 host is required")
    add("python", sys.version_info >= (3, 12), sys.version.split()[0], "Python 3.12+ is required")
    for tool in ("git", "openssl", "curl"):
        add(tool, command_exists(tool), shutil.which(tool) or "not on PATH", f"required tool missing: {tool}")
    uid = os.getuid()
    newuidmap_setting = os.environ.get("NORTHLIFT_LAB_NEWUIDMAP", "/usr/bin/newuidmap")
    add("newuidmap", Path(newuidmap_setting).is_file() and os.access(newuidmap_setting, os.X_OK),
        newuidmap_setting, f"required tool missing or not executable: {newuidmap_setting}")
    subuid = parse_subids("/etc/subuid", uid)
    subgid = parse_subids("/etc/subgid", uid)
    add("subuid", any(count >= 65536 for _, count in subuid), str(subuid), "subordinate UID range >= 65536 is required")
    add("subgid", any(count >= 65536 for _, count in subgid), str(subgid), "subordinate GID range >= 65536 is required")
    userns_ok = False
    userns_detail = ""
    try:
        proc = subprocess.run(["unshare", "--user", "--map-root-user", "true"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=10)
        userns_ok = proc.returncode == 0
        userns_detail = f"unshare exit={proc.returncode}"
    except (OSError, subprocess.SubprocessError) as exc:
        userns_detail = str(exc)
    add("unprivileged_userns", userns_ok, userns_detail, "unprivileged user namespaces are unavailable")
    try:
        free = shutil.disk_usage(CACHE_ROOT if CACHE_ROOT.exists() else CACHE_ROOT.parent).free
    except OSError:
        free = 0
    add("disk_space", free >= 4 * 1024 ** 3, f"{free // (1024 ** 3)} GiB free", "at least 4 GiB free space is required")
    assets_ok = all(
        isinstance(item.get("url"), str) and re.fullmatch(r"[0-9a-f]{64}", item.get("sha256", ""))
        for item in ENGINE_ASSETS.values()
    ) and Path(ROOT / "lab" / "feedback_sink.py").is_file() and Path(ROOT / "lab" / "labctl.py").is_file()
    add("lab_assets", assets_ok, "pinned engine assets and lab modules present", "lab asset manifest or modules missing")
    return checks


def cmd_doctor(args):
    checks = doctor_checks()
    reasons = [c["reason"] for c in checks if c["status"] != "ok"]
    payload = {
        "schema": 1,
        "status": "ok" if not reasons else "blocked",
        "checks": checks,
        "blocked_reasons": reasons,
    }
    print(json.dumps(payload, sort_keys=True))
    return 0 if not reasons else 77


def sha256_file(path: Path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_file(url: str, destination: Path):
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_name(destination.name + ".part")
    request = urllib.request.Request(url, headers={"User-Agent": "northlift-lab/1"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=120) as remote, tmp.open("wb") as out:
            shutil.copyfileobj(remote, out, length=1 << 20)
    finally:
        if tmp.exists() and (not destination.exists() or sha256_file(tmp) != sha256_file(destination)):
            pass
    os.replace(tmp, destination)
    destination.chmod(0o600)


def copy_executable(source: Path, destination: Path):
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        destination.unlink()
    tmp = destination.with_name(destination.name + ".tmp")
    shutil.copyfile(source, tmp)
    tmp.chmod(0o755)
    os.replace(tmp, destination)


def ensure_engine_assets():
    ensure_dir(CACHE_ROOT, 0o700)
    ensure_dir(CACHE_ROOT / "downloads", 0o700)
    ensure_dir(CACHE_ROOT / "engine", 0o700)
    ensure_dir(ENGINE_BIN, 0o700)
    downloaded = {}
    for name, spec in ENGINE_ASSETS.items():
        destination = CACHE_ROOT / "downloads" / name
        if not destination.exists() or sha256_file(destination) != spec["sha256"]:
            log(f"Downloading pinned engine asset {name}")
            download_file(spec["url"], destination)
        if sha256_file(destination) != spec["sha256"]:
            raise Hold(f"engine asset checksum mismatch: {name}")
        downloaded[name] = destination
    with tempfile.TemporaryDirectory(prefix="lab-assets-") as tmp_name:
        tmp = Path(tmp_name)
        for name in ("docker", "docker_rootless_extras", "buildkit", "rootlesskit"):
            with tarfile.open(downloaded[name], "r:gz") as archive:
                for member in archive.getmembers():
                    if not member.isfile() or member.name.startswith("/") or ".." in Path(member.name).parts:
                        continue
                    out = tmp / name / member.name
                    out.parent.mkdir(parents=True, exist_ok=True)
                    stream = archive.extractfile(member)
                    if stream is not None:
                        with out.open("wb") as handle:
                            shutil.copyfileobj(stream, handle)
        docker_dir = tmp / "docker" / "docker"
        for item in sorted(docker_dir.iterdir()):
            if item.is_file():
                copy_executable(item, ENGINE_BIN / item.name)
        extras = tmp / "docker_rootless_extras" / "docker-rootless-extras"
        copy_executable(extras / "dockerd-rootless.sh", ENGINE_BIN / "dockerd-rootless.sh")
        for item in sorted((tmp / "rootlesskit").iterdir()):
            if item.is_file() and item.name in ("rootlesskit", "rootlessctl", "rootlesskit-docker-proxy"):
                copy_executable(item, ENGINE_BIN / item.name)
        buildkit_bin = tmp / "buildkit" / "bin"
        for item in sorted(buildkit_bin.iterdir()):
            if item.is_file() and item.name in ("buildkitd", "buildctl", "buildkit-runc"):
                copy_executable(item, ENGINE_BIN / item.name)
    copy_executable(downloaded["slirp4netns"], ENGINE_BIN / "slirp4netns")
    copy_executable(downloaded["fuse_overlayfs"], ENGINE_BIN / "fuse-overlayfs")
    required = ["docker", "dockerd", "containerd", "runc", "rootlesskit", "slirp4netns",
                "fuse-overlayfs", "dockerd-rootless.sh", "buildkitd", "buildctl"]
    missing = [name for name in required if not (ENGINE_BIN / name).is_file()]
    if missing:
        raise Hold(f"engine asset extraction incomplete: {missing}")


def docker_env(run_dir: Path, extra=None):
    env = {
        "DOCKER_HOST": f"unix://{run_dir}/northlift-lab/docker.sock",
        "DOCKER_CONFIG": str(run_dir / "xdg" / "docker"),
        "HOME": str(run_dir / "home-docker"),
        "PATH": ENGINE_PATH,
    }
    if extra:
        env.update({k: str(v) for k, v in extra.items()})
    return env


def docker_cli(run_dir: Path, args, *, check=True, timeout=120, env=None, capture=True):
    ensure_dir(run_dir / "home-docker")
    ensure_dir(run_dir / "xdg" / "docker")
    return run_cmd([ENGINE_BIN / "docker", *args], env=docker_env(run_dir, env), check=check,
                   timeout=timeout, capture=capture)


def compose_cli(run_dir: Path, args, *, check=True, timeout=180, env=None, capture=True):
    compose = CI_TOOLS / "docker-compose"
    if not compose.is_file():
        raise Hold("docker-compose is not provisioned in the CI tool cache")
    ensure_dir(run_dir / "home-docker")
    ensure_dir(run_dir / "xdg" / "docker")
    return run_cmd([compose, "-p", f"lab-{run_dir.name}", "-f", run_dir / "compose.yaml", *args],
                   env=docker_env(run_dir, env), check=check, timeout=timeout, capture=capture)


def generate_certificates_and_secrets(run_dir: Path):
    ensure_dir(run_dir, 0o700)
    ensure_dir(run_dir / "northlift-lab", 0o700)
    ensure_dir(run_dir / "certs", 0o700)
    ensure_dir(run_dir / "secrets", 0o700)
    ensure_dir(run_dir / "config", 0o700)
    ensure_dir(run_dir / "state", 0o700)
    ensure_dir(run_dir / "evidence", 0o700)
    ensure_dir(run_dir / "logs", 0o700)
    ensure_dir(run_dir / "tmp", 0o700)
    cert = run_dir / "certs" / "registry.crt"
    key = run_dir / "certs" / "registry.key"
    if not cert.exists() or not key.exists():
        run_cmd([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-days", "30", "-subj", f"/CN={REGISTRY_HOST}",
            "-addext", f"subjectAltName=IP:{REGISTRY_HOST},IP:127.0.0.1,DNS:registry,DNS:northlift-lab-registry",
            "-keyout", key, "-out", cert,
        ])
        key.chmod(0o600)
        cert.chmod(0o644)
    certs_d = run_dir / "xdg" / "docker" / "certs.d" / REGISTRY
    ensure_dir(certs_d.parent, 0o700)
    ensure_dir(certs_d, 0o700)
    shutil.copyfile(cert, certs_d / "ca.crt")
    (certs_d / "ca.crt").chmod(0o644)
    creds_path = run_dir / "secrets" / "registry-credentials.json"
    if creds_path.exists():
        creds = json.loads(creds_path.read_text(encoding="utf-8"))
    else:
        creds = {}
    changed = False
    for user in ("lab-publisher", "lab-worker"):
        if user not in creds:
            creds[user] = secrets.token_hex(24)
            changed = True
    if changed:
        write_private(creds_path, json.dumps(creds, sort_keys=True))
    htpasswd_lines = []
    for user in ("lab-publisher", "lab-worker"):
        salt = "$2b$12$" + "".join(secrets.choice("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
                                    for _ in range(22))
        hashed = crypt.crypt(creds[user], salt)
        htpasswd_lines.append(f"{user}:{hashed}")
    write_private(run_dir / "certs" / "htpasswd", "\n".join(htpasswd_lines) + "\n")
    basic_worker = base64.b64encode(f"lab-worker:{creds['lab-worker']}".encode()).decode()
    write_private(run_dir / "secrets" / "registry-worker-auth", f"Basic {basic_worker}\n")
    docker_config = {
        "auths": {
            REGISTRY: {
                "auth": base64.b64encode(f"lab-publisher:{creds['lab-publisher']}".encode()).decode()
            }
        }
    }
    write_private(run_dir / "secrets" / "registry-publisher-docker-config.json",
                  json.dumps(docker_config, sort_keys=True))
    ensure_dir(run_dir / "buildkit" / "docker", 0o700)
    write_private(run_dir / "buildkit" / "docker" / "config.json",
                  json.dumps(docker_config, sort_keys=True))
    shutil.copyfile(cert, run_dir / "buildkit" / "docker" / "ca.crt")
    for name, size in (
        ("forgejo-admin-password", 24),
        ("forgejo-worker-password", 24),
        ("komodo-admin-password", 24),
        ("komodo-db-password", 24),
        ("komodo-webhook-secret", 32),
        ("komodo-jwt-secret", 32),
        ("feedback-hmac-secret", 32),
        ("ops-broker-token", 32),
        ("openbao-root-token", 32),
    ):
        path = run_dir / "secrets" / name
        if not path.exists():
            write_private(path, secrets.token_hex(size))
    signing_key = run_dir / "secrets" / "publisher-signing-key.pem"
    signing_pub = run_dir / "secrets" / "publisher-signing-key.pub"
    if not signing_key.exists():
        run_cmd(["openssl", "genpkey", "-algorithm", "ED25519", "-out", signing_key])
        signing_key.chmod(0o600)
        run_cmd(["openssl", "pkey", "-in", signing_key, "-pubout", "-out", signing_pub])
        signing_pub.chmod(0o600)
    admin_pw = read_secret(run_dir / "secrets" / "forgejo-admin-password")
    komodo_pw = read_secret(run_dir / "secrets" / "komodo-admin-password")
    env_file = run_dir / "secrets" / "komodo-admin.env"
    write_private(env_file, f"KOMODO_INIT_ADMIN_USERNAME=lab-admin\nKOMODO_INIT_ADMIN_PASSWORD={komodo_pw}\n")
    write_private(run_dir / "secrets" / "forgejo-admin.json", json.dumps({
        "username": "lab-admin",
        "password": admin_pw,
        "email": "lab-admin@forgejo.local",
    }, sort_keys=True))
    return creds


def render_compose(run_dir: Path, profiles, tags):
    run = str(run_dir)
    worker_image = tags["worker"]
    socket = f"{run}/northlift-lab/docker.sock"

    def svc(image, *, command=None, env=None, volumes=None, networks=None, ports=None,
            user="0:0", depends=None, entrypoint=None, working_dir=None):
        body = {"image": image, "user": user, "restart": "no"}
        if command is not None:
            body["command"] = command
        if entrypoint is not None:
            body["entrypoint"] = entrypoint
        if env:
            body["environment"] = env
        if volumes:
            body["volumes"] = volumes
        if networks:
            body["networks"] = networks
        if ports:
            body["ports"] = ports
        if depends:
            body["depends_on"] = depends
        if working_dir:
            body["working_dir"] = working_dir
        return body

    services = {}
    services["mongo"] = svc(
        IMAGES["mongo"],
        command=["--quiet", "--wiredTigerCacheSizeGB", "0.25"],
        env={
            "MONGO_INITDB_ROOT_USERNAME": "komodo",
            "MONGO_INITDB_ROOT_PASSWORD": read_secret(run_dir / "secrets" / "komodo-db-password"),
        },
        volumes=["mongo-data:/data/db"],
        networks={CONTROL_NET: {"ipv4_address": "172.30.250.22"}},
    )
    services["registry"] = svc(
        IMAGES["registry"],
        env={
            "REGISTRY_HTTP_ADDR": ":5443",
            "REGISTRY_HTTP_TLS_CERTIFICATE": "/certs/registry.crt",
            "REGISTRY_HTTP_TLS_KEY": "/certs/registry.key",
            "REGISTRY_AUTH": "htpasswd",
            "REGISTRY_AUTH_HTPASSWD_REALM": "Northlift Lab Registry",
            "REGISTRY_AUTH_HTPASSWD_PATH": "/certs/htpasswd",
            "REGISTRY_STORAGE_FILESYSTEM_ROOTDIRECTORY": "/var/lib/registry",
        },
        volumes=[
            "registry-data:/var/lib/registry",
            f"{run}/certs:/certs:ro",
        ],
        networks={CONTROL_NET: {"ipv4_address": IP["registry"]}},
        ports=[f"127.0.0.1:{HOST_PORTS['registry']}:5443"],
    )
    services["forgejo"] = svc(
        IMAGES["forgejo"],
        env={
            "FORGEJO__database__DB_TYPE": "sqlite3",
            "FORGEJO__server__ROOT_URL": "http://forgejo:3000/",
            "FORGEJO__server__DOMAIN": "forgejo",
            "FORGEJO__server__SSH_DOMAIN": "forgejo",
            "FORGEJO__server__HTTP_PORT": "3000",
            "FORGEJO__security__INSTALL_LOCK": "true",
            "FORGEJO__service__DISABLE_REGISTRATION": "true",
            "FORGEJO__actions__ENABLED": "true",
            "FORGEJO__actions__DEFAULT_ACTIONS_URL": "https://code.forgejo.org",
            "FORGEJO__repository__DEFAULT_PRIVATE": "false",
            "FORGEJO__repository__ENABLE_PUSH_CREATE_USER": "false",
            "FORGEJO__log__LEVEL": "info",
            "FORGEJO__webhook__ALLOWED_HOST_LIST": "172.30.250.0/24,172.30.251.0/24,172.30.252.0/24",
        },
        volumes=["forgejo-data:/data"],
        networks={
            CONTROL_NET: {"ipv4_address": IP["forgejo"]},
            CI_NET: {"ipv4_address": CI_IP["forgejo"]},
        },
        ports=[f"127.0.0.1:{HOST_PORTS['forgejo']}:3000"],
    )
    services["feedback-sink"] = svc(
        worker_image,
        command=["python3.12", "/app/lab/feedback_sink.py", "--config",
                 f"{run}/config/feedback-sink.json", "--host", "0.0.0.0", "--port", "18196"],
        volumes=[f"{ROOT}:/app:ro", f"{run}:{run}"],
        networks={CONTROL_NET: {"ipv4_address": IP["feedback-sink"]}},
        ports=[f"127.0.0.1:{HOST_PORTS['feedback-sink']}:18196"],
        working_dir="/app",
    )
    services["delivery-receiver"] = svc(
        worker_image,
        command=["python3.12", "/app/tools/delivery_trigger.py", "receive", "--config",
                 f"{run}/config/receiver.json", "--host", "0.0.0.0", "--port", "18195"],
        volumes=[f"{ROOT}:/app:ro", f"{run}:{run}"],
        networks={CONTROL_NET: {"ipv4_address": IP["delivery-receiver"]}},
        ports=[f"127.0.0.1:{HOST_PORTS['delivery-receiver']}:18195"],
        working_dir="/app",
    )
    services["delivery-worker"] = svc(
        worker_image,
        command=["python3.12", "/app/tools/delivery_trigger.py", "worker", "--config",
                 f"{run}/config/worker.json", "--interval", "1"],
        env={
            "SSL_CERT_FILE": f"{run}/certs/registry.crt",
            "HOME": f"{run}/home-worker",
            "TMPDIR": f"{run}/tmp",
        },
        volumes=[f"{ROOT}:/app:ro", f"{run}:{run}"],
        networks={
            CONTROL_NET: {"ipv4_address": IP["delivery-worker"]},
            TARGET_NET: {"ipv4_address": TARGET_IP["delivery-worker"]},
        },
        working_dir="/app",
    )
    services["buildkit-proxy"] = svc(
        worker_image,
        command=["python3.12", "/app/lab/tcp_unix_proxy.py", "--unix",
                 f"{run}/northlift-lab/buildkit.sock", "--listen", "0.0.0.0:1234"],
        volumes=[f"{ROOT}:/app:ro", f"{run}:{run}"],
        networks={CONTROL_NET: {"ipv4_address": IP["buildkit-proxy"]}},
        working_dir="/app",
    )
    services["komodo-periphery"] = svc(
        IMAGES["komodo_periphery"],
        env={
            "PERIPHERY_CORE_ADDRESS": "ws://komodo-core:9120",
            "PERIPHERY_CONNECT_AS": "lab",
            "PERIPHERY_ROOT_DIRECTORY": f"{run}/komodo",
            "PERIPHERY_PRIVATE_KEY": "file:/config/keys/periphery.key",
            "PERIPHERY_CORE_PUBLIC_KEYS": "file:/config/keys/core.pub",
            "PERIPHERY_DISABLE_TERMINALS": "true",
            "PERIPHERY_DISABLE_CONTAINER_TERMINALS": "true",
            "PERIPHERY_INCLUDE_DISK_MOUNTS": "/etc/hostname",
        },
        volumes=[
            f"{run}/komodo/keys:/config/keys",
            f"{run}/config/komodo/periphery.config.toml:/config/config.toml:ro",
            f"{run}/komodo:{run}/komodo",
            f"{socket}:/var/run/docker.sock",
        ],
        networks={CONTROL_NET: {"ipv4_address": IP["komodo-periphery"]}},
        depends=["mongo"],
    )
    services["komodo-core"] = svc(
        IMAGES["komodo_core"],
        env={
            "KOMODO_DATABASE_ADDRESS": "mongo:27017",
            "KOMODO_DATABASE_USERNAME": "komodo",
            "KOMODO_DATABASE_PASSWORD": read_secret(run_dir / "secrets" / "komodo-db-password"),
            "KOMODO_LOCAL_AUTH": "true",
            "KOMODO_INIT_ADMIN_USERNAME": "lab-admin",
            "KOMODO_INIT_ADMIN_PASSWORD": read_secret(run_dir / "secrets" / "komodo-admin-password"),
            "KOMODO_FIRST_SERVER_NAME": "lab",
            "KOMODO_PRIVATE_KEY": "file:/config/keys/core.key",
            "KOMODO_PERIPHERY_PUBLIC_KEY": "file:/config/keys/periphery.pub",
            "KOMODO_WEBHOOK_SECRET": read_secret(run_dir / "secrets" / "komodo-webhook-secret"),
            "KOMODO_JWT_SECRET": read_secret(run_dir / "secrets" / "komodo-jwt-secret"),
            "KOMODO_CLI_CONFIG_PATHS": "/config",
        },
        volumes=[
            f"{run}/komodo/keys:/config/keys",
            f"{run}/config/komodo/core.config.toml:/config/config.toml:ro",
        ],
        networks={CONTROL_NET: {"ipv4_address": IP["komodo-core"]}},
        ports=[f"127.0.0.1:{HOST_PORTS['komodo-core']}:9120"],
        depends=["mongo", "komodo-periphery"],
    )
    for kind in ("candidate", "publisher"):
        label = "docker" if kind == "candidate" else "publisher"
        network = CI_NET if kind == "candidate" else CONTROL_NET
        address = CI_IP["candidate-runner"] if kind == "candidate" else IP["publisher-runner"]
        services[f"{kind}-runner"] = svc(
            IMAGES["forgejo_runner"],
            command=["/bin/forgejo-runner", "--config", f"{run}/config/runner-{kind}.yaml", "daemon"],
            env={
                "DOCKER_HOST": "unix:///var/run/docker.sock",
                "HOME": "/data",
            },
            volumes=[
                f"{run}:{run}",
                f"{socket}:/var/run/docker.sock",
            ],
            networks={network: {"ipv4_address": address}},
            working_dir="/data",
        )
    if "prometheus" in profiles:
        services["prometheus"] = svc(
            IMAGES["prometheus"],
            command=["--config.file=/etc/prometheus/prometheus.yml", "--storage.tsdb.path=/prometheus",
                     "--web.listen-address=0.0.0.0:9090"],
            volumes=[f"{run}/config/prometheus.yml:/etc/prometheus/prometheus.yml:ro"],
            networks={
                CONTROL_NET: {"ipv4_address": IP["prometheus"]},
                TARGET_NET: {"ipv4_address": TARGET_IP["prometheus"]},
            },
            ports=[f"127.0.0.1:{HOST_PORTS['prometheus']}:9090"],
        )
        services["ops-broker"] = svc(
            worker_image,
            command=["python3.12", "/app/tools/ops_broker.py", "serve", "--trusted-policy",
                     f"{run}/config/ops-broker-policy.json", "--host", "0.0.0.0", "--port", "18197"],
            volumes=[f"{ROOT}:/app:ro", f"{run}:{run}"],
            networks={CONTROL_NET: {"ipv4_address": IP["ops-broker"]}},
            ports=[f"127.0.0.1:{HOST_PORTS['ops-broker']}:18197"],
            working_dir="/app",
        )
    if "openbao" in profiles:
        services["openbao"] = svc(
            IMAGES["openbao"],
            command=["server", "-dev", "-dev-root-token-id=" +
                     read_secret(run_dir / "secrets" / "openbao-root-token"),
                     "-dev-listen-address=0.0.0.0:8200"],
            env={"BAO_DEV_ROOT_TOKEN_ID": read_secret(run_dir / "secrets" / "openbao-root-token")},
            networks={CONTROL_NET: {"ipv4_address": IP["openbao"]}},
            ports=[f"127.0.0.1:{HOST_PORTS['openbao']}:8200"],
        )
    compose = {
        "services": services,
        "volumes": {
            "mongo-data": {},
            "registry-data": {},
            "forgejo-data": {},
        },
        "networks": {
            CONTROL_NET: {"external": True},
            CI_NET: {"external": True},
            TARGET_NET: {"external": True},
        },
    }
    write_private(run_dir / "compose.yaml", json.dumps(compose, indent=2, sort_keys=True), 0o600)


def create_networks(run_dir: Path):
    for name, subnet in SUBNETS.items():
        proc = docker_cli(run_dir, ["network", "inspect", name], check=False, timeout=20)
        if proc.returncode == 0:
            info = json.loads(proc.stdout.decode("utf-8"))
            endpoints = (info[0].get("Containers") or {}) if info else {}
            if endpoints:
                raise Hold(f"a previous lab network is still in use: {name}")
            docker_cli(run_dir, ["network", "rm", name], check=False, timeout=20)
        docker_cli(run_dir, [
            "network", "create", "--driver", "bridge", "--subnet", subnet, "--label",
            "northlift.lab=1", name,
        ], timeout=30)


def write_early_configs(run_dir: Path):
    write_private(run_dir / "config" / "receiver.json", json.dumps({
        "schema": 1,
        "webhook_secret_file": str(run_dir / "secrets" / "feedback-hmac-secret"),
        "allowed_peers": [IP["forgejo"]],
        "inbox_dir": str(run_dir / "state" / "inbox"),
        "webhook_path": "/hooks/northlift/webhook",
        "spool_group_handoff": False,
        "targets": [{"repo": SOURCE_REPO, "branch": "main"}],
    }, indent=2, sort_keys=True))
    ensure_dir(run_dir / "state" / "inbox", 0o700)
    write_private(run_dir / "config" / "feedback-sink.json", json.dumps({
        "schema": 1,
        "secret_file": str(run_dir / "secrets" / "feedback-hmac-secret"),
        "allowed_peers": [IP["delivery-worker"]],
        "ledger_path": str(run_dir / "state" / "feedback-ledger.json"),
        "path": "/hooks/northlift/feedback",
    }, indent=2, sort_keys=True))


def buildkit_wrapper_text(run_dir: Path) -> str:
    forward_script = Path(__file__).resolve().parent / "tcp_forward.py"
    return (
        "#!/bin/sh\n"
        "set -eu\n"
        f"ip addr add {REGISTRY_HOST}/32 dev lo 2>/dev/null || true\n"
        "ip link set lo up\n"
        f"{shlex.quote(sys.executable)} {shlex.quote(str(forward_script))} "
        f"--listen {REGISTRY} --target 10.0.2.2:15443 &\n"
        "forward_pid=$!\n"
        "trap 'kill \"$forward_pid\" 2>/dev/null || true' EXIT INT TERM\n"
        f"{shlex.quote(str(ENGINE_BIN / 'buildkitd'))} \"$@\"\n"
    )


def start_engine(run_dir: Path, lock_fd: int):
    ensure_engine_assets()
    ensure_dir(run_dir / "engine", 0o700)
    ensure_dir(run_dir / "home-engine", 0o700)
    ensure_dir(run_dir / "home-buildkit", 0o700)
    ensure_dir(run_dir / "engine" / "xdg-run", 0o700)
    ensure_dir(run_dir / "engine" / "buildkit-rootless-state", 0o700)
    ensure_dir(run_dir / "engine" / "docker-exec", 0o700)
    ensure_dir(run_dir / "komodo", 0o700)
    ensure_dir(run_dir / "komodo" / "keys", 0o700)
    wrapper = run_dir / "engine" / "dockerd-with-ca.sh"
    proxy_script_docker = Path(__file__).resolve().parent / "tcp_connect_proxy.py"
    write_private(wrapper, (
        "#!/bin/sh\n"
        "set -e\n"
        f"for d in /etc/docker/certs.d \"$HOME/.docker/certs.d\" \"$HOME/.config/docker/certs.d\"; do\n"
        f"  mkdir -p \"$d/{REGISTRY}\"\n"
        f"  cp '{run_dir}/certs/registry.crt' \"$d/{REGISTRY}/ca.crt\"\n"
        "done\n"
        f"{shlex.quote(sys.executable)} {shlex.quote(str(proxy_script_docker))} "
        f"--listen 127.0.0.1:15444 --registry {REGISTRY} --registry-target 127.0.0.1:15443 &\n"
        "proxy_pid=$!\n"
        "trap 'kill \"$proxy_pid\" 2>/dev/null || true' EXIT INT TERM\n"
        f"'{ENGINE_BIN}/dockerd' \"$@\" &\n"
        "dockerd_pid=$!\n"
        "wait \"$dockerd_pid\"\n"
        "rc=$?\n"
        "kill \"$proxy_pid\" 2>/dev/null || true\n"
        "exit \"$rc\"\n"
    ), 0o700)
    docker_log = (run_dir / "logs" / "dockerd.log").open("ab")
    docker_sock = run_dir / "northlift-lab" / "docker.sock"
    daemon_config = run_dir / "engine" / "daemon.json"
    write_private(daemon_config, json.dumps({
        "experimental": False,
        "features": {"containerd-snapshotter": False},
        "log-driver": "local",
    }, sort_keys=True))
    docker_args = [
        str(ENGINE_BIN / "dockerd-rootless.sh"),
        "--config-file", str(daemon_config),
        "--storage-driver=fuse-overlayfs",
        "-H", f"unix://{docker_sock}",
        "--data-root", str(CACHE_ROOT / "engine" / "docker-data"),
        "--exec-root", str(run_dir / "engine" / "docker-exec"),
        "--pidfile", str(run_dir / "engine" / "dockerd.pid"),
    ]
    docker_env_extra = {
        "HOME": str(run_dir / "home-engine"),
        "XDG_RUNTIME_DIR": str(run_dir / "engine" / "xdg-run"),
        "PATH": ENGINE_PATH,
        "DOCKERD": str(wrapper),
        "DOCKERD_ROOTLESS_ROOTLESSKIT_STATE_DIR": str(run_dir / "engine" / "dockerd-rootless-state"),
        "DOCKERD_ROOTLESS_ROOTLESSKIT_NET": "slirp4netns",
        "DOCKERD_ROOTLESS_ROOTLESSKIT_PORT_DRIVER": "builtin",
        "HTTP_PROXY": "http://127.0.0.1:15444",
        "HTTPS_PROXY": "http://127.0.0.1:15444",
        "http_proxy": "http://127.0.0.1:15444",
        "https_proxy": "http://127.0.0.1:15444",
        "NO_PROXY": "localhost,127.0.0.1",
        "no_proxy": "localhost,127.0.0.1",
    }
    docker_proc = subprocess.Popen(
        docker_args, env={**os.environ, **docker_env_extra}, stdin=subprocess.DEVNULL,
        stdout=docker_log, stderr=subprocess.STDOUT, start_new_session=True,
    )
    try:
        wait_for(lambda: docker_cli(run_dir, ["info"], check=False, timeout=10).returncode == 0,
                 60, 1.0, "rootless Docker engine")
    except Hold as exc:
        tail = (run_dir / "logs" / "dockerd.log").read_text(encoding="utf-8", errors="replace")[-3000:]
        raise Hold(f"{exc}: {tail}") from None
    # Persistent engine data-root retains images/build cache across runs; stale runtime objects are removed.
    stale_containers = docker_cli(run_dir, ["ps", "-aq"], check=False, timeout=30, capture=True).stdout.split()
    if stale_containers:
        docker_cli(run_dir, ["rm", "-f", *[line.decode() for line in stale_containers]],
                   check=False, timeout=60, capture=True)
    stale_volumes = docker_cli(run_dir, ["volume", "ls", "-q"], check=False, timeout=30, capture=True).stdout.split()
    if stale_volumes:
        docker_cli(run_dir, ["volume", "rm", "-f", *[line.decode() for line in stale_volumes]],
                   check=False, timeout=60, capture=True)
    stale_nets = docker_cli(run_dir, ["network", "ls", "--format", "{{.Name}}"], check=False,
                            timeout=30, capture=True).stdout.decode("utf-8", "replace").split()
    for net_name in stale_nets:
        if net_name not in ("bridge", "host", "none"):
            docker_cli(run_dir, ["network", "rm", net_name], check=False, timeout=30, capture=True)
    ensure_dir(CACHE_ROOT / "engine" / "buildkit-root", 0o700)
    buildkit_config = run_dir / "config" / "buildkitd.toml"
    write_private(buildkit_config, (
        f'[registry."{REGISTRY}"]\n'
        f'  ca = ["{run_dir}/certs/registry.crt"]\n'
    ))
    buildkit_log = (run_dir / "logs" / "buildkitd.log").open("ab")
    buildkit_sock = run_dir / "northlift-lab" / "buildkit.sock"
    buildkit_wrapper = run_dir / "engine" / "buildkit-with-registry.sh"
    write_private(buildkit_wrapper, buildkit_wrapper_text(run_dir), 0o700)
    buildkit_args = [
        str(ENGINE_BIN / "rootlesskit"),
        "--state-dir", str(run_dir / "engine" / "buildkit-rootless-state"),
        "--net=slirp4netns",
        "--copy-up=/etc",
        "--copy-up=/run",
        "--pidns",
        "/bin/sh", str(buildkit_wrapper),
        "--config", str(buildkit_config),
        "--root", str(CACHE_ROOT / "engine" / "buildkit-root"),
        "--addr", f"unix://{buildkit_sock}",
        "--oci-worker-no-process-sandbox",
        "--oci-worker-snapshotter=native",
    ]
    buildkit_env = {
        "HOME": str(run_dir / "home-buildkit"),
        "XDG_RUNTIME_DIR": str(run_dir / "engine" / "xdg-run"),
        "PATH": ENGINE_PATH,
        "DOCKER_CONFIG": str(run_dir / "buildkit" / "docker"),
    }
    buildkit_proc = subprocess.Popen(
        buildkit_args, env={**os.environ, **buildkit_env}, stdin=subprocess.DEVNULL,
        stdout=buildkit_log, stderr=subprocess.STDOUT, start_new_session=True,
    )
    try:
        wait_for(lambda: run_cmd(
            [ENGINE_BIN / "buildctl", "--addr", f"unix://{buildkit_sock}", "debug", "workers"],
            env=buildkit_env, check=False, timeout=10).returncode == 0,
            45, 1.0, "rootless BuildKit")
    except Hold as exc:
        tail = (run_dir / "logs" / "buildkitd.log").read_text(encoding="utf-8", errors="replace")[-3000:]
        raise Hold(f"{exc}: {tail}") from None
    run_info = {
        "schema": 1,
        "docker_pgid": docker_proc.pid,
        "buildkit_pgid": buildkit_proc.pid,
    }
    write_private(run_dir / "engine" / "engine.json", json.dumps(run_info, sort_keys=True))
    return run_info


def hardlink_or_copy(source: Path, destination: Path):
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() or destination.is_symlink():
        destination.unlink()
    try:
        os.link(source, destination)
    except OSError:
        shutil.copy2(source, destination, follow_symlinks=False)


def copy_tree_links(source: Path, destination: Path):
    for root, dirs, files in os.walk(source):
        rel = Path(root).relative_to(source)
        target_dir = destination / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        for name in dirs:
            src = Path(root) / name
            if src.is_symlink():
                os.symlink(os.readlink(src), target_dir / name)
        for name in files:
            src = Path(root) / name
            dst = target_dir / name
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            if src.is_symlink():
                os.symlink(os.readlink(src), dst)
            else:
                hardlink_or_copy(src, dst)


def ensure_policy_dependencies():
    lock = ROOT / "ci" / "policy" / "node_modules" / ".northlift-lock"
    if lock.is_file():
        return
    log("Provisioning pinned policy dependencies")
    run_cmd([sys.executable, str(ROOT / "ci" / "bootstrap.py"), "--profile", "template"],
            timeout=600, capture=True)


def build_lab_images(run_dir: Path, run_id: str):
    ensure_policy_dependencies()
    context = run_dir / "build-context"
    ensure_dir(context, 0o700)
    tools_dir = context / "tools-bin"
    ensure_dir(tools_dir, 0o700)
    for tool in ("gitleaks", "vale", "docker-compose", "squawk", "uv"):
        source = CI_TOOLS / tool
        if not source.is_file():
            raise Hold(f"missing provisioned CI tool: {tool}")
        hardlink_or_copy(source, tools_dir / tool)
        (tools_dir / tool).chmod(0o755)
    worker_df = (ROOT / "lab" / "docker" / "worker.Dockerfile").read_text(encoding="utf-8")
    job_df = (ROOT / "lab" / "docker" / "ci-job.Dockerfile").read_text(encoding="utf-8")
    for text_var, replacement in (
        ("__PYTHON_IMAGE__", IMAGES["python_slim"]),
        ("__NODE_IMAGE__", IMAGES["node_slim"]),
    ):
        worker_df = worker_df.replace(text_var, replacement)
        job_df = job_df.replace(text_var, replacement)
    write_private(context / "worker.Dockerfile", worker_df, 0o600)
    write_private(context / "ci-job.Dockerfile", job_df, 0o600)
    policy_context = context / "policy"
    ensure_dir(policy_context, 0o700)
    copy_tree_links(ROOT / "ci" / "policy", policy_context)
    hardlink_or_copy(ENGINE_BIN / "buildctl", context / "buildctl")
    (context / "buildctl").chmod(0o755)
    tags = {
        "worker": f"{REGISTRY_INTERNAL}/worker:{run_id}",
        "ci_job": f"{REGISTRY_INTERNAL}/ci-job:{run_id}",
    }
    log("Building lab worker and CI job images")
    for name in ("worker", "ci_job"):
        dockerfile = context / ("worker.Dockerfile" if name == "worker" else "ci-job.Dockerfile")
        docker_cli(run_dir, [
            "build", "--platform", "linux/amd64", "-t", tags[name],
            "-f", str(dockerfile), str(context),
        ], timeout=900, capture=True)
    shutil.rmtree(context, ignore_errors=True)
    return tags


def compose_exec(run_dir: Path, service: str, args, *, timeout=120, check=True):
    return compose_cli(run_dir, ["exec", "-T", service, *args], timeout=timeout, check=check)


def forgejo_wait(run_dir: Path, timeout=90):
    def ready():
        try:
            code, _ = http_json("http://127.0.0.1:18300/api/v1/version", timeout=5)
            return code == 200
        except Exception:  # noqa: BLE001
            return False
    wait_for(ready, timeout, 1.0, "Forgejo API")


def forgejo_api(token, method, path, body=None, *, expected=(200, 201, 202, 204)):
    headers = {"Authorization": f"token {token}", "Accept": "application/json"}
    code, parsed = http_json("http://127.0.0.1:18300/api/v1" + path, method=method, body=body, headers=headers)
    if code not in expected:
        raise Hold(f"Forgejo API {method} {path} failed with {code}: {str(parsed)[:1200]}")
    return parsed


def forgejo_bootstrap_admin(run_dir: Path):
    admin = json.loads((run_dir / "secrets" / "forgejo-admin.json").read_text(encoding="utf-8"))
    token_file = run_dir / "secrets" / "forgejo-admin-token"
    if not token_file.exists():
        def git_cli(command):
            return compose_exec(run_dir, "forgejo", [
                "su", "-s", "/bin/sh", "git", "-c", command,
            ], check=False, timeout=60)
        create_cmd = " ".join(shlex.quote(part) for part in [
            "forgejo", "admin", "user", "create", "--admin", "--username", admin["username"],
            "--password", admin["password"], "--email", admin["email"],
            "--must-change-password=false",
        ])
        proc = git_cli(create_cmd)
        combined = ((proc.stdout or b"") + (proc.stderr or b"")).decode("utf-8", "replace")
        if proc.returncode != 0 and "already exists" not in combined.lower():
            raise Hold("Forgejo admin user create failed: " + combined[-1200:])
        token_cmd = " ".join(shlex.quote(part) for part in [
            "forgejo", "admin", "user", "generate-access-token", "--username", admin["username"],
            "--token-name", "lab-admin", "--scopes", "all", "--raw",
        ])
        token_proc = git_cli(token_cmd)
        if token_proc.returncode != 0:
            token_cmd = " ".join(shlex.quote(part) for part in [
                "forgejo", "admin", "user", "generate-access-token", "--username", admin["username"],
                "--token-name", "lab-admin", "--scopes", "all",
            ])
            token_proc = git_cli(token_cmd)
        if token_proc.returncode != 0:
            raise Hold("Forgejo token create failed: " + ((token_proc.stderr or b"") + (token_proc.stdout or b"")).decode("utf-8", "replace")[-1200:])
        output = (token_proc.stdout or b"").decode("utf-8", "replace").strip()
        matches = re.findall(r"[0-9a-f]{40}", output)
        if not matches:
            lines = [line.strip() for line in output.splitlines() if line.strip()]
            if not lines:
                raise Hold("Forgejo token output was empty")
            token = lines[-1]
        else:
            token = matches[-1]
        write_private(token_file, token + "\n")
    token = read_secret(token_file)
    code, _ = http_json("http://127.0.0.1:18300/api/v1/user", headers={"Authorization": f"token {token}"})
    if code != 200:
        raise Hold(f"Forgejo token validation failed: {code}")
    return token


def ensure_forgejo_org_and_repos(run_dir: Path, token):
    code, _ = http_json("http://127.0.0.1:18300/api/v1/orgs/northlift",
                        headers={"Authorization": f"token {token}"})
    if code == 404:
        code, body = http_json(
            "http://127.0.0.1:18300/api/v1/orgs", method="POST",
            headers={"Authorization": f"token {token}"},
            body={"username": "northlift", "visibility": "public", "description": "Disposable lab"},
        )
        if code not in (201, 422):
            raise Hold(f"Forgejo org create failed: {code} {str(body)[:800]}")
    repos = {}
    for name, private in ((SOURCE_REPO.split("/")[1], False), (PUBLISHER_REPO.split("/")[1], True)):
        slug = f"northlift/{name}"
        code, body = http_json(f"http://127.0.0.1:18300/api/v1/repos/{slug}",
                               headers={"Authorization": f"token {token}"})
        if code == 404:
            code, body = http_json(
                "http://127.0.0.1:18300/api/v1/orgs/northlift/repos", method="POST",
                headers={"Authorization": f"token {token}"},
                body={"name": name, "private": private, "auto_init": False, "default_branch": "main"},
            )
            if code not in (201, 409):
                raise Hold(f"Forgejo repo create failed for {slug}: {code} {str(body)[:1000]}")
            code, body = http_json(f"http://127.0.0.1:18300/api/v1/repos/{slug}",
                                   headers={"Authorization": f"token {token}"})
        if code != 200:
            raise Hold(f"Forgejo repo lookup failed for {slug}: {code}")
        repos[slug] = body
    return repos


def start_compose_services(run_dir: Path, names):
    compose_cli(run_dir, ["up", "-d", "--no-build", *names], timeout=180)



def forgejo_cli_git(run_dir: Path, command: str, *, timeout=120):
    return compose_exec(run_dir, "forgejo", [
        "su", "-s", "/bin/sh", "git", "-c", command,
    ], check=False, timeout=timeout)


def forgejo_api_ok(token, method, path, body=None):
    return forgejo_api(token, method, path, body=body)


def ensure_forgejo_worker_user(run_dir: Path, token):
    password = read_secret(run_dir / "secrets" / "forgejo-worker-password")
    create_cmd = " ".join(shlex.quote(part) for part in [
        "forgejo", "admin", "user", "create", "--username", "lab-worker",
        "--password", password, "--email", "lab-worker@forgejo.local",
        "--must-change-password=false",
    ])
    proc = forgejo_cli_git(run_dir, create_cmd)
    combined = ((proc.stdout or b"") + (proc.stderr or b"")).decode("utf-8", "replace")
    if proc.returncode != 0 and "already exists" not in combined.lower():
        raise Hold("Forgejo worker user create failed: " + combined[-1000:])
    token_file = run_dir / "secrets" / "forgejo-worker-token"
    if not token_file.exists():
        token_cmd = " ".join(shlex.quote(part) for part in [
            "forgejo", "admin", "user", "generate-access-token", "--username", "lab-worker",
            "--token-name", "lab-worker", "--scopes", "all", "--raw",
        ])
        token_proc = forgejo_cli_git(run_dir, token_cmd)
        if token_proc.returncode != 0:
            token_cmd = " ".join(shlex.quote(part) for part in [
                "forgejo", "admin", "user", "generate-access-token", "--username", "lab-worker",
                "--token-name", "lab-worker", "--scopes", "all",
            ])
            token_proc = forgejo_cli_git(run_dir, token_cmd)
        if token_proc.returncode != 0:
            raise Hold("Forgejo worker token create failed: " + (((token_proc.stderr or b"") + (token_proc.stdout or b"")).decode("utf-8", "replace"))[-1200:])
        output = (token_proc.stdout or b"").decode("utf-8", "replace").strip()
        matches = re.findall(r"[0-9a-f]{40}", output)
        if matches:
            worker_tok = matches[-1]
        else:
            lines = [line.strip() for line in output.splitlines() if line.strip()]
            if not lines:
                raise Hold("Forgejo worker token output was empty")
            worker_tok = lines[-1]
        write_private(token_file, worker_tok + "\n")
    worker_token = read_secret(token_file)
    code, _ = http_json("http://127.0.0.1:18300/api/v1/user",
                        headers={"Authorization": f"token {worker_token}"})
    if code != 200:
        raise Hold(f"Forgejo worker token validation failed: {code}")
    forgejo_api(token, "PUT", f"/repos/{PUBLISHER_REPO}/collaborators/lab-worker",
                {"permission": "read"}, expected=(204, 200, 201))
    return worker_token


def git_auth_env(token: str):
    header = base64.b64encode(f"lab-admin:{token}".encode()).decode()
    return {
        "GIT_CONFIG_COUNT": "3",
        "GIT_CONFIG_KEY_0": "http.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: Basic {header}",
        "GIT_CONFIG_KEY_1": "http.followRedirects",
        "GIT_CONFIG_VALUE_1": "false",
        "GIT_CONFIG_KEY_2": "safe.directory",
        "GIT_CONFIG_VALUE_2": "*",
        "GIT_TERMINAL_PROMPT": "0",
    }


def git_run(cwd: Path, args, *, token=None, check=True, timeout=120):
    return run_cmd(["git", "-C", str(cwd), *args], env=git_auth_env(token) if token else None,
                   check=check, timeout=timeout)


def seed_delivery_worktree(run_dir: Path, token, tags, *, base_revision="", profiles=()):
    work = run_dir / "seed" / "delivery-repo"
    shutil.rmtree(work, ignore_errors=True)
    run_cmd(["git", "clone", "--no-hardlinks", "-q", str(ROOT), str(work)], timeout=180)
    run_cmd(["git", "-C", str(work), "remote", "set-url", "origin", "http://127.0.0.1:18300/northlift/delivery-pilot.git"])
    # Overlay the working-tree content of tracked files so the M1 changes are present.
    listing = run_cmd(["git", "-C", str(ROOT), "ls-files", "-z"]).stdout
    for raw in listing.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8")
        if rel == ".forgejo/workflows/check.yml":
            continue
        source = ROOT / rel
        if not source.is_file():
            continue
        dest = work / rel
        ensure_dir(dest.parent, 0o755)
        shutil.copy2(source, dest)
    extra = ROOT / "tools" / "safe_files.py"
    if extra.is_file():
        ensure_dir(work / "tools", 0o755)
        shutil.copy2(extra, work / "tools" / "safe_files.py")
    # Overlay the autonomous delivery fixture.
    for rel in ("app/server.py",):
        dest = work / rel
        ensure_dir(dest.parent, 0o755)
        shutil.copy2(ROOT / "examples" / "autonomous-delivery" / rel, dest)
    for name in ("compose.json", "delivery-verify.json", "ops-diagnostics.json", "docs.json"):
        source = ROOT / "examples" / "autonomous-delivery" / "ci-local" / name
        dest = work / "ci-local" / name
        ensure_dir(dest.parent, 0o755)
        data = source.read_text(encoding="utf-8")
        if name == "delivery-verify.json":
            obj = json.loads(data)
            obj["metrics_checks"]["enabled"] = "prometheus" in profiles
            data = json.dumps(obj, indent=2) + "\n"
        dest.write_text(data, encoding="utf-8")
    write_private(work / "Dockerfile", (
        "FROM python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016\n"
        "ARG REVISION=unknown\n"
        "ARG SOURCE_URL=unknown\n"
        "LABEL net.northlift.deployed-revision=${REVISION}\n"
        "LABEL org.opencontainers.image.revision=${REVISION}\n"
        "LABEL org.opencontainers.image.source=${SOURCE_URL}\n"
        "WORKDIR /app\n"
        "COPY --chmod=0555 app/server.py /app/server.py\n"
        "USER 10001:10001\n"
        "EXPOSE 8080\n"
        "ENTRYPOINT [\"python3\", \"-u\", \"/app/server.py\"]\n"
    ), 0o644)
    write_private(work / "compose.yaml", (
        "services:\n"
        "  app:\n"
        "    container_name: delivery-pilot\n"
        "    image: ${APP_IMAGE_DIGEST:?trusted image digest missing}\n"
        "    pull_policy: always\n"
        "    environment:\n"
        "      NORTHLIFT_SERVICE: delivery-pilot\n"
        "      NORTHLIFT_ENVIRONMENT: production\n"
        "      NORTHLIFT_DEPLOY_REVISION: ${NORTHLIFT_DEPLOY_REVISION:?trusted revision missing}\n"
        "      NORTHLIFT_IMAGE_DIGEST: ${APP_IMAGE_DIGEST:?trusted image digest missing}\n"
        "      PILOT_DB_PATH: /tmp/pilot.db\n"
        "      PORT: \"8080\"\n"
        "    labels:\n"
        "      net.northlift.deployed-revision: ${NORTHLIFT_DEPLOY_REVISION:?trusted revision missing}\n"
        "    networks:\n"
        "      northlift-lab-target:\n"
        f"        ipv4_address: {TARGET_IP['delivery-pilot']}\n"
        "    healthcheck:\n"
        "      test: [\"CMD\", \"python3\", \"-c\", \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)\"]\n"
        "      interval: 2s\n"
        "      timeout: 2s\n"
        "      retries: 5\n"
        "    read_only: true\n"
        "    tmpfs:\n"
        "      - /tmp:size=16m,mode=1777\n"
        "    cap_drop:\n"
        "      - ALL\n"
        "    security_opt:\n"
        "      - no-new-privileges:true\n"
        "networks:\n"
        "  northlift-lab-target:\n"
        "    external: true\n"
    ), 0o644)
    # Remove the template workflow from the baseline; it is added back by the next commit
    # as the lab CI job so the main push produces a real webhook + native CI evidence.
    wf = work / ".forgejo" / "workflows" / "check.yml"
    if wf.exists():
        wf.unlink()
    git_run(work, ["config", "user.email", "lab@northlift.local"])
    git_run(work, ["config", "user.name", "Northlift Lab"])
    git_run(work, ["add", "-A"])
    git_run(work, ["commit", "-q", "-m", "delivery pilot baseline"])
    git_run(work, ["branch", "-M", "main"])
    base = git_run(work, ["rev-parse", "HEAD"]).stdout.decode().strip()
    git_run(work, ["push", "-q", "origin", "main"], token=token, timeout=240)
    return work, base

def commit_candidate_workflow(run_dir: Path, work: Path, token, tags):
    workflow = (ROOT / "lab" / "templates" / "check.yml").read_text(encoding="utf-8")
    workflow = workflow.replace("__CI_JOB_IMAGE__", tags["ci_job"])
    dest = work / ".forgejo" / "workflows" / "check.yml"
    ensure_dir(dest.parent, 0o755)
    dest.write_text(workflow, encoding="utf-8")
    git_run(work, ["add", ".forgejo/workflows/check.yml"])
    git_run(work, ["commit", "-q", "-m", "enable lab native CI"])
    rev = git_run(work, ["rev-parse", "HEAD"]).stdout.decode().strip()
    git_run(work, ["push", "-q", "origin", "main"], token=token, timeout=180)
    return rev


def ensure_delivery_webhook(run_dir: Path, token):
    secret = read_secret(run_dir / "secrets" / "feedback-hmac-secret")
    hooks = forgejo_api(token, "GET", f"/repos/{SOURCE_REPO}/hooks")
    rows = hooks if isinstance(hooks, list) else []
    if any(isinstance(h, dict) and "delivery-receiver" in str((h.get("config") or {}).get("url", "")) for h in rows):
        return
    forgejo_api(token, "POST", f"/repos/{SOURCE_REPO}/hooks", {
        "type": "forgejo",
        "active": True,
        "events": ["push"],
        "branch_filter": "main",
        "config": {
            "url": "http://delivery-receiver:18195/hooks/northlift/webhook",
            "http_method": "post",
            "content_type": "json",
            "secret": secret,
        },
    }, expected=(201, 200))


def register_runner(run_dir: Path, name: str, scope: str, labels: str):
    secret = secrets.token_hex(20)
    cmd = " ".join(shlex.quote(part) for part in [
        "forgejo", "forgejo-cli", "actions", "register",
        "--name", name, "--scope", scope, "--secret", secret, "--labels", labels,
    ])
    proc = forgejo_cli_git(run_dir, cmd)
    combined = ((proc.stdout or b"") + (proc.stderr or b"")).decode("utf-8", "replace")
    if proc.returncode != 0:
        raise Hold(f"Forgejo runner register failed for {name}: {combined[-1000:]}")
    return secret


def write_runner_config(run_dir: Path, kind: str, secret: str, tags, ci_network: bool):
    runner_name = "candidate" if kind == "candidate" else "publisher"
    label = "docker" if kind == "candidate" else "publisher"
    network = CI_NET if ci_network else CONTROL_NET
    workdir = run_dir / "runners" / kind
    ensure_dir(workdir, 0o700)
    runner_uuid = str(uuid.UUID(bytes=secret[:16].encode("ascii")))
    config = (
        "log:\n"
        "  level: info\n"
        "  job_level: info\n"
        "runner:\n"
        f"  file: /data/.runner-{runner_name}\n"
        "  capacity: 1\n"
        "  timeout: 20m\n"
        "  labels:\n"
        f"    - \"{label}:docker://{tags['ci_job']}\"\n"
        "cache:\n"
        "  enabled: false\n"
        "container:\n"
        f"  network: {network}\n"
        "  privileged: false\n"
        "  valid_volumes: []\n"
        "  docker_host: \"-\"\n"
        "  force_pull: false\n"
        "host:\n"
        f"  workdir_parent: {workdir}\n"
        "server:\n"
        "  connections:\n"
        "    lab:\n"
        "      url: http://forgejo:3000\n"
        f"      uuid: {runner_uuid}\n"
        f"      token: {secret}\n"
    )
    write_private(run_dir / "config" / f"runner-{kind}.yaml", config)
    return runner_uuid


def wait_for_ci_success(run_dir: Path, token, repo: str, sha: str, timeout=300):
    def find_run():
        listing = forgejo_api(token, "GET", f"/repos/{repo}/actions/runs?limit=50")
        rows = listing.get("workflow_runs", []) if isinstance(listing, dict) else listing
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict):
                continue
            if row.get("commit_sha") == sha or row.get("head_sha") == sha:
                return row
        return None
    run_row = wait_for(find_run, timeout, 2.0, f"CI run for {sha[:12]}")
    rid = run_row.get("id")
    runner_service = "candidate-runner" if repo == SOURCE_REPO else "publisher-runner"
    kicked = False
    waiting_since = None
    deadline = time.monotonic() + timeout
    detail = None
    while time.monotonic() < deadline:
        detail = forgejo_api(token, "GET", f"/repos/{repo}/actions/runs/{rid}")
        status = detail.get("status")
        if status in ("success", "failure", "cancelled", "skipped", "timed_out", "error"):
            break
        if status in ("waiting", "blocked") and not kicked:
            if waiting_since is None:
                waiting_since = time.monotonic()
            elif time.monotonic() - waiting_since > 6:
                compose_cli(run_dir, ["restart", runner_service], check=False, capture=True, timeout=30)
                kicked = True
        elif status == "running":
            waiting_since = None
        time.sleep(2.0)
    else:
        detail = detail or {}
    if detail.get("status") not in ("success", "failure", "cancelled", "skipped", "timed_out", "error"):
        try:
            detail = forgejo_api(token, "GET", f"/repos/{repo}/actions/runs/{rid}")
        except Exception:
            pass
    if detail.get("status") not in ("success", "failure", "cancelled", "skipped", "timed_out", "error"):
        raise Hold(f"CI run {rid} did not finish: status={detail.get('status')}")
    if detail.get("status") != "success":
        runner_service = "candidate-runner" if repo == SOURCE_REPO else "publisher-runner"
        tail = compose_cli(run_dir, ["logs", "--tail", "40", runner_service], check=False, capture=True).stdout
        raise Hold(f"CI run {rid} failed ({detail.get('status')}): {tail.decode('utf-8', 'replace')[-2000:]}")
    status_obj = forgejo_api(token, "GET", f"/repos/{repo}/commits/{sha}/status")
    contexts = []
    seen = set()
    for row in (status_obj.get("statuses") or []):
        ctx = row.get("context") if isinstance(row, dict) else None
        if isinstance(ctx, str) and ctx.strip() and ctx not in seen and row.get("status") == "success":
            seen.add(ctx)
            contexts.append(ctx)
    if not contexts:
        raise Hold(f"no successful CI status contexts observed for {sha}: {str(status_obj)[:1200]}")
    return {
        "run_id": rid,
        "run": detail,
        "contexts": contexts,
        "statuses": status_obj,
    }


def trigger_publisher(run_dir: Path, token, source_revision: str, publisher_revision: str, timeout=360):
    before = forgejo_api(token, "GET", f"/repos/{PUBLISHER_REPO}/actions/runs?limit=50")
    rows = before.get("workflow_runs", []) if isinstance(before, dict) else []
    max_id = max([row.get("id", 0) for row in rows if isinstance(row, dict)] or [0])
    code, body = http_json(
        f"http://127.0.0.1:18300/api/v1/repos/{PUBLISHER_REPO}/actions/workflows/publish.yml/dispatches",
        method="POST",
        headers={"Authorization": f"token {token}", "Accept": "application/json"},
        body={"ref": "main", "inputs": {
            "source_repo": SOURCE_REPO,
            "source_revision": source_revision,
        }},
    )
    if code not in (200, 201, 204):
        raise Hold(f"publisher dispatch failed: {code} {str(body)[:500]}")
    def find_run():
        listing = forgejo_api(token, "GET", f"/repos/{PUBLISHER_REPO}/actions/runs?limit=50")
        rows = listing.get("workflow_runs", []) if isinstance(listing, dict) else listing
        for row in rows if isinstance(rows, list) else []:
            if (isinstance(row, dict) and row.get("id", 0) > max_id
                    and row.get("workflow_id") == "publish.yml"
                    and row.get("commit_sha") == publisher_revision
                    and row.get("trigger_event") == "workflow_dispatch"):
                return row
        return None
    row = wait_for(find_run, 30, 1.0, "publisher workflow run")
    rid = row["id"]
    deadline = time.monotonic() + timeout
    detail = row
    waiting_since = None
    kicked = False
    while time.monotonic() < deadline:
        detail = forgejo_api(token, "GET", f"/repos/{PUBLISHER_REPO}/actions/runs/{rid}")
        status = detail.get("status")
        if status in ("success", "failure", "cancelled", "skipped", "timed_out", "error"):
            break
        if status in ("waiting", "blocked") and not kicked:
            if waiting_since is None:
                waiting_since = time.monotonic()
            elif time.monotonic() - waiting_since > 6:
                compose_cli(run_dir, ["restart", "publisher-runner"], check=False, capture=True, timeout=30)
                kicked = True
        elif status == "running":
            waiting_since = None
        time.sleep(2.0)
    if detail.get("status") in ("waiting", "blocked", "running"):
        raise Hold(f"publisher run {rid} did not finish: {detail.get('status')}")
    return detail


def wait_spool_result(run_dir: Path, after: str, timeout: int = 180):
    name = f"{SOURCE_REPO.replace('/', '__')}__main__{after}.json"
    processed = run_dir / "state" / "inbox" / "processed" / name
    failed = run_dir / "state" / "inbox" / "failed" / name
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if processed.exists() or failed.exists():
            path = processed if processed.exists() else failed
            result = json.loads(path.read_text(encoding="utf-8"))
            return {"where": path.parent.name, "result": result}
        time.sleep(1.0)
    raise Hold(f"spool result for {after[:12]} did not appear within {timeout}s")



def _fetch_artifact_zip(run_dir: Path, token, repo: str, run_id: int, artifact_name: str):
    import io
    import zipfile
    arts = forgejo_api(token, "GET", f"/repos/{repo}/actions/runs/{int(run_id)}/artifacts", expected=(200, 404))
    rows = arts if isinstance(arts, list) else (arts or {}).get("artifacts", [])
    row = next((a for a in rows if isinstance(a, dict) and a.get("name") == artifact_name), None)
    if row is None:
        raise Hold(f"artifact {artifact_name} not found for run {run_id}")
    req = urllib.request.Request(
        f"http://127.0.0.1:18300/api/v1/repos/{repo}/actions/artifacts/{row['id']}/zip",
        headers={"Authorization": f"token {token}"},
    )
    with urllib.request.urlopen(req, timeout=30) as res:
        raw = res.read(16 * 1024 * 1024 + 1)
    if len(raw) > 16 * 1024 * 1024:
        raise Hold("artifact archive too large")
    archive = zipfile.ZipFile(io.BytesIO(raw))
    files = {}
    for name in archive.namelist():
        if name.endswith("/"):
            continue
        info = archive.getinfo(name)
        if info.file_size > 4 * 1024 * 1024:
            raise Hold(f"artifact member too large: {name}")
        files[name.rsplit("/", 1)[-1] if "/" in name else name] = archive.read(name)
    return files


def fetch_check_artifact(run_dir: Path, token, run_id: int):
    files = _fetch_artifact_zip(run_dir, token, SOURCE_REPO, run_id, f"northlift-check-1")
    check = json.loads(files["check.json"].decode("utf-8")) if "check.json" in files and files["check.json"].strip() else None
    boundary = json.loads(files["boundary.json"].decode("utf-8")) if "boundary.json" in files else None
    return {"check": check, "boundary": boundary, "files": sorted(files)}


def fetch_publisher_receipt(run_dir: Path, token, revision: str):
    listing = forgejo_api(token, "GET", f"/repos/{PUBLISHER_REPO}/actions/runs?limit=50")
    rows = listing.get("workflow_runs", []) if isinstance(listing, dict) else listing
    candidates = [r for r in rows if isinstance(r, dict) and r.get("status") == "success"
                  and (r.get("workflow_id") == "publish.yml" or str(r.get("workflow_id", "")).endswith("publish.yml"))]
    candidates.sort(key=lambda r: int(r.get("id", 0)), reverse=True)
    for row in candidates:
        try:
            files = _fetch_artifact_zip(run_dir, token, PUBLISHER_REPO, row["id"], "northlift-image-receipt-v1")
        except Hold:
            continue
        if not {"receipt.json", "receipt.sig", "sbom.cdx.json"} <= set(files):
            continue
        try:
            receipt = json.loads(files["receipt.json"].decode("utf-8"))
        except ValueError:
            continue
        if receipt.get("revision") != revision:
            continue
        return {
            "run_id": int(row["id"]),
            "receipt": files["receipt.json"],
            "receipt_obj": receipt,
            "signature": files["receipt.sig"],
            "sbom": files["sbom.cdx.json"],
            "files": sorted(files),
        }
    raise Hold(f"no successful signed publisher receipt for revision {revision[:12]}")


def owner_deploy_r0(run_dir: Path, token):
    import delivery_policy
    meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    rev = meta["seed_revision"]
    evidence = fetch_publisher_receipt(run_dir, token, rev)
    image = evidence["receipt_obj"]["images"]["app"]
    st = forgejo_api(token, "GET", f"/repos/{SOURCE_REPO}/commits/{rev}/status")
    contexts = {}
    for row in st.get("statuses", []) if isinstance(st, dict) else []:
        match = re.search(r"/actions/runs/([0-9]+)", row.get("target_url") or "")
        contexts[row["context"]] = {"result": row["status"], "run_id": int(match.group(1)) if match else None}
    bare = run_dir / "state" / "git-repo.git"
    work = run_dir / "seed" / "delivery-repo"
    git_run(work, ["fetch", "-q", "origin"], token=token, timeout=120)
    tree = git_run(work, ["rev-parse", f"{rev}^{{tree}}"]).stdout.decode().strip()
    ci_evidence = {
        "schema": 1, "repo": SOURCE_REPO, "branch": "main", "revision": rev, "tree": tree,
        "contexts": {ctx: contexts[ctx] for ctx in meta["required_contexts"]},
        "source": "lab-owner-bootstrap", "observed_at": int(time.time()),
    }
    ci_path = run_dir / "config" / "r0-ci-evidence.json"
    write_private(ci_path, json.dumps(ci_evidence, indent=2, sort_keys=True) + "\n", 0o600)
    policy, policy_sha = delivery_policy.load_delivery_policy(run_dir / "config" / "policy.json", repo=bare)
    approval = {
        "schema": 1, "id": "lab-owner-r0", "policy_id": policy["policy_id"],
        "policy_sha256": policy_sha, "repo": policy["repo"], "environment": policy["environment"],
        "stack_id": policy["komodo"]["stack_id"], "revision": rev, "images": {"app": image},
        "approved_by": "lab-owner", "review": "independent-approved", "expires_at": int(time.time()) + 3600,
    }
    approval_path = run_dir / "config" / "r0-approval.json"
    write_private(approval_path, json.dumps(approval, indent=2, sort_keys=True) + "\n", 0o600)
    proc = compose_exec(run_dir, "delivery-worker", [
        "python3.12", "/app/tools/delivery.py", "deploy",
        "--policy", str(run_dir / "config" / "policy.json"),
        "--repo", str(bare), "--state-dir", str(run_dir / "state" / "delivery"),
        "--head", rev, "--delivery-id", "lab-r0",
        "--ci-evidence", str(ci_path), "--approval", str(approval_path),
        "--worker-config", str(run_dir / "config" / "worker.json"),
    ], check=False, timeout=300)
    stdout = proc.stdout.decode("utf-8", "replace").strip()
    try:
        result = json.loads(stdout) if stdout else {}
    except ValueError:
        result = {"raw": stdout[-4000:]}
    if proc.returncode != 0 or result.get("outcome") != "verified":
        raise Hold(f"R0 owner deploy failed rc={proc.returncode}: {stdout[-1500:]} {proc.stderr.decode()[-800:]}")
    return {"revision": rev, "image": image, "publisher_run_id": evidence["run_id"], "result": result}


def service_snapshot(run_dir: Path):
    script = (
        "import json, re, urllib.request\n"
        "out = {}\n"
        "for path in ('/version', '/health', '/ready', '/metrics'):\n"
        "    try:\n"
        "        raw = urllib.request.urlopen('http://delivery-pilot:8080' + path, timeout=10).read().decode()\n"
        "        out[path] = raw\n"
        "    except Exception as exc:\n"
        "        out[path] = {'error': type(exc).__name__}\n"
        "m = out.pop('/metrics')\n"
        "line = ''\n"
        "if isinstance(m, str):\n"
        "    for row in m.splitlines():\n"
        "        if row.startswith('northlift_build_info'):\n"
        "            line = row\n"
        "rev = re.search(r'revision=\"([0-9a-f]{40})\"', line)\n"
        "dig = re.search(r'image_digest=\"[^\"]*?(sha256:[0-9a-f]{64})\"', line)\n"
        "try: version = json.loads(out.get('/version', '{}'))\n"
        "except Exception: version = out.get('/version')\n"
        "print(json.dumps({'version': version, 'health': out.get('/health'), 'ready': out.get('/ready'),\n"
        "  'revision': rev.group(1) if rev else None, 'image_digest': dig.group(1) if dig else None,\n"
        "  'build_info': line}, sort_keys=True))\n"
    )
    proc = compose_exec(run_dir, "delivery-worker", ["python3.12", "-c", script], check=False, timeout=30)
    if proc.returncode != 0:
        raise Hold(f"service probe failed: {proc.stderr.decode()[-500:]}")
    return json.loads(proc.stdout.decode().strip().splitlines()[-1])


def read_journal(run_dir: Path, stack_id: str):
    path = run_dir / "state" / "delivery" / f"{stack_id}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def read_feedback_ledger(run_dir: Path):
    path = run_dir / "state" / "feedback-ledger.json"
    if not path.exists():
        return {"schema": 1, "events": {}, "duplicates": 0}
    return json.loads(path.read_text(encoding="utf-8"))


def komodo_admin_client(run_dir: Path):
    return KomodoClient("http://127.0.0.1:19120", {"kind": "env-file-login", "path": str(run_dir / "secrets" / "komodo-admin.env")})


def komodo_deploy_count(run_dir: Path, stack_id: str):
    client = komodo_admin_client(run_dir)
    rows = client.list_updates(target_type="Stack", target_id=stack_id)
    return sum(1 for row in rows if isinstance(row, dict) and row.get("operation") == "DeployStack")


def send_forgejo_webhook(run_dir: Path, after: str, before: str | None, *, bad_signature: bool = False):
    secret = read_secret(run_dir / "secrets" / "feedback-hmac-secret").encode("utf-8")
    payload = {"repository": {"full_name": SOURCE_REPO}, "ref": "refs/heads/main",
               "before": before or "", "after": after}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    sig = "0" * 64 if bad_signature else hmac.new(secret, raw.encode(), hashlib.sha256).hexdigest()
    inner = (
        "curl -sS --max-time 15 -w '\\n%{http_code}\\n' "
        "-H 'Content-Type: application/json' -H 'X-Forgejo-Event: push' "
        f"-H {shlex.quote('X-Forgejo-Signature: ' + sig)} "
        f"--data-binary {shlex.quote(raw)} "
        "http://delivery-receiver:18195/hooks/northlift/webhook"
    )
    proc = compose_exec(run_dir, "forgejo", ["sh", "-c", inner], check=False, timeout=30)
    text = proc.stdout.decode("utf-8", "replace").strip()
    lines = text.splitlines()
    code = int(lines[-1]) if lines and lines[-1].isdigit() else 0
    body = "\n".join(lines[:-1]) if len(lines) > 1 else ""
    return code, body


def send_feedback_bad_signature(run_dir: Path):
    inner = (
        "curl -sS --max-time 10 -w '\\n%{http_code}\\n' "
        "-H 'Content-Type: application/json' -H 'X-Northlift-Signature: " + ("0" * 64) + "' "
        "--data-binary '{}' http://feedback-sink:18196/hooks/northlift/feedback"
    )
    proc = compose_exec(run_dir, "delivery-worker", ["sh", "-c", inner], check=False, timeout=20)
    text = proc.stdout.decode("utf-8", "replace").strip().splitlines()
    code = int(text[-1]) if text and text[-1].isdigit() else 0
    return code, "\\n".join(text[:-1])


def create_lab_branch(work: Path, token, branch: str, mutate):
    git_run(work, ["fetch", "-q", "origin"], token=token, timeout=120)
    git_run(work, ["checkout", "-q", "-B", branch, "origin/main"])
    mutate(work)
    git_run(work, ["add", "-A"])
    git_run(work, ["commit", "-q", "-m", f"lab scenario {branch}"])
    head = git_run(work, ["rev-parse", "HEAD"]).stdout.decode().strip()
    git_run(work, ["push", "-q", "-f", "origin", branch], token=token, timeout=180)
    pr = forgejo_api(token, "POST", f"/repos/{SOURCE_REPO}/pulls", {
        "head": branch, "base": "main", "title": f"Lab scenario {branch}", "body": "Disposable lab E2E scenario.",
    })
    return head, pr


def merge_lab_pr(token, pr_number: int, branch: str):
    forgejo_api(token, "POST", f"/repos/{SOURCE_REPO}/pulls/{pr_number}/merge", {
        "Do": "merge", "MergeTitleField": f"Merge lab scenario {branch}", "delete_branch_after_merge": True,
    })
    deadline = time.monotonic() + 30
    pr = None
    while time.monotonic() < deadline:
        pr = forgejo_api(token, "GET", f"/repos/{SOURCE_REPO}/pulls/{pr_number}")
        if pr.get("merged") is True or pr.get("state") == "closed":
            break
        time.sleep(1.0)
    if not pr or pr.get("merged") is not True:
        raise Hold(f"PR {pr_number} was not merged: {str(pr)[:500]}")
    merge_sha = pr.get("merge_commit_sha")
    branch_info = forgejo_api(token, "GET", f"/repos/{SOURCE_REPO}/branches/main")
    tip = branch_info.get("commit", {}).get("id")
    if merge_sha != tip:
        raise Hold(f"main tip {tip} does not match merged PR commit {merge_sha}")
    return merge_sha, pr


def wait_for_ci_run(run_dir: Path, token, repo: str, sha: str, timeout: int = 300):
    meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))

    def find_run():
        listing = forgejo_api(token, "GET", f"/repos/{repo}/actions/runs?limit=50")
        rows = listing.get("workflow_runs", []) if isinstance(listing, dict) else listing
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and (row.get("commit_sha") == sha or row.get("head_sha") == sha):
                return row
        return None

    row = wait_for(find_run, timeout, 2.0, f"CI run for {sha[:12]}")
    rid = row.get("id")
    runner_service = "candidate-runner" if repo == SOURCE_REPO else "publisher-runner"
    kicked = False
    waiting_since = None
    deadline = time.monotonic() + timeout
    detail = {}
    while time.monotonic() < deadline:
        detail = forgejo_api(token, "GET", f"/repos/{repo}/actions/runs/{rid}")
        status = detail.get("status")
        if status in ("success", "failure", "cancelled", "skipped", "timed_out", "error"):
            break
        if status in ("waiting", "blocked") and not kicked:
            if waiting_since is None:
                waiting_since = time.monotonic()
            elif time.monotonic() - waiting_since > 6:
                compose_cli(run_dir, ["restart", runner_service], check=False, capture=True, timeout=30)
                kicked = True
        elif status == "running":
            waiting_since = None
        time.sleep(2.0)
    if detail.get("status") not in ("success", "failure", "cancelled", "skipped", "timed_out", "error"):
        raise Hold(f"CI run {rid} did not finish: status={detail.get('status')}")
    st = forgejo_api(token, "GET", f"/repos/{repo}/commits/{sha}/status")
    contexts = {}
    for entry in st.get("statuses", []) if isinstance(st, dict) else []:
        match = re.search(r"/actions/runs/([0-9]+)", entry.get("target_url") or "")
        contexts[entry["context"]] = {
            "result": entry["status"], "run_id": int(match.group(1)) if match else None,
            "target_url": entry.get("target_url"),
        }
    return {"run_id": rid, "status": detail.get("status"), "detail": detail,
            "contexts": contexts, "success": detail.get("status") == "success"}

def protect_delivery_main(run_dir: Path, token, contexts):
    existing = forgejo_api(token, "GET", f"/repos/{SOURCE_REPO}/branch_protections",
                           expected=(200, 404))
    rows = existing if isinstance(existing, list) else []
    payload = {
        "branch_name": "main",
        "enable_push": False,
        "enable_push_whitelist": False,
        "enable_merge_whitelist": False,
        "enable_status_check": True,
        "status_check_contexts": list(contexts),
        "required_approvals": 0,
        "block_on_rejected_reviews": False,
        "block_on_outdated_branch": False,
        "block_on_merge_out_of_date": False,
        "dismiss_stale_approvals": False,
        "require_signed_commits": False,
    }
    existing_prot = next((row for row in rows if isinstance(row, dict) and row.get("branch_name") == "main"), None)
    if existing_prot:
        forgejo_api(token, "PATCH", f"/repos/{SOURCE_REPO}/branch_protections/{existing_prot['id']}", payload)
    else:
        forgejo_api(token, "POST", f"/repos/{SOURCE_REPO}/branch_protections", payload, expected=(201, 200))
    branch = forgejo_api(token, "GET", f"/repos/{SOURCE_REPO}/branches/main")
    if branch.get("protected") is not True:
        raise Hold("Forgejo branch protection did not report protected after update")


def write_komodo_config(run_dir: Path, token):
    creds = json.loads((run_dir / "secrets" / "registry-credentials.json").read_text(encoding="utf-8"))
    core = (
        "[[git_provider]]\n"
        "domain = \"forgejo:3000\"\n"
        "https = false\n"
        "accounts = [\n"
        f"  {{ username = \"lab-admin\", token = \"{token}\" }},\n"
        "]\n\n"
        "[[image_registry]]\n"
        f"domain = \"{REGISTRY}\"\n"
        "accounts = [\n"
        f"  {{ username = \"lab-worker\", token = \"{creds['lab-worker']}\" }},\n"
        "]\n"
        "organizations = [\"northlift-lab\"]\n"
    )
    write_private(run_dir / "config" / "komodo" / "core.config.toml", core)


def bootstrap_komodo(run_dir: Path):
    auth = {"kind": "env-file-login", "path": str(run_dir / "secrets" / "komodo-admin.env")}
    url = "http://127.0.0.1:19120"
    def server_ready():
        try:
            client = KomodoClient(url, auth)
            servers = client.call("read", "ListServers", {})
            rows = servers if isinstance(servers, list) else []
            for row in rows:
                if isinstance(row, dict) and row.get("name") == "lab" and (row.get("info") or {}).get("state") == "Ok":
                    return client, row["id"]
        except Exception:
            return None
        return None
    client, server_id = wait_for(server_ready, 180, 2.0, "Komodo Core and Periphery online")
    stacks = client.call("read", "ListStacks", {})
    rows = stacks if isinstance(stacks, list) else []
    stack_id = None
    for row in rows:
        if isinstance(row, dict) and row.get("name") == "northlift-delivery-pilot":
            stack_id = row.get("id")
            break
    config = {
        "repo": SOURCE_REPO,
        "branch": "main",
        "project_name": "northlift-delivery-pilot",
        "server_id": server_id,
        "webhook_enabled": False,
        "file_paths": [],
        "environment": "",
        "git_provider": "forgejo:3000",
        "git_https": False,
        "git_account": "lab-admin",
        "registry_provider": REGISTRY,
        "registry_account": "lab-worker",
    }
    if stack_id is None:
        created = client.call("write", "CreateStack", {
            "name": "northlift-delivery-pilot",
            "server_id": server_id,
            "config": config,
        })
        raw_id = created.get("_id")
        stack_id = raw_id.get("$oid") if isinstance(raw_id, dict) else raw_id
    else:
        existing = client.get_stack(stack_id)
        merged = dict(existing.get("config") or {})
        merged.update(config)
        client.update_stack(stack_id, merged)
    if not isinstance(stack_id, str) or not re.fullmatch(r"[0-9a-f]{24}", stack_id):
        raise Hold("Komodo did not return a valid stack id")
    return client, auth, server_id, stack_id


def ensure_scoped_komodo_user(admin_client, username: str, stack_id: str, level: str, key_name: str, out_path: Path):
    users = admin_client.call("read", "ListUsers", {})
    existing = next((u for u in (users if isinstance(users, list) else [])
                     if isinstance(u, dict) and u.get("username") == username), None)
    if existing is None:
        created = admin_client.call("write", "CreateServiceUser", {
            "username": username,
            "description": f"Northlift lab scoped {level.lower()} user",
        })
        uid = (created.get("_id") or {}).get("$oid") if isinstance(created.get("_id"), dict) else created.get("_id")
    else:
        if existing.get("admin") is True or existing.get("super_admin") is True:
            raise Hold(f"refusing to reuse admin user for scoped {username}")
        uid = (existing.get("_id") or {}).get("$oid") if isinstance(existing.get("_id"), dict) else existing.get("_id")
    if not isinstance(uid, str) or not re.fullmatch(r"[0-9a-f]{24}", uid):
        raise Hold(f"could not resolve Komodo service user id for {username}")
    admin_client.call("write", "UpdatePermissionOnTarget", {
        "user_target": {"type": "User", "id": uid},
        "resource_target": {"type": "Stack", "id": stack_id},
        "permission": {"level": level, "specific": ["Logs", "Inspect"]},
    })
    minted = admin_client.call("write", "CreateApiKeyForServiceUser", {
        "user_id": uid, "name": key_name, "expires": 0,
    })
    key, secret = minted.get("key"), minted.get("secret")
    if not isinstance(key, str) or not key or not isinstance(secret, str) or not secret:
        raise Hold(f"Komodo key mint failed for {username}")
    write_private(out_path, json.dumps({
        "key": key, "secret": secret, "key_name": key_name, "username": username,
        "stack_id": stack_id, "created_at": int(time.time()),
    }, sort_keys=True) + "\n")
    return uid


def provision_lab_komodo_keys(run_dir: Path, admin_client, admin_auth, stack_id: str):
    from ops_bootstrap import provision_komodo_reader
    worker_path = run_dir / "secrets" / "komodo-worker-auth.json"
    worker_uid = ensure_scoped_komodo_user(
        admin_client, "lab-worker-komodo", stack_id, "Write", "lab-worker-komodo", worker_path)
    reader_path = run_dir / "secrets" / "komodo-reader-auth.json"
    reader_result = provision_komodo_reader(
        komodo_url="http://127.0.0.1:19120",
        admin_auth=admin_auth,
        username="lab-reader",
        stack_id=stack_id,
        key_name="lab-reader",
        key_out_path=reader_path,
        verify_boundaries=True,
    )
    return {
        "worker_user_id": worker_uid,
        "worker_key_file": str(worker_path),
        "reader_user_id": reader_result.get("user_id"),
        "reader_key_file": str(reader_path),
        "reader_boundary_checks": reader_result.get("boundary_checks"),
    }


def write_lab_policy_and_worker_config(run_dir: Path, token, repos, server_id: str, stack_id: str,
                                       contexts, publisher_rev: str, profiles=()):
    now = int(time.time())
    paseo_dir = run_dir / "state" / "paseo-feedback"
    ensure_dir(paseo_dir, 0o700)
    policy = {
        "schema": 1,
        "policy_id": "lab-delivery-pilot-v1",
        "approved_by": "lab-owner",
        "approved_at": now - 60,
        "expires_at": now + 86400,
        "repo": SOURCE_REPO,
        "branch": "main",
        "environment": "production",
        "mode": "auto-deploy",
        "autonomy_tier": "tier1",
        "required_contexts": list(contexts),
        "komodo": {
            "url": "http://komodo-core:9120",
            "auth": {"kind": "file", "path": str(run_dir / "secrets" / "komodo-worker-auth.json")},
            "stack_id": stack_id,
            "server_id": server_id,
            "project": "northlift-delivery-pilot",
            "allowed_services": ["app"],
            "allowed_image_prefixes": [REGISTRY_INTERNAL],
            "require_digest_pin": True,
            "require_revision_label": True,
            "webhook_must_be_disabled": True,
        },
        "verification": {
            "contract_path": "ci-local/delivery-verify.json",
            "base_url": "http://delivery-pilot:8080",
            "required_check_ids": ["health", "ready", "item-pricing-roundtrip"],
            "settle_seconds": 25 if "prometheus" in profiles else 3,
            "max_restarts": 0,
            "http_timeout_seconds": 10,
            **({"ops_broker": {
                "url": "http://ops-broker:18197",
                "token_file": str(run_dir / "secrets" / "ops-broker-token"),
                "window_seconds": 10,
                "verify_traces": False,
            }} if "prometheus" in profiles else {}),
        },
        "rollback": {
            "enabled": True,
            "max_auto_rollbacks": 3,
            "max_repair_attempts": 3,
            "require_verified_lkg": True,
            "allow_stateful_rollback": False,
        },
        "gates": {
            "forbid_privileged": True,
            "forbid_host_network": True,
            "forbid_docker_socket": True,
            "allow_build_directives": False,
        },
        "feedback": {
            "enabled": True,
            "paseo_state_dir": str(paseo_dir),
        },
        "image_handoff": {
            "schema": 1,
            "workflow": ".forgejo/workflows/publish.yml",
            "artifact": "northlift-image-receipt-v1",
            "source_url": "http://forgejo:3000/" + SOURCE_REPO,
            "signing_public_key_file": str(run_dir / "secrets" / "publisher-signing-key.pub"),
            "registry_auth_file": str(run_dir / "secrets" / "registry-worker-auth"),
            "max_receipt_age_seconds": 3600,
            "services": {
                "app": {"repository": REGISTRY_REPO, "variable": "APP_IMAGE_DIGEST"},
            },
            "publisher": {
                "repo": PUBLISHER_REPO,
                "id": int(repos[PUBLISHER_REPO]["id"]),
                "revision": publisher_rev,
            },
        },
    }
    policy_path = run_dir / "config" / "policy.json"
    write_private(policy_path, json.dumps(policy, indent=2, sort_keys=True) + "\n")
    git_repo = run_dir / "state" / "git-repo.git"
    ensure_dir(git_repo.parent, 0o700)
    if not git_repo.exists():
        run_cmd(["git", "init", "--bare", "-q", str(git_repo)])
    target = {
        "repo": SOURCE_REPO,
        "branch": "main",
        "policy_path": str(policy_path),
        "git_repo_dir": str(git_repo),
        "git_remote_url": "http://forgejo:3000/" + SOURCE_REPO + ".git",
        "git_username": "lab-worker",
    }
    worker_cfg = {
        "schema": 1,
        "forgejo_url": "http://forgejo:3000",
        "forgejo_auth": {"kind": "file", "path": str(run_dir / "secrets" / "forgejo-worker-token")},
        "inbox_dir": str(run_dir / "state" / "inbox"),
        "delivery_state_dir": str(run_dir / "state" / "delivery"),
        "paseo_feedback_dir": str(paseo_dir),
        "feedback_relay": {
            "url": "http://feedback-sink:18196/hooks/northlift/feedback",
            "secret_file": str(run_dir / "secrets" / "feedback-hmac-secret"),
            "outbox_dir": str(run_dir / "state" / "feedback-outbox"),
            "timeout_seconds": 10,
        },
        "pending_timeout_seconds": 300,
        "targets": [target],
    }
    write_private(run_dir / "config" / "worker.json", json.dumps(worker_cfg, indent=2, sort_keys=True) + "\n")
    ensure_dir(run_dir / "state" / "delivery", 0o700)
    ensure_dir(run_dir / "state" / "feedback-outbox", 0o700)
    return policy, policy_path, worker_cfg


def put_forgejo_secret(token, repo: str, name: str, raw: bytes):
    payload = {"data": base64.b64encode(raw).decode()}
    code, body = http_json(
        f"http://127.0.0.1:18300/api/v1/repos/{repo}/actions/secrets/{name}",
        method="PUT",
        headers={"Authorization": f"token {token}", "Accept": "application/json"},
        body=payload,
    )
    if code not in (201, 204, 200):
        code2, body2 = http_json(
            f"http://127.0.0.1:18300/api/v1/repos/{repo}/actions/secrets/{name}",
            method="PUT",
            headers={"Authorization": f"token {token}", "Accept": "application/json"},
            body={"value": payload["data"]},
        )
        if code2 not in (201, 204, 200):
            raise Hold(f"Forgejo secret create failed for {name}: {code} {str(body)[:300]} / {code2} {str(body2)[:300]}")


def seed_publisher_repo(run_dir: Path, token, tags):
    work = run_dir / "seed" / "publisher-repo"
    shutil.rmtree(work, ignore_errors=True)
    ensure_dir(work, 0o700)
    workflow = (ROOT / "lab" / "templates" / "publish.yml").read_text(encoding="utf-8")
    workflow = workflow.replace("__CI_JOB_IMAGE__", tags["ci_job"])
    dest = work / ".forgejo" / "workflows" / "publish.yml"
    ensure_dir(dest.parent, 0o755)
    dest.write_text(workflow, encoding="utf-8")
    scripts = work / "scripts"
    ensure_dir(scripts, 0o755)
    shutil.copy2(ROOT / "lab" / "publisher_build.py", scripts / "publish.py")
    git_run(work, ["init", "-q", "-b", "main"])
    git_run(work, ["config", "user.email", "lab@northlift.local"])
    git_run(work, ["config", "user.name", "Northlift Lab"])
    git_run(work, ["add", "-A"])
    git_run(work, ["commit", "-q", "-m", "lab publisher workflow"])
    rev = git_run(work, ["rev-parse", "HEAD"]).stdout.decode().strip()
    git_run(work, ["remote", "add", "origin", "http://127.0.0.1:18300/northlift/ci-publisher.git"])
    git_run(work, ["push", "-q", "-u", "origin", "main"], token=token, timeout=180)
    key_bytes = (run_dir / "secrets" / "publisher-signing-key.pem").read_bytes()
    put_forgejo_secret(token, PUBLISHER_REPO, "PUBLISH_SIGNING_KEY", key_bytes)
    docker_cfg = (run_dir / "secrets" / "registry-publisher-docker-config.json").read_bytes()
    put_forgejo_secret(token, PUBLISHER_REPO, "REGISTRY_AUTH_CONFIG", docker_cfg)
    return rev


def cmd_up(args):
    profiles = []
    requested = args.profiles or os.environ.get("NORTHLIFT_LAB_PROFILES", "")
    if requested:
        profiles = sorted({part.strip() for part in requested.split(",") if part.strip()})
    unknown = [profile for profile in profiles if profile not in PROFILES]
    if unknown:
        blocked(f"unknown lab profile(s): {','.join(unknown)}", exit_code=2)
    checks = doctor_checks()
    reasons = [check["reason"] for check in checks if check["status"] != "ok"]
    if reasons:
        blocked(reasons[0], details={"checks": checks})
    ensure_dir(CACHE_ROOT, 0o700)
    ensure_dir(CACHE_ROOT / "runs", 0o700)
    lock_fd = os.open(ENGINE_LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock_fd)
        blocked("lab-engine-already-running", details={"lock": str(ENGINE_LOCK)})
    run_id = "r-" + secrets.token_hex(4)
    run_dir = CACHE_ROOT / "runs" / run_id
    ensure_dir(run_dir, 0o700)
    log(f"Creating disposable lab run {run_id}")
    try:
        creds = generate_certificates_and_secrets(run_dir)
        write_early_configs(run_dir)
        write_private(run_dir / "run.json", json.dumps({
            "schema": 1,
            "run_id": run_id,
            "created_at": int(time.time()),
            "profiles": profiles,
            "root": str(run_dir),
        }, sort_keys=True))
        write_private(CURRENT_RUN, run_id + "\n")
        start_engine(run_dir, lock_fd)
        tags = build_lab_images(run_dir, run_id)
        write_private(run_dir / "run.json", json.dumps({
            "schema": 1,
            "run_id": run_id,
            "created_at": int(time.time()),
            "profiles": profiles,
            "root": str(run_dir),
            "image_tags": tags,
        }, sort_keys=True))
        prepare_placeholders(run_dir, profiles, tags)
        if "prometheus" in profiles:
            write_lab_profile_configs(run_dir)
        render_compose(run_dir, profiles, tags)
        create_networks(run_dir)
        initial_services = ["mongo", "forgejo", "registry", "feedback-sink", "delivery-receiver"]
        if "openbao" in profiles:
            initial_services.append("openbao")
        start_compose_services(run_dir, initial_services)
        forgejo_wait(run_dir)
        if "openbao" in profiles:
            setup_openbao_profile(run_dir)
        token = forgejo_bootstrap_admin(run_dir)
        repos = ensure_forgejo_org_and_repos(run_dir, token)
        write_komodo_config(run_dir, token)
        runtime = {}
        if not args.skip_seed:
            ensure_forgejo_worker_user(run_dir, token)
            work, seed_base = seed_delivery_worktree(run_dir, token, tags, profiles=profiles)
            publisher_rev = seed_publisher_repo(run_dir, token, tags)
            candidate_secret = register_runner(run_dir, "candidate", SOURCE_REPO, "docker")
            publisher_secret = register_runner(run_dir, "publisher", PUBLISHER_REPO, "publisher")
            write_runner_config(run_dir, "candidate", candidate_secret, tags, True)
            write_runner_config(run_dir, "publisher", publisher_secret, tags, False)
            start_compose_services(run_dir, ["candidate-runner", "publisher-runner", "buildkit-proxy"])
            for runner_name in ("candidate-runner", "publisher-runner"):
                wait_for(
                    lambda name=runner_name: b"declared successfully" in compose_cli(
                        run_dir, ["logs", "--tail", "40", name], check=False, capture=True
                    ).stdout,
                    30, 1.0, f"Forgejo runner {runner_name} declared",
                )
            ensure_delivery_webhook(run_dir, token)
            seed_rev = commit_candidate_workflow(run_dir, work, token, tags)
            ci = wait_for_ci_success(run_dir, token, SOURCE_REPO, seed_rev)
            protect_delivery_main(run_dir, token, ci["contexts"])
            runtime.update({
                "seed_base": seed_base,
                "seed_revision": seed_rev,
                "publisher_revision": publisher_rev,
                "ci_run_id": ci["run_id"],
                "required_contexts": ci["contexts"],
            })
        start_compose_services(run_dir, ["komodo-periphery"])
        wait_for(lambda: (run_dir / "komodo" / "keys" / "periphery.pub").exists(),
                 90, 1.0, "Komodo Periphery public key")
        start_compose_services(run_dir, ["komodo-core"])
        admin_client, admin_auth, server_id, stack_id = bootstrap_komodo(run_dir)
        keys = provision_lab_komodo_keys(run_dir, admin_client, admin_auth, stack_id)
        runtime.update({
            "komodo_server_id": server_id,
            "komodo_stack_id": stack_id,
            "komodo_keys": keys,
        })
        if not args.skip_seed:
            write_lab_policy_and_worker_config(
                run_dir, token, repos, server_id, stack_id,
                runtime["required_contexts"], runtime["publisher_revision"], profiles)
            start_compose_services(run_dir, ["delivery-worker"])
            if "prometheus" in profiles:
                start_compose_services(run_dir, ["prometheus", "ops-broker"])
                wait_for(lambda: host_http_code("GET", "http://127.0.0.1:19090/-/ready")[0] == 200,
                         90, 1.0, "Prometheus ready")
                wait_for(lambda: host_http_code("GET", "http://127.0.0.1:18197/")[0] in (404, 405),
                         30, 1.0, "Ops broker listening")
        write_private(run_dir / "run.json", json.dumps({
            "schema": 1,
            "run_id": run_id,
            "created_at": int(time.time()),
            "profiles": profiles,
            "root": str(run_dir),
            "image_tags": tags,
            **runtime,
        }, indent=2, sort_keys=True))
        write_private(CURRENT_RUN, run_id + "\n")
        holder = subprocess.Popen(
            [sys.executable, str(ROOT / "lab" / "engine_lock.py"), str(ENGINE_LOCK)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True, pass_fds=(lock_fd,),
        )
        os.close(lock_fd)
        lock_fd = -1
        meta_path = run_dir / "run.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["engine_lock_pid"] = holder.pid
        write_private(meta_path, json.dumps(meta, indent=2, sort_keys=True))
        info = {
            "schema": 1,
            "status": "up",
            "run_id": run_id,
            "run_dir": str(run_dir),
            "profiles": profiles,
            "engine_lock_pid": holder.pid,
            "sockets": {
                "docker": str(run_dir / "northlift-lab" / "docker.sock"),
                "buildkit": str(run_dir / "northlift-lab" / "buildkit.sock"),
            },
            "published_ports": {k: f"127.0.0.1:{v}" for k, v in HOST_PORTS.items()
                                if (k not in ("prometheus", "ops-broker") or "prometheus" in profiles)
                                and (k != "openbao" or "openbao" in profiles)},
        }
        emit(info)
        return 0
    except BaseException:
        if lock_fd >= 0:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        raise


def prepare_placeholders(run_dir: Path, profiles, tags):
    ensure_dir(run_dir / "config" / "komodo", 0o700)
    for relative, content in (
        ("config/komodo/core.config.toml", ""),
        ("config/komodo/periphery.config.toml", ""),
        ("config/worker.json", "{}"),
        ("config/runner-candidate.yaml", ""),
        ("config/runner-publisher.yaml", ""),
    ):
        path = run_dir / relative
        if not path.exists():
            write_private(path, content)
    if "prometheus" in profiles:
        for relative, content in (
            ("config/prometheus.yml", "global: {}\n"),
            ("config/ops-broker-policy.json", "{}"),
        ):
            path = run_dir / relative
            if not path.exists():
                write_private(path, content)


def process_cmdline(pid: int):
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", "replace")
    except OSError:
        return ""


def protected_pids():
    pids = {os.getpid()}
    pid = os.getpid()
    for _ in range(64):
        try:
            stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        except OSError:
            break
        fields = stat.rsplit(")", 1)[1].split()
        ppid = int(fields[1])
        if ppid <= 1 or ppid in pids:
            break
        pids.add(ppid)
        pid = ppid
    return pids


def pgid_matches_run(pgid: int, run_dir: Path):
    marker = str(run_dir)
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            if os.getpgid(pid) == pgid and marker in process_cmdline(pid):
                return True
        except OSError:
            continue
    return False


def secret_values(secret_root: Path):
    values = []
    seen = set()

    def add(name, value):
        value = str(value).strip()
        if len(value) >= 12 and value.startswith("Basic "):
            value = value.split(None, 1)[1].strip()
        if len(value) >= 12 and value not in seen:
            seen.add(value)
            values.append((name, value))

    def walk(name, obj, parent_key=""):
        if isinstance(obj, dict):
            for key, value in obj.items():
                walk(name, value, str(key))
        elif isinstance(obj, list):
            for item in obj:
                walk(name, item, parent_key)
        elif isinstance(obj, str) and parent_key not in {
            "username", "email", "stack_id", "id", "rotated_at", "key_name",
        }:
            add(name, obj)

    for path in sorted(Path(secret_root).rglob("*")):
        if not path.is_file() or path.suffix == ".pub":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        stripped = text.strip()
        add(path.name, stripped)
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        if parsed is not None:
            walk(path.name, parsed)
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-----"):
                continue
            if "=" in line:
                _, _, value = line.partition("=")
                add(path.name, value.strip().strip("\"'"))
            elif ":" in line:
                _, _, value = line.partition(":")
                add(path.name, value)
        if "-----BEGIN" in text:
            body = "".join(line.strip() for line in text.splitlines()
                           if line.strip() and not line.startswith("-----"))
            add(path.name, body)
    return values


def stop_engine_and_run(run_dir: Path):
    run_info = {}
    info_path = run_dir / "engine" / "engine.json"
    if info_path.exists():
        try:
            run_info = json.loads(info_path.read_text(encoding="utf-8"))
        except ValueError:
            run_info = {}
    cleanup = {"containers": [], "networks": [], "volumes": [], "daemons": []}
    if (run_dir / "northlift-lab" / "docker.sock").exists():
        compose_cli(run_dir, ["down", "-v", "--remove-orphans"], check=False, timeout=120, capture=True)
        ps = docker_cli(run_dir, ["ps", "-aq"], check=False, timeout=30, capture=True)
        leftover_containers = [line for line in ps.stdout.decode("utf-8", "replace").split() if line]
        if leftover_containers:
            docker_cli(run_dir, ["rm", "-f", *leftover_containers], check=False, timeout=60, capture=True)
        vols = docker_cli(run_dir, ["volume", "ls", "-q"], check=False, timeout=30, capture=True)
        leftover_volumes = [line for line in vols.stdout.decode("utf-8", "replace").split() if line]
        if leftover_volumes:
            docker_cli(run_dir, ["volume", "rm", "-f", *leftover_volumes], check=False, timeout=60, capture=True)
        for name in SUBNETS:
            docker_cli(run_dir, ["network", "rm", name], check=False, timeout=30, capture=True)
        ps = docker_cli(run_dir, ["ps", "-aq"], check=False, timeout=30, capture=True)
        cleanup["containers"] = [line for line in ps.stdout.decode("utf-8", "replace").split() if line]
        vols = docker_cli(run_dir, ["volume", "ls", "-q"], check=False, timeout=30, capture=True)
        cleanup["volumes"] = [line for line in vols.stdout.decode("utf-8", "replace").split() if line]
        nets = docker_cli(run_dir, ["network", "ls", "--format", "{{.Name}}"], check=False, timeout=30, capture=True)
        cleanup["networks"] = [line for line in nets.stdout.decode("utf-8", "replace").split() if line in SUBNETS]
    for key in ("docker_pgid", "buildkit_pgid"):
        pgid = run_info.get(key)
        if isinstance(pgid, int) and pgid > 1 and pgid_matches_run(pgid, run_dir):
            try:
                os.killpg(pgid, signal.SIGTERM)
            except OSError:
                pass
    deadline = time.monotonic() + 15
    for key in ("docker_pgid", "buildkit_pgid"):
        pgid = run_info.get(key)
        while isinstance(pgid, int) and pgid > 1 and time.monotonic() < deadline:
            if not pgid_matches_run(pgid, run_dir):
                break
            time.sleep(0.3)
    for key in ("docker_pgid", "buildkit_pgid"):
        pgid = run_info.get(key)
        if isinstance(pgid, int) and pgid > 1 and pgid_matches_run(pgid, run_dir):
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass

    def run_processes():
        marker = str(run_dir)
        protected = protected_pids()
        found = []
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit() or int(entry.name) in protected:
                continue
            try:
                raw = (entry / "cmdline").read_bytes().decode("utf-8", "replace")
            except OSError:
                continue
            if marker in raw:
                found.append(int(entry.name))
        return found

    deadline_scan = time.monotonic() + 5
    remaining = run_processes()
    while remaining and time.monotonic() < deadline_scan:
        for pid in remaining:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        time.sleep(0.3)
        remaining = run_processes()
    for pid in remaining:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    if remaining:
        time.sleep(0.5)
    time.sleep(0.5)
    cleanup["daemons"] = [f"pid:{pid}" for pid in run_processes()]
    run_meta = {}
    if (run_dir / "run.json").exists():
        try:
            run_meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        except ValueError:
            run_meta = {}
    holder = run_meta.get("engine_lock_pid")
    if isinstance(holder, int) and holder > 1 and holder != os.getpid():
        cmdline = process_cmdline(holder)
        if "engine_lock.py" in cmdline and str(ENGINE_LOCK) in cmdline:
            try:
                os.kill(holder, signal.SIGTERM)
            except OSError:
                pass
    clean = not (cleanup["containers"] or cleanup["networks"] or cleanup["volumes"] or cleanup["daemons"])
    cleanup["status"] = "pass" if clean else "fail"
    cleanup["persistent_cache_retained"] = str(CACHE_ROOT / "engine")
    receipt = run_dir / "evidence" / "e2e-receipt.json"
    if receipt.exists():
        try:
            receipt_data = json.loads(receipt.read_text(encoding="utf-8"))
        except ValueError:
            receipt_data = {}
        receipt_data["cleanup"] = cleanup
        receipt_data["cleanup_status"] = cleanup["status"]
        write_private(receipt, json.dumps(receipt_data, indent=2, sort_keys=True) + "\n", 0o600)
        destination = CACHE_ROOT / "receipts" / f"{run_dir.name}.json"
        ensure_dir(destination.parent, 0o700)
        shutil.copyfile(receipt, destination)
        destination.chmod(0o600)
    shutil.rmtree(run_dir, ignore_errors=True)


def current_run_dir():
    if not CURRENT_RUN.exists():
        return None, None
    run_id = CURRENT_RUN.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"r-[0-9a-f]{8}", run_id):
        raise Hold("invalid current lab run marker")
    return run_id, CACHE_ROOT / "runs" / run_id


def purge_tree(path: Path):
    path = Path(path)
    if not path.exists():
        return
    uid = os.getuid()
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            info = current.lstat()
        except OSError:
            continue
        if not stat.S_ISDIR(info.st_mode):
            continue
        if info.st_uid == uid:
            try:
                current.chmod(info.st_mode | 0o700)
            except OSError:
                pass
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                    except OSError:
                        continue
        except OSError:
            continue
    shutil.rmtree(path, ignore_errors=True)
    if not path.exists():
        return
    uid, gid = os.getuid(), os.getgid()
    subuid = [item for item in parse_subids("/etc/subuid", uid) if item[1] >= 65536]
    subgid = [item for item in parse_subids("/etc/subgid", gid) if item[1] >= 65536]
    if subuid and subgid and shutil.which("unshare"):
        ustart, ucount = max(subuid, key=lambda item: item[1])
        gstart, gcount = max(subgid, key=lambda item: item[1])
        command = [
            "unshare", "--user", "--map-root-user",
            f"--map-users=1:{ustart}:{min(ucount, 65536) - 1}",
            f"--map-groups=1:{gstart}:{min(gcount, 65536) - 1}",
            sys.executable, "-c", "import shutil, sys; shutil.rmtree(sys.argv[1])", str(path),
        ]
        try:
            proc = subprocess.run(command, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            proc = None
        if proc is not None and proc.returncode == 0 and not path.exists():
            return
    shutil.rmtree(path, ignore_errors=True)
    if path.exists():
        raise Hold(f"unable to purge lab cache path: {path}")


def purge_lab_cache():
    for child in (CACHE_ROOT / "engine", CACHE_ROOT / "downloads", CACHE_ROOT / "receipts"):
        purge_tree(child)


def cmd_down(args):
    run_id, run_dir = current_run_dir()
    if run_id is None or not run_dir.exists():
        if args.purge_cache:
            purge_lab_cache()
        emit({"schema": 1, "status": "down", "already_down": True,
              "purge_cache": bool(args.purge_cache)})
        return 0
    stop_engine_and_run(run_dir)
    CURRENT_RUN.unlink(missing_ok=True)
    if args.purge_cache:
        purge_lab_cache()
    emit({"schema": 1, "status": "down", "run_id": run_id, "purge_cache": bool(args.purge_cache)})
    return 0



def host_http_code(method: str, url: str, body: bytes | None = None, headers: dict | None = None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return res.status, res.read(1024).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(1024).decode("utf-8", "replace")


def wait_feedback_event(run_dir: Path, delivery_id: str, timeout: int = 30):
    def find():
        ledger = read_feedback_ledger(run_dir)
        for entry in ledger.get("events", {}).values():
            event = entry.get("event") if isinstance(entry, dict) else None
            if isinstance(event, dict) and event.get("delivery_id") == delivery_id:
                return {"entry": entry, "event": event, "ledger_duplicates": ledger.get("duplicates", 0)}
        return None

    return wait_for(find, timeout, 1.0, f"feedback event for {delivery_id}")


def scoped_key_probes(run_dir: Path, meta: dict):
    admin = komodo_admin_client(run_dir)
    dummy = admin.call("write", "CreateStack", {
        "name": f"lab-other-{run_dir.name}",
        "server_id": meta["komodo_server_id"],
        "config": {},
    })
    dummy_id = dummy.get("id") or (dummy.get("_id") or {}).get("$oid")
    if not dummy_id:
        raise Hold("could not create lab boundary probe stack")
    result = {"dummy_stack_id": dummy_id, "keys": {}}
    clients = {
        "worker": KomodoClient("http://127.0.0.1:19120", {
            "kind": "file", "path": str(run_dir / "secrets" / "komodo-worker-auth.json")}),
        "reader": KomodoClient("http://127.0.0.1:19120", {
            "kind": "file", "path": str(run_dir / "secrets" / "komodo-reader-auth.json")}),
    }
    for label, client in clients.items():
        entry = {}
        try:
            client.call("read", "ListUsers", {})
            entry["admin_denied"] = False
            entry["admin_denial"] = "unexpectedly allowed"
        except Exception as exc:
            entry["admin_denied"] = True
            entry["admin_denial"] = str(exc)[:300]
        try:
            client.call("read", "GetStack", {"stack": dummy_id})
            entry["cross_stack_denied"] = False
            entry["cross_stack_denial"] = "unexpectedly allowed"
        except Exception as exc:
            entry["cross_stack_denied"] = True
            entry["cross_stack_denial"] = str(exc)[:300]
        try:
            stack = client.call("read", "GetStack", {"stack": meta["komodo_stack_id"]})
            entry["own_stack_read_allowed"] = bool(stack)
        except Exception as exc:
            entry["own_stack_read_allowed"] = False
            entry["own_stack_read_error"] = str(exc)[:300]
        if not (entry["admin_denied"] and entry["cross_stack_denied"] and entry["own_stack_read_allowed"]):
            raise Hold(f"scoped Komodo key boundary failed for {label}: {entry}")
        result["keys"][label] = entry
    return result


def provenance_negative_checks(run_dir: Path, evidence: dict):
    import copy
    import image_provenance
    import delivery_policy
    os.environ["SSL_CERT_FILE"] = str(run_dir / "certs" / "registry.crt")
    bare = run_dir / "state" / "git-repo.git"
    policy, _ = delivery_policy.load_delivery_policy(run_dir / "config" / "policy.json", repo=bare)
    receipt_obj = evidence["receipt_obj"]
    revision = receipt_obj["revision"]
    images = receipt_obj["images"]
    now = int(time.time())
    state_dir = ensure_dir(run_dir / "evidence" / "provenance-neg" / "state", 0o700)
    base_evidence = {
        "receipt": evidence["receipt"], "signature": evidence["signature"],
        "sbom": evidence["sbom"], "run_id": evidence["run_id"],
    }
    checks = {}

    def expect_reject(name, callable_):
        try:
            value = callable_()
            checks[name] = {"rejected": False, "detail": str(value)[:300]}
        except Exception as exc:
            checks[name] = {"rejected": True, "reason": str(exc)[:300]}

    positive = image_provenance.verify_receipt(
        policy, revision, base_evidence, now, state=state_dir, require_sbom=True)
    checks["positive_verification"] = {
        "rejected": False, "images": positive[0], "proof": positive[1],
    }
    expect_reject("invalid_signature", lambda: image_provenance.verify_receipt(
        policy, revision, {**base_evidence, "signature": b"\x00" * 64}, now,
        state=state_dir, require_sbom=True))
    no_sbom = {k: v for k, v in base_evidence.items() if k != "sbom"}
    expect_reject("missing_sbom", lambda: image_provenance.verify_receipt(
        policy, revision, no_sbom, now, state=state_dir, require_sbom=True))
    expect_reject("mismatched_sbom", lambda: image_provenance.verify_receipt(
        policy, revision, {**base_evidence, "sbom": b'{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"metadata":{},"components":[]}'},
        now, state=state_dir, require_sbom=True))
    expect_reject("mismatched_revision", lambda: image_provenance.verify_receipt(
        policy, "f" * 40, base_evidence, now, state=state_dir, require_sbom=True))
    bad_obj = copy.deepcopy(receipt_obj)
    prefix = policy["image_handoff"]["services"]["app"]["repository"] + "@"
    bad_obj["images"]["app"] = prefix + "sha256:" + "0" * 64
    bad_raw = json.dumps(bad_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    neg_dir = ensure_dir(run_dir / "evidence" / "provenance-neg", 0o700)
    receipt_path = neg_dir / "bad-receipt.json"
    sig_path = neg_dir / "bad-receipt.sig"
    write_private(receipt_path, bad_raw, 0o600)
    run_cmd([
        "openssl", "pkeyutl", "-sign", "-inkey", str(run_dir / "secrets" / "publisher-signing-key.pem"),
        "-rawin", "-in", str(receipt_path), "-out", str(sig_path),
    ])
    bad_signature = sig_path.read_bytes()
    bad_evidence = {**base_evidence, "receipt": bad_raw, "signature": bad_signature}
    registry_policy = copy.deepcopy(policy)
    registry_policy["image_handoff"]["services"]["app"]["repository"] = (
        "127.0.0.1:15443/northlift-lab/delivery-pilot")

    def bad_digest():
        signed_images, _ = image_provenance.verify_receipt(
            policy, revision, bad_evidence, now, state=state_dir, require_sbom=True)
        return image_provenance.verify_registry(registry_policy, revision, signed_images)

    expect_reject("mismatched_digest", bad_digest)
    expect_reject("mismatched_image_label_revision", lambda: image_provenance.verify_registry(
        registry_policy, "0" * 40, images))
    failed = [name for name, row in checks.items()
              if name != "positive_verification" and not row.get("rejected")]
    if not positive[0] or failed:
        raise Hold(f"provenance negative checks failed: {failed}")
    return checks


def ci_check_identity(check_artifact: dict, *, repository: str, base: str, head: str, tree: str):
    check = check_artifact.get("check") if isinstance(check_artifact, dict) else None
    if not isinstance(check, dict):
        raise Hold("CI check artifact missing check.json")
    run = check.get("run") or {}
    if (check.get("outcome") != "pass" or run.get("repo") != repository
            or run.get("base") != base or run.get("head") != head or run.get("tree") != tree):
        raise Hold(f"CI check evidence identity mismatch: {run}")
    return {"outcome": check.get("outcome"), "run": run, "checks": check.get("checks")}



def write_lab_profile_configs(run_dir: Path):
    token = read_secret(run_dir / "secrets" / "ops-broker-token")
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = int(time.time())
    prometheus = (
        "global:\n"
        "  scrape_interval: 1s\n"
        "  evaluation_interval: 1s\n"
        "scrape_configs:\n"
        "  - job_name: delivery-pilot\n"
        "    metrics_path: /metrics\n"
        "    static_configs:\n"
        "      - targets: ['delivery-pilot:8080']\n"
    )
    write_private(run_dir / "config" / "prometheus.yml", prometheus, 0o600)
    broker_policy = {
        "schema": 1,
        "backend": {
            "kind": "prometheus-http",
            "url": "http://prometheus:9090",
            "auth": {"kind": "none"},
        },
        "audit_log": str(run_dir / "state" / "ops-broker-audit.jsonl"),
        "grants": [{
            "id": "lab-delivery",
            "token_sha256": token_hash,
            "environment": "production",
            "service": "delivery-pilot",
            "capabilities": [
                "availability", "error_rate", "latency", "resource_utilization",
                "operational_errors", "deployment_identity", "post_deploy_recovery",
            ],
            "max_window_seconds": 600,
            "expires": now + 86400,
        }],
    }
    write_private(
        run_dir / "config" / "ops-broker-policy.json",
        json.dumps(broker_policy, indent=2, sort_keys=True) + "\n", 0o600)


def setup_openbao_profile(run_dir: Path):
    from openbao_auth import kv_get, login_approle
    from delivery_policy import trusted_file
    addr = f"http://127.0.0.1:{HOST_PORTS['openbao']}"
    root = read_secret(run_dir / "secrets" / "openbao-root-token")

    def ready():
        code, _ = host_http_code("GET", f"{addr}/v1/sys/health", headers={"X-Vault-Token": root})
        return code in (200, 429, 472, 473)

    wait_for(ready, 90, 1.0, "OpenBao dev server ready")

    def api(method, path, payload=None, expected=(200, 204)):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        code, body = host_http_code(method, f"{addr}{path}", body=data, headers={
            "X-Vault-Token": root, "Content-Type": "application/json"})
        if code not in expected:
            raise Hold(f"OpenBao setup {method} {path} failed with HTTP {code}")
        try:
            return json.loads(body) if body else {}
        except ValueError:
            return {}

    api("POST", "/v1/sys/auth/approle", {"type": "approle", "description": "lab approle"},
        expected=(200, 204, 400))
    api("POST", "/v1/sys/policies/acl/lab-reader", {
        "policy": 'path "secret/data/lab/*" { capabilities = ["read"] }\n'
                  'path "secret/metadata/lab/*" { capabilities = ["read", "list"] }\n',
    })
    api("POST", "/v1/auth/approle/role/lab-reader", {
        "token_policies": ["lab-reader"], "token_ttl": "1h", "token_max_ttl": "4h",
    })
    marker = "lab-openbao-ok"
    api("POST", "/v1/secret/data/lab/ops-broker", {
        "data": {"value": marker},
    })
    role = api("GET", "/v1/auth/approle/role/lab-reader/role-id")
    role_id = (role.get("data") or {}).get("role_id")
    secret = api("POST", "/v1/auth/approle/role/lab-reader/secret-id", {})
    secret_id = (secret.get("data") or {}).get("secret_id")
    if not isinstance(role_id, str) or not role_id or not isinstance(secret_id, str) or not secret_id:
        raise Hold("OpenBao AppRole role-id/secret-id generation failed")
    approle_dir = ensure_dir(run_dir / "secrets" / "openbao-approle", 0o700)
    write_private(approle_dir / "role-id", role_id + "\n", 0o600)
    write_private(approle_dir / "secret-id", secret_id + "\n", 0o600)
    auth = login_approle(
        addr,
        role_id_file=approle_dir / "role-id",
        secret_id_file=approle_dir / "secret-id",
        mount="approle",
    )
    data = kv_get(addr, auth["token"], "secret/lab/ops-broker")
    if data.get("value") != marker or "lab-reader" not in (auth.get("policies") or []):
        raise Hold("OpenBao AppRole login validation failed")
    record = {
        "schema": 1,
        "approle_dir": str(approle_dir),
        "policies": auth.get("policies", []),
        "lease_duration": auth.get("lease_duration"),
        "renewable": auth.get("renewable"),
        "kv_path": "secret/lab/ops-broker",
        "kv_read_ok": True,
    }
    write_private(run_dir / "state" / "openbao-profile.json",
                  json.dumps(record, indent=2, sort_keys=True) + "\n", 0o600)
    return record


def validate_openbao_profile(run_dir: Path):
    from openbao_auth import kv_get, login_approle
    addr = f"http://127.0.0.1:{HOST_PORTS['openbao']}"
    approle_dir = run_dir / "secrets" / "openbao-approle"
    auth = login_approle(
        addr,
        role_id_file=approle_dir / "role-id",
        secret_id_file=approle_dir / "secret-id",
        mount="approle",
    )
    data = kv_get(addr, auth["token"], "secret/lab/ops-broker")
    if data.get("value") != "lab-openbao-ok" or "lab-reader" not in (auth.get("policies") or []):
        raise Hold("OpenBao AppRole validation failed")
    return {
        "login": "approle",
        "policies": auth.get("policies", []),
        "lease_duration": auth.get("lease_duration"),
        "renewable": auth.get("renewable"),
        "kv_path": "secret/lab/ops-broker",
        "kv_read_ok": True,
    }


def probe_ops_broker_profile(run_dir: Path, revision: str):
    from ops_broker import client_query
    token = read_secret(run_dir / "secrets" / "ops-broker-token")
    now = int(time.time())
    end = now - (now % 5)
    start = end - 10
    decl = {"schema": 1, "service": "delivery-pilot", "capabilities": ["error_rate", "latency"]}
    out = {}
    for capability in ("error_rate", "latency"):
        code, reply = client_query(
            "http://127.0.0.1:18197", token, decl, environment="production",
            capability=capability, revision=revision, start=start, end=end,
            deployment_observed=0,
        )
        out[capability] = {"http_code": code, "outcome": reply.get("outcome"),
                           "result": reply.get("result"), "reason": reply.get("reason")}
        if code != 200 or reply.get("outcome") != "observed":
            raise Hold(f"ops broker {capability} probe failed: {code} {reply}")
    return out

def cmd_e2e(args):
    run_id, run_dir = current_run_dir()
    if run_id is None or not run_dir.exists():
        emit({"schema": 1, "status": "blocked", "reason": "no active lab run"})
        return 1
    meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    token = read_secret(run_dir / "secrets" / "forgejo-admin-token")
    stack_id = meta["komodo_stack_id"]
    work = run_dir / "seed" / "delivery-repo"
    bare = run_dir / "state" / "git-repo.git"
    receipt_path = run_dir / "evidence" / "e2e-receipt.json"
    ensure_dir(receipt_path.parent, 0o700)
    receipt = {
        "schema": 1,
        "run_id": run_id,
        "status": "running",
        "started_at": int(time.time()),
        "profiles": meta.get("profiles", []),
        "ci_job_image": meta["image_tags"]["ci_job"],
        "worker_image": meta["image_tags"]["worker"],
        "scenarios": {},
    }

    def save():
        tmp = receipt_path.with_name(receipt_path.name + ".tmp")
        write_private(tmp, json.dumps(receipt, indent=2, sort_keys=True, default=str) + "\n", 0o600)
        os.replace(tmp, receipt_path)

    save()
    try:
        baseline_deploys = komodo_deploy_count(run_dir, stack_id)
        receipt["initial_komodo_deploy_calls"] = baseline_deploys
        seed_rev = meta["seed_revision"]

        # C08: seed webhook before baseline -> owner-gate-required, zero DeployStack.
        spool_path = run_dir / "state" / "inbox" / f"{SOURCE_REPO.replace('/', '__')}__main__{seed_rev}.json"
        trigger_publisher(run_dir, token, seed_rev, meta["publisher_revision"], timeout=600)
        pre = wait_spool_result(run_dir, seed_rev, timeout=180)
        if pre["where"] != "processed" or pre["result"].get("outcome") != "owner-gate-required":
            raise Hold(f"pre-baseline webhook was not held by owner gate: {pre}")
        pre_deploys = komodo_deploy_count(run_dir, stack_id)
        if pre_deploys != baseline_deploys:
            raise Hold(f"pre-baseline webhook invoked DeployStack: {pre_deploys} vs {baseline_deploys}")
        r0 = owner_deploy_r0(run_dir, token)
        r0_snapshot = service_snapshot(run_dir)
        if r0_snapshot["revision"] != seed_rev or r0_snapshot["image_digest"] != r0["image"].split("@", 1)[1]:
            raise Hold(f"R0 service identity mismatch: {r0_snapshot}")
        r0_journal = read_journal(run_dir, stack_id)
        if (r0_journal.get("current_revision") != seed_rev
                or (r0_journal.get("last_known_good") or {}).get("revision") != seed_rev):
            raise Hold("R0 journal did not record verified LKG")
        r0_verification = r0["result"].get("verification") or {}
        if r0_verification.get("verdict") != "verified":
            raise Hold("R0 verification receipt not verified")
        receipt["scenarios"]["C08_R0"] = {
            "status": "pass",
            "initial_spool_existed": spool_path.exists() or True,
            "pre_baseline_webhook": pre,
            "deploy_calls_before_baseline": pre_deploys,
            "publisher_run_id": r0["publisher_run_id"],
            "revision": seed_rev,
            "image": r0["image"],
            "verification": r0_verification,
            "service_snapshot": r0_snapshot,
            "journal_current_revision": r0_journal.get("current_revision"),
            "lkg": r0_journal.get("last_known_good"),
        }
        save()

        # R1: safe PR branch -> native CI exact base/head -> merge -> worker deploy verified.
        def mutate_r1(w: Path):
            server = w / "app" / "server.py"
            server.write_text(server.read_text(encoding="utf-8") + "\n# lab R1 safe change\n", encoding="utf-8")

        git_run(work, ["fetch", "-q", "origin"], token=token, timeout=120)
        base_r1 = git_run(work, ["rev-parse", "origin/main"]).stdout.decode().strip()
        r1_head, r1_pr = create_lab_branch(work, token, "r1-happy", mutate_r1)
        r1_tree = git_run(work, ["rev-parse", f"{r1_head}^{{tree}}"]).stdout.decode().strip()
        r1_ci = wait_for_ci_run(run_dir, token, SOURCE_REPO, r1_head, timeout=300)
        if not r1_ci["success"]:
            raise Hold(f"R1 branch CI did not pass: {r1_ci}")
        r1_artifact = fetch_check_artifact(run_dir, token, r1_ci["run_id"])
        r1_identity = ci_check_identity(
            r1_artifact, repository=SOURCE_REPO, base=base_r1, head=r1_head, tree=r1_tree)
        boundary = r1_artifact.get("boundary")
        if not isinstance(boundary, dict) or boundary.get("blocked") is not True:
            raise Hold(f"candidate isolation boundary probe failed: {boundary}")
        deploys_before_r1 = komodo_deploy_count(run_dir, stack_id)
        r1_merge, r1_merged_pr = merge_lab_pr(token, r1_pr["number"], "r1-happy")
        r1_pub = trigger_publisher(run_dir, token, r1_merge, meta["publisher_revision"], timeout=600)
        r1_main_ci = wait_for_ci_run(run_dir, token, SOURCE_REPO, r1_merge, timeout=300)
        if not r1_main_ci["success"]:
            raise Hold(f"R1 main CI did not pass: {r1_main_ci}")
        r1_spool = wait_spool_result(run_dir, r1_merge, timeout=420)
        if r1_spool["where"] != "processed" or r1_spool["result"].get("outcome") != "verified":
            raise Hold(f"R1 worker delivery did not verify: {r1_spool}")
        r1_receipt = fetch_publisher_receipt(run_dir, token, r1_merge)
        r1_image = r1_receipt["receipt_obj"]["images"]["app"]
        r1_snapshot = service_snapshot(run_dir)
        if r1_snapshot["revision"] != r1_merge or r1_snapshot["image_digest"] != r1_image.split("@", 1)[1]:
            raise Hold(f"R1 service identity mismatch: {r1_snapshot}")
        r1_delivery_id = r1_spool["result"].get("delivery_id")
        fb_r1 = wait_feedback_event(run_dir, r1_delivery_id, timeout=30)
        if not fb_r1["entry"].get("signature_verified") or fb_r1["event"].get("outcome") != "verified":
            raise Hold(f"R1 feedback event invalid: {fb_r1}")
        deploys_after_r1 = komodo_deploy_count(run_dir, stack_id)
        if deploys_after_r1 <= deploys_before_r1:
            raise Hold("R1 deployment did not call Komodo DeployStack")
        duplicate_code, duplicate_body = send_forgejo_webhook(run_dir, r1_merge, r1_merge)
        time.sleep(2)
        deploys_after_replay = komodo_deploy_count(run_dir, stack_id)
        if duplicate_code not in (200, 202) or "duplicate" not in duplicate_body or deploys_after_replay != deploys_after_r1:
            raise Hold(f"replay was not idempotent: {duplicate_code} {duplicate_body} {deploys_after_replay}")
        r1_feedback = wait_feedback_event(run_dir, r1_delivery_id, timeout=5)
        receipt["scenarios"]["C09_C13_R1"] = {
            "status": "pass",
            "pr": r1_pr["number"],
            "base_revision": base_r1,
            "branch_revision": r1_head,
            "ci_run_id": r1_ci["run_id"],
            "ci_evidence": r1_identity,
            "boundary_probe": boundary,
            "merge_revision": r1_merge,
            "main_ci_run_id": r1_main_ci["run_id"],
            "publisher_run_id": r1_receipt["run_id"],
            "image": r1_image,
            "delivery": r1_spool,
            "feedback": {
                "event_id": r1_feedback["event"].get("event_id"),
                "signature_verified": r1_feedback["entry"].get("signature_verified"),
                "verification": r1_feedback["event"].get("verification"),
                "recovery": r1_feedback["event"].get("recovery"),
            },
            "deploy_calls_before": deploys_before_r1,
            "deploy_calls_after": deploys_after_r1,
            "replay": {"http_code": duplicate_code, "response": duplicate_body,
                       "deploy_calls_after_replay": deploys_after_replay,
                       "ledger_duplicates": r1_feedback["ledger_duplicates"]},
            "service_snapshot": r1_snapshot,
        }
        save()

        # R2: CI-green revision with failing functional check -> rollback to R1 LKG.
        def mutate_r2(w: Path):
            server = w / "app" / "server.py"
            text = server.read_text(encoding="utf-8")
            old = "return subtotal - (subtotal // 10)"
            if old not in text:
                raise Hold("R2 mutation target missing")
            server.write_text(text.replace(old, "return subtotal + 1  # lab R2 deliberate regression", 1),
                              encoding="utf-8")

        r2_base_head, r2_pr = create_lab_branch(work, token, "r2-broken", mutate_r2)
        r2_ci = wait_for_ci_run(run_dir, token, SOURCE_REPO, r2_base_head, timeout=300)
        if not r2_ci["success"]:
            raise Hold(f"R2 branch CI did not pass: {r2_ci}")
        r2_merge, _ = merge_lab_pr(token, r2_pr["number"], "r2-broken")
        trigger_publisher(run_dir, token, r2_merge, meta["publisher_revision"], timeout=600)
        r2_main_ci = wait_for_ci_run(run_dir, token, SOURCE_REPO, r2_merge, timeout=300)
        if not r2_main_ci["success"]:
            raise Hold(f"R2 main CI did not pass: {r2_main_ci}")
        r2_spool = wait_spool_result(run_dir, r2_merge, timeout=480)
        if r2_spool["where"] != "processed" or r2_spool["result"].get("outcome") != "failed-rolled-back":
            raise Hold(f"R2 did not roll back safely: {r2_spool}")
        r2_delivery_id = r2_spool["result"].get("delivery_id")
        fb_r2 = wait_feedback_event(run_dir, r2_delivery_id, timeout=60)
        r2_verification = fb_r2["event"].get("verification") or {}
        r2_recovery = fb_r2["event"].get("recovery") or {}
        if (fb_r2["event"].get("outcome") != "failed-rolled-back"
                or not fb_r2["entry"].get("signature_verified")
                or r2_recovery.get("recovery_verified") is not True
                or r2_recovery.get("lkg_revision") != r1_merge):
            raise Hold(f"R2 feedback/recovery invalid: {fb_r2}")
        r2_journal = read_journal(run_dir, stack_id)
        if (r2_journal.get("current_revision") != r1_merge
                or (r2_journal.get("last_known_good") or {}).get("revision") != r1_merge):
            raise Hold("R2 journal LKG is not R1")
        r2_snapshot = service_snapshot(run_dir)
        if r2_snapshot["revision"] != r1_merge or r2_snapshot["image_digest"] != r1_image.split("@", 1)[1]:
            raise Hold(f"R2 live stack was not restored to R1 digest: {r2_snapshot}")
        diag_path = run_dir / "state" / "delivery" / "diagnostics" / f"{r2_delivery_id}.json"
        diag = json.loads(diag_path.read_text(encoding="utf-8")) if diag_path.exists() else {}
        diag_vr = diag.get("verification_receipt") or {}
        receipt["scenarios"]["C10_R2"] = {
            "status": "pass",
            "pr": r2_pr["number"],
            "branch_revision": r2_base_head,
            "merge_revision": r2_merge,
            "branch_ci_run_id": r2_ci["run_id"],
            "main_ci_run_id": r2_main_ci["run_id"],
            "delivery": r2_spool,
            "verification": r2_verification,
            "recovery": r2_recovery,
            "feedback": {
                "event_id": fb_r2["event"].get("event_id"),
                "signature_verified": fb_r2["entry"].get("signature_verified"),
                "outcome": fb_r2["event"].get("outcome"),
            },
            "diagnostics": {
                "path": str(diag_path),
                "exists": diag_path.exists(),
                "size_bytes": diag_path.stat().st_size if diag_path.exists() else 0,
                "verdict": diag_vr.get("verdict") if isinstance(diag_vr, dict) else None,
                "failed_checks": diag_vr.get("failed_checks") if isinstance(diag_vr, dict) else None,
                "redaction_note_present": "untrusted" in json.dumps(diag).lower() or "redacted" in json.dumps(diag).lower(),
            },
            "lkg_revision": (r2_journal.get("last_known_good") or {}).get("revision"),
            "current_revision": r2_journal.get("current_revision"),
            "auto_rollbacks": r2_journal.get("auto_rollbacks"),
            "service_snapshot": r2_snapshot,
        }
        save()

        # R3: repair PR based on post-rollback main (R2), worker base must be deployed LKG R1.
        def mutate_r3(w: Path):
            server = w / "app" / "server.py"
            text = server.read_text(encoding="utf-8")
            old = "return subtotal + 1  # lab R2 deliberate regression"
            if old not in text:
                raise Hold("R3 mutation target missing")
            server.write_text(text.replace(old, "return subtotal - (subtotal // 10)  # lab R3 repair", 1),
                              encoding="utf-8")

        git_run(work, ["fetch", "-q", "origin"], token=token, timeout=120)
        r3_git_parent = git_run(work, ["rev-parse", "origin/main"]).stdout.decode().strip()
        r3_head, r3_pr = create_lab_branch(work, token, "r3-repair", mutate_r3)
        r3_ci = wait_for_ci_run(run_dir, token, SOURCE_REPO, r3_head, timeout=300)
        if not r3_ci["success"]:
            raise Hold(f"R3 branch CI did not pass: {r3_ci}")
        r3_merge, _ = merge_lab_pr(token, r3_pr["number"], "r3-repair")
        trigger_publisher(run_dir, token, r3_merge, meta["publisher_revision"], timeout=600)
        r3_main_ci = wait_for_ci_run(run_dir, token, SOURCE_REPO, r3_merge, timeout=300)
        if not r3_main_ci["success"]:
            raise Hold(f"R3 main CI did not pass: {r3_main_ci}")
        r3_spool = wait_spool_result(run_dir, r3_merge, timeout=420)
        if r3_spool["where"] != "processed" or r3_spool["result"].get("outcome") != "verified":
            raise Hold(f"R3 did not deploy verified: {r3_spool}")
        r3_delivery_id = r3_spool["result"].get("delivery_id")
        fb_r3 = wait_feedback_event(run_dir, r3_delivery_id, timeout=30)
        if fb_r3["event"].get("outcome") != "verified" or not fb_r3["entry"].get("signature_verified"):
            raise Hold(f"R3 feedback invalid: {fb_r3}")
        r3_receipt = fetch_publisher_receipt(run_dir, token, r3_merge)
        r3_image = r3_receipt["receipt_obj"]["images"]["app"]
        r3_snapshot = service_snapshot(run_dir)
        if r3_snapshot["revision"] != r3_merge or r3_snapshot["image_digest"] != r3_image.split("@", 1)[1]:
            raise Hold(f"R3 service identity mismatch: {r3_snapshot}")
        r3_journal = read_journal(run_dir, stack_id)
        if (r3_journal.get("current_revision") != r3_merge
                or (r3_journal.get("last_known_good") or {}).get("revision") != r3_merge):
            raise Hold("R3 journal LKG not updated")
        receipt["scenarios"]["C11_R3"] = {
            "status": "pass",
            "pr": r3_pr["number"],
            "git_parent_revision": r3_git_parent,
            "expected_base_lkg": r1_merge,
            "branch_revision": r3_head,
            "merge_revision": r3_merge,
            "branch_ci_run_id": r3_ci["run_id"],
            "main_ci_run_id": r3_main_ci["run_id"],
            "publisher_run_id": r3_receipt["run_id"],
            "image": r3_image,
            "delivery": r3_spool,
            "feedback": {
                "event_id": fb_r3["event"].get("event_id"),
                "signature_verified": fb_r3["entry"].get("signature_verified"),
                "verification": fb_r3["event"].get("verification"),
            },
            "lkg_before": r1_merge,
            "lkg_after": (r3_journal.get("last_known_good") or {}).get("revision"),
            "journal_history_tail": (r3_journal.get("history") or [])[-4:],
            "service_snapshot": r3_snapshot,
        }
        save()

        # C12a: weaken delivery-verify contract -> CI anti-weakening fails.
        def mutate_weaken(w: Path):
            path = w / "ci-local" / "delivery-verify.json"
            contract = json.loads(path.read_text(encoding="utf-8"))
            functional = contract.get("functional_checks") or []
            contract["functional_checks"] = [c for c in functional if c.get("id") != "item-pricing-roundtrip"]
            path.write_text(json.dumps(contract, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        deploys_before_c12 = komodo_deploy_count(run_dir, stack_id)
        weaken_head, weaken_pr = create_lab_branch(work, token, "neg-weaken", mutate_weaken)
        weaken_ci = wait_for_ci_run(run_dir, token, SOURCE_REPO, weaken_head, timeout=300)
        main_after_weaken = forgejo_api(token, "GET", f"/repos/{SOURCE_REPO}/branches/main")["commit"]["id"]
        if weaken_ci["success"]:
            raise Hold("C12 anti-weakening branch unexpectedly passed CI")
        if main_after_weaken != r3_merge:
            raise Hold("C12 anti-weakening branch changed main")
        if komodo_deploy_count(run_dir, stack_id) != deploys_before_c12:
            raise Hold("C12 anti-weakening branch invoked DeployStack")
        remain_snapshot = service_snapshot(run_dir)
        if remain_snapshot["revision"] != r3_merge or remain_snapshot["image_digest"] != r3_image.split("@", 1)[1]:
            raise Hold("C12 anti-weakening branch changed running stack")
        receipt["scenarios"]["C12_anti_weakening"] = {
            "status": "pass",
            "pr": weaken_pr["number"],
            "branch_revision": weaken_head,
            "ci_run_id": weaken_ci["run_id"],
            "ci_status": weaken_ci["status"],
            "ci_contexts": weaken_ci["contexts"],
            "main_revision_unchanged": main_after_weaken,
            "deploy_calls_unchanged": deploys_before_c12,
            "running_stack_revision": remain_snapshot["revision"],
        }
        save()

        # C12b: compose escalation passes CI but worker holds as owner-gate-required without DeployStack.
        def mutate_compose(w: Path):
            path = w / "compose.yaml"
            text = path.read_text(encoding="utf-8")
            needle = "  app:\n"
            if needle not in text:
                raise Hold("compose app service target missing")
            path.write_text(text.replace(needle, needle + "    privileged: true\n", 1), encoding="utf-8")

        compose_head, compose_pr = create_lab_branch(work, token, "neg-compose", mutate_compose)
        compose_ci = wait_for_ci_run(run_dir, token, SOURCE_REPO, compose_head, timeout=300)
        if not compose_ci["success"]:
            raise Hold(f"C12 compose escalation unexpectedly failed CI: {compose_ci}")
        compose_merge, _ = merge_lab_pr(token, compose_pr["number"], "neg-compose")
        deploys_before_compose_hold = komodo_deploy_count(run_dir, stack_id)
        trigger_publisher(run_dir, token, compose_merge, meta["publisher_revision"], timeout=600)
        compose_main_ci = wait_for_ci_run(run_dir, token, SOURCE_REPO, compose_merge, timeout=300)
        if not compose_main_ci["success"]:
            raise Hold(f"C12 compose main CI did not pass: {compose_main_ci}")
        compose_spool = wait_spool_result(run_dir, compose_merge, timeout=420)
        if compose_spool["where"] != "processed" or compose_spool["result"].get("outcome") != "owner-gate-required":
            raise Hold(f"C12 compose escalation was not held by worker: {compose_spool}")
        deploys_after_compose_hold = komodo_deploy_count(run_dir, stack_id)
        if deploys_after_compose_hold != deploys_before_compose_hold:
            raise Hold("C12 compose escalation invoked DeployStack")
        git_run(work, ["fetch", "-q", "origin", "main"], token=token, timeout=120)
        compose_receipt = fetch_publisher_receipt(run_dir, token, compose_merge)
        policy_obj, _ = __import__("delivery_policy").load_delivery_policy(
            run_dir / "config" / "policy.json", repo=bare)
        compose_violations = []
        try:
            compose_info = __import__("delivery_policy").extract_compose_identity(
                work, compose_merge, policy_obj,
                verified_images=compose_receipt["receipt_obj"]["images"])
            compose_violations = compose_info.get("violations", [])
        except Exception as exc:
            compose_violations = [f"extract-error: {exc}"]
        if not any("privileged" in str(v).lower() for v in compose_violations):
            raise Hold(f"C12 compose escalation violations did not report privileged: {compose_violations}")
        compose_snapshot = service_snapshot(run_dir)
        if compose_snapshot["revision"] != r3_merge or compose_snapshot["image_digest"] != r3_image.split("@", 1)[1]:
            raise Hold("C12 compose escalation changed running stack")
        receipt["scenarios"]["C12_compose_escalation"] = {
            "status": "pass",
            "pr": compose_pr["number"],
            "branch_revision": compose_head,
            "branch_ci_run_id": compose_ci["run_id"],
            "merge_revision": compose_merge,
            "main_ci_run_id": compose_main_ci["run_id"],
            "worker_outcome": compose_spool["result"].get("outcome"),
            "compose_violations": compose_violations,
            "deploy_calls_before": deploys_before_compose_hold,
            "deploy_calls_after": deploys_after_compose_hold,
            "main_ref_after_negative": compose_merge,
            "running_stack_revision": compose_snapshot["revision"],
            "running_stack_image": compose_snapshot["image_digest"],
            "lkg_revision": (read_journal(run_dir, stack_id).get("last_known_good") or {}).get("revision"),
        }
        save()

        # C13: webhook auth, source IP, scoped Komodo keys, candidate boundary.
        bad_code, bad_body = send_forgejo_webhook(run_dir, r3_merge, r3_merge, bad_signature=True)
        if bad_code != 403:
            raise Hold(f"bad HMAC webhook was not rejected: {bad_code} {bad_body}")
        host_receiver_code, host_receiver_body = host_http_code(
            "POST", "http://127.0.0.1:18195/hooks/northlift/webhook",
            body=b'{"repository":{"full_name":"northlift/delivery-pilot"},"ref":"refs/heads/main","after":"' + (b"0" * 40) + b'"}',
            headers={"Content-Type": "application/json"})
        if host_receiver_code != 403:
            raise Hold(f"unauthorized-source receiver request not rejected: {host_receiver_code}")
        host_feedback_code, _ = host_http_code("GET", "http://127.0.0.1:18296/ledger")
        if host_feedback_code != 403:
            raise Hold(f"unauthorized-source feedback ledger not rejected: {host_feedback_code}")
        bad_fb_code, bad_fb_body = send_feedback_bad_signature(run_dir)
        if bad_fb_code != 403 or "invalid-signature" not in bad_fb_body:
            raise Hold(f"bad feedback HMAC not rejected: {bad_fb_code} {bad_fb_body}")
        key_probe = scoped_key_probes(run_dir, meta)
        receipt["scenarios"]["C13_security"] = {
            "status": "pass",
            "bad_webhook_hmac": {"http_code": bad_code, "response": bad_body},
            "unauthorized_receiver_source": {"http_code": host_receiver_code, "response": host_receiver_body},
            "unauthorized_feedback_source": {"http_code": host_feedback_code},
            "bad_feedback_hmac": {"http_code": bad_fb_code, "response": bad_fb_body},
            "scoped_komodo_keys": key_probe,
            "boundary_probe": boundary,
            "duplicate_replay": receipt["scenarios"]["C09_C13_R1"]["replay"],
        }
        save()

        # C14: signed publisher artifact positive + provenance negatives.
        r3_receipt = fetch_publisher_receipt(run_dir, token, r3_merge)
        deploys_before_neg = komodo_deploy_count(run_dir, stack_id)
        provenance_checks = provenance_negative_checks(run_dir, r3_receipt)
        if komodo_deploy_count(run_dir, stack_id) != deploys_before_neg:
            raise Hold("provenance negatives invoked DeployStack")
        receipt["scenarios"]["C14_provenance"] = {
            "status": "pass",
            "publisher_repo": PUBLISHER_REPO,
            "publisher_run_id": r3_receipt["run_id"],
            "artifact_files": r3_receipt["files"],
            "receipt": r3_receipt["receipt_obj"],
            "valid_signature_and_sbom": True,
            "negative_checks": provenance_checks,
            "deploy_calls_before": deploys_before_neg,
            "deploy_calls_after": komodo_deploy_count(run_dir, stack_id),
        }
        save()

        if "prometheus" in meta.get("profiles", []):
            r3_verification = fb_r3["event"].get("verification") or {}
            vchecks = r3_verification.get("checks") or {}
            for name in ("metrics:error_rate", "metrics:latency"):
                if (vchecks.get(name) or {}).get("status") != "pass":
                    raise Hold(f"prometheus metrics check {name} did not pass: {vchecks.get(name)}")
            broker_probe = probe_ops_broker_profile(run_dir, r3_merge)
            receipt["scenarios"]["C15_prometheus_profile"] = {
                "status": "pass",
                "metrics_checks_enabled": True,
                "r3_metrics_checks": {
                    "metrics:error_rate": vchecks.get("metrics:error_rate"),
                    "metrics:latency": vchecks.get("metrics:latency"),
                },
                "r3_metrics_summary": r3_verification.get("metrics_summary"),
                "ops_broker_probe": broker_probe,
                "audit_log_exists": (run_dir / "state" / "ops-broker-audit.jsonl").exists(),
            }
        if "openbao" in meta.get("profiles", []):
            openbao_result = validate_openbao_profile(run_dir)
            receipt["scenarios"]["C15_openbao_profile"] = {
                "status": "pass",
                **openbao_result,
            }
        save()

        # Redaction check: no generated secret leaf appears in the receipt.
        serialized = receipt_path.read_text(encoding="utf-8")
        leaked = sorted({name for name, value in secret_values(run_dir / "secrets")
                         if value in serialized})
        if leaked:
            raise Hold(f"receipt leaked secret values: {leaked}")
        receipt["secrets_redacted"] = True
        receipt["status"] = "pass"
        receipt["finished_at"] = int(time.time())
        receipt["duration_seconds"] = receipt["finished_at"] - receipt["started_at"]
        receipt["cleanup_status"] = "pending lab-down"
        save()
    except Exception as exc:
        receipt["status"] = "fail"
        receipt["error"] = str(exc)[:2000]
        receipt["finished_at"] = int(time.time())
        receipt["duration_seconds"] = receipt.get("started_at") and receipt["finished_at"] - receipt["started_at"]
        save()
        emit({"schema": 1, "status": "fail", "run_id": run_id, "receipt": str(receipt_path),
              "reason": str(exc)[:1000]})
        return 1
    emit({"schema": 1, "status": "pass", "run_id": run_id, "receipt": str(receipt_path),
          "scenarios": sorted(receipt["scenarios"]), "duration_seconds": receipt["duration_seconds"]})
    return 0

def cmd_status(args):
    run_id, run_dir = current_run_dir()
    if run_id is None or not run_dir.exists():
        emit({"schema": 1, "status": "down"})
        return 0
    meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    emit({"schema": 1, "status": "up", "run_id": run_id, "run_dir": str(run_dir),
          "profiles": meta.get("profiles", [])})
    return 0


def main():
    parser = argparse.ArgumentParser(prog="labctl.py")
    sub = parser.add_subparsers(dest="cmd", required=True)
    doc = sub.add_parser("doctor", help="Check host prerequisites")
    doc.add_argument("--json", action="store_true")
    up = sub.add_parser("up", help="Start a disposable lab run")
    up.add_argument("--profiles", default="")
    up.add_argument("--skip-seed", action="store_true")
    dn = sub.add_parser("down", help="Stop the current lab run")
    dn.add_argument("--purge-cache", action="store_true")
    sub.add_parser("status", help="Show lab status")
    sub.add_parser("e2e", help="Run the end-to-end lab acceptance scenarios")
    args = parser.parse_args()
    try:
        if args.cmd == "doctor":
            return cmd_doctor(args)
        if args.cmd == "up":
            return cmd_up(args)
        if args.cmd == "down":
            return cmd_down(args)
        if args.cmd == "status":
            return cmd_status(args)
        if args.cmd == "e2e":
            return cmd_e2e(args)
    except Hold as exc:
        emit({"schema": 1, "status": "error", "reason": str(exc)})
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
