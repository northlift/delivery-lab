#!/usr/bin/env python3
"""Paseo's foreground setup, run and verification commands for local consumers."""
import argparse
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import time
from tempfile import NamedTemporaryFile, TemporaryDirectory, TemporaryFile

from common import TOOLS, Hold, Rejected, consumer_config, git, object_keys, regular, sha256, text, tracked
from compose_checks import build_inputs
from doc_checks import get_blob, parse
from pipeline import check_tool, runner_tool
from observability import ACTIONS, Evidence, location, locked, observe_process, paths, query, settings
from otel_local import (
    OtelStore,
    SpoolTailer,
    compose_collector_config,
    ensure_otelcol_binary,
    otel_paths,
    otel_session,
    otel_settings,
    query_otel,
)

STOP_SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGQUIT) if sys.platform == "linux" else ()
IMAGE = re.compile(r"[A-Za-z0-9][a-zA-Z0-9._:/-]+@sha256:[0-9a-f]{64}")
SERVICE = re.compile(r"[a-z][a-z0-9_-]{0,62}")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")


class Interrupted(Exception):
    pass


def interrupted(signum, _frame):
    raise Interrupted(signum)


def run(argv, root, env, timeout=None, *, capture=False, events=None, ready=False):
    # Never forward raw child output when the structured sensor is selected.
    if events is not None:
        proc = subprocess.Popen(argv, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            observe_process(proc, events, timeout, ready)
        finally:
            try:
                clean_group(proc)
            finally:
                proc.stdout.close()
        return proc.returncode, ""
    # Paseo owns the foreground command. Reap its child group before removing state.
    with TemporaryFile() as output:
        proc = subprocess.Popen(argv, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                stdout=output if capture else None,
                                stderr=subprocess.STDOUT if capture else None,
                                start_new_session=True)
        try:
            wait_for_leader(proc, timeout)
        finally:
            clean_group(proc)
        if capture:
            output.seek(max(0, output.tell() - 8192))
            return proc.returncode, output.read().decode(errors="replace")
        return proc.returncode, ""


def wait_for_leader(proc, timeout):
    # Keep the leader's PID reserved until the last group signal is sent.
    flags = os.WEXITED | os.WNOWAIT
    if timeout is None:
        os.waitid(os.P_PID, proc.pid, flags)
        return
    deadline = time.monotonic() + timeout
    while os.waitid(os.P_PID, proc.pid, flags | os.WNOHANG) is None:
        delay = deadline - time.monotonic()
        if delay <= 0:
            raise subprocess.TimeoutExpired(proc.args, timeout)
        time.sleep(min(delay, 0.05))

def group_running(group):
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                state, _, pgid, session, *_ = (entry / "stat").read_bytes().rsplit(b")", 1)[1].split()
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
            # Abandoned zombies may be reaped by a different parent; they cannot run.
            if int(pgid) == group and int(session) == group and state not in {b"Z", b"X"}:
                return True
    return False

def clean_group(proc):
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
    try:
        for signum, grace in ((signal.SIGTERM, 0.5), (signal.SIGKILL, 2)):
            try:
                os.killpg(proc.pid, signum)
            except ProcessLookupError:
                pass
            deadline = time.monotonic() + grace
            while group_running(proc.pid):
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.025)
            else:
                proc.wait(timeout=1)
                return
        raise Hold("foreground process group cleanup unverified")
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def fixture_env(scratch):
    return {"HOME": str(scratch), "XDG_CONFIG_HOME": str(scratch / "config"),
            "XDG_DATA_HOME": str(scratch / "data"), "XDG_CACHE_HOME": str(scratch / "cache"),
            "PATH": os.defpath, "LC_ALL": "C.UTF-8"}


def strings(value):
    return (isinstance(value, list) and bool(value)
            and all(isinstance(x, str) and x and "\0" not in x for x in value))


def _validate_offline_seed_links(path, resolved_root):
    for entry in path.rglob("*"):
        if not entry.is_symlink():
            continue
        try:
            target_is_abs = entry.readlink().is_absolute()
            resolved = entry.resolve()
        except (OSError, RuntimeError) as exc:
            raise Hold("offline setup cache has a non-portable link") from exc
        if target_is_abs or not resolved.is_relative_to(resolved_root):
            raise Hold("offline setup cache has a non-portable link")


def stage_offline_seed(seed, root):
    """Use only an explicitly reviewed, replay-safe cache, never the host uv cache."""
    source = os.environ.get("NORTHLIFT_OFFLINE_SETUP_CACHE")
    if not source or os.environ.get("UV_OFFLINE") != "1":
        return
    from replay_cache import ready
    path = Path(source)
    if not path.is_absolute():
        raise Hold("invalid offline setup cache; use a dedicated prepared uv cache")
    if not ready(path, root) or seed.resolve().is_relative_to(path.resolve()):
        raise Hold("invalid offline setup cache; use a dedicated prepared uv cache")
    # uv uses relative links internally. Reject links that would leave the copy.
    _validate_offline_seed_links(path, path.resolve())
    shutil.copytree(path, seed, symlinks=True)


def _offline_venv_sync(sync, root, sync_env):
    if os.environ.get("UV_OFFLINE") == "1" and os.environ.get("NORTHLIFT_OFFLINE_SETUP_CACHE"):
        with TemporaryDirectory(prefix="offline-setup-") as tmp:
            seed = Path(tmp) / "cache"
            stage_offline_seed(seed, root)
            return run(sync, root, sync_env | {"UV_CACHE_DIR": str(seed)}, 180)[0]
    return run(sync, root, sync_env, 180)[0]


def python_dependencies(action, root, env):
    regular(root, "uv.lock")
    uv = runner_tool("uv")
    check_tool([uv, "--version"], TOOLS["uv"])
    if (root / ".venv").is_symlink():
        raise Hold("worktree .venv must not be a symlink")
    cache = Path(os.environ.get("UV_CACHE_DIR", Path.home() / ".cache/northlift-ci/uv"))
    if not cache.is_absolute():
        raise Hold("UV_CACHE_DIR must be absolute")
    sync_env = env | {"UV_CACHE_DIR": str(cache)}
    sync = [uv, "sync", "--locked", "--link-mode", "copy", "--no-python-downloads",
            "--python", sys.executable]
    if action == "setup":
        if "UV_OFFLINE" in os.environ:
            sync_env["UV_OFFLINE"] = os.environ["UV_OFFLINE"]
        from replay_cache import prepare

        def warm(seed, venv):
            stage_offline_seed(seed, root)
            provision = sync_env | {"UV_CACHE_DIR": str(seed), "UV_PROJECT_ENVIRONMENT": str(venv)}
            # Provision locked dependencies and PEP 517 build-backend requirements so
            # subsequent offline replay can build and verify the committed candidate.
            if run(sync, root, provision, 180)[0]:
                raise Hold("could not warm the locked replay cache; rerun setup from the reviewed checkout")

        prepare(root, warm)
        return _offline_venv_sync(sync, root, sync_env)
    if run([*sync, "--check", "--offline"], root, sync_env, 30, capture=True)[0]:
        raise Hold("locked worktree dependencies incomplete; rerun setup")
    return 0


def python_app(action, root, config, env, events=None):
    gitdir = Path(text(git(root, "rev-parse", "--absolute-git-dir")))
    with locked(gitdir / "northlift-python-setup.lock", exclusive=action == "setup"):
        if action == "setup":
            return python_dependencies(action, root, env)
        if action == "verify":
            python_dependencies(action, root, env)
        return python_run(action, root, config, env, events)


def python_run(action, root, config, env, events=None):
    if action == "verify":
        tests = config.get("tests", ["tests"])
        if not strings(tests) or any(
                not re.fullmatch(r"tests(?:/[A-Za-z0-9_.-]+)*", x)
                or ".." in Path(x).parts for x in tests):
            raise Hold("Python verify accepts only test paths under tests/")
        args = ["-m", "pytest", "-q", *tests]
    else:
        args = config.get("args")
        if not strings(args):
            raise Hold("declare Python startup arguments in runtime.args")
    interpreter = root / ".venv/bin/python"
    if (root / ".venv").is_symlink() or not interpreter.is_file():
        raise Hold("worktree .venv is missing; run setup first")
    # Match the CI pytest invocation, including imports from a non-packaged app.
    verify = action == "verify"
    code, output = run([str(interpreter), "-u", *args], root, env,
                       180 if verify else None, capture=verify, events=events, ready=not verify)
    if events and code:
        print("Northlift workspace: application or test process returned nonzero", file=sys.stderr)
    if output:
        print(output, end="")
    return code


def node_app(action, root, config, env, events=None):
    """Run or verify a Node.js application when source profile declares a runtime."""
    node = shutil.which("node")
    if not node:
        raise Hold("Node.js runtime unavailable")
    if (root / "node_modules").is_symlink():
        raise Hold("worktree node_modules must not be a symlink")
    if action == "setup":
        lock = root / "package-lock.json"
        if lock.is_file() and not lock.is_symlink() and not (root / "node_modules").exists():
            npm = shutil.which("npm")
            if not npm:
                raise Hold("npm unavailable for locked Node.js dependency setup")
            if run([npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--prefer-offline"], root, env, 180)[0]:
                raise Hold("locked Node.js dependencies could not be installed")
        return 0
    if action == "verify":
        args = config.get("tests", ["--test"])
        if not strings(args):
            raise Hold("Node.js verify requires non-empty string runtime.tests arguments")
    else:
        args = config.get("args")
        if not strings(args):
            raise Hold("declare Node.js startup arguments in runtime.args")
    verify = action == "verify"
    code, output = run([node, *args], root, env, 180 if verify else None,
                       capture=verify, events=events, ready=not verify)
    if events and code:
        print("Northlift workspace: application or test process returned nonzero", file=sys.stderr)
    if output:
        print(output, end="")
    return code


def private_socket(root):
    value = os.environ.get("NORTHLIFT_RUNTIME_SOCKET", "")
    path = Path(value)
    if not path.is_absolute() or path.resolve() != path or path.is_relative_to(root):
        raise Hold("provide an explicit private rootless engine socket outside the worktree")
    parent = path.parent.stat()
    socket = path.lstat()
    if (parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) != 0o700
            or not stat.S_ISSOCK(socket.st_mode) or socket.st_uid != os.getuid()):
        raise Hold("runtime socket and mode-0700 directory must be owned by this user")
    return path


def validate_model(model, endpoint, port):
    if (not isinstance(model, dict) or set(model) - {"services", "volumes"}
            or not isinstance(model.get("services"), dict) or endpoint not in model["services"]):
        raise Hold("runtime requires a standalone services/volumes Compose model")
    volumes = model.get("volumes", {})
    if not isinstance(volumes, dict) or any(v not in ({}, None) for v in volumes.values()):
        raise Hold("only project-local named volumes are supported")
    # No bind mounts, external resources, extra capabilities, env files or host namespaces.
    keys = {"image", "build", "environment", "healthcheck", "command", "entrypoint",
            "depends_on", "ports", "volumes"}
    for name, service in model["services"].items():
        if not isinstance(service, dict) or set(service) - keys:
            raise Hold("unsupported disposable Compose service fields")
        if "build" in service:
            if not SERVICE.fullmatch(name) or "image" in service:
                raise Hold("build services need a simple name and no explicit image tag")
        elif not isinstance(service.get("image"), str) or not IMAGE.fullmatch(service["image"]):
            raise Hold("prebuilt runtime images must be digest pinned")
        expected = [{"target": port, "published": "0", "host_ip": "127.0.0.1"}] if name == endpoint else []
        if service.get("ports", []) != expected:
            raise Hold("publish only the declared loopback endpoint on an OS-assigned port")
        mounts = service.get("volumes", [])
        if not isinstance(mounts, list) or any(
                not isinstance(m, str) or m.split(":", 1)[0] not in volumes
                or not re.fullmatch(r"[A-Za-z0-9_-]+:/[A-Za-z0-9._/-]+(?::ro)?", m)
                for m in mounts):
            raise Hold("runtime mounts may only reference project-local named volumes")
        variables = service.get("environment", {})
        if not isinstance(variables, dict) or any(not isinstance(v, (str, int, bool)) for v in variables.values()):
            raise Hold("runtime environment must use explicit synthetic values")


def dockerfile_bases(data):
    """Offline legacy-builder subset. No frontend, external stages or implicit fetches."""
    bases, stages = [], set()
    # This intentionally does not support continuation/heredoc syntax or
    # frontend overrides; it is not a Dockerfile interpreter or sandbox.
    if b"\x00" in data or b"\xef\xbb\xbf" in data:
        raise Hold("invalid offline Dockerfile encoding")
    seen_from = False
    for line in data.decode("utf-8").split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            if re.match(r"#\s*(syntax|escape)\s*=", line, re.I):
                raise Hold("Dockerfile parser directives are not supported by offline builds")
            continue
        fields = line.split()
        op = fields[0].upper()
        if len(fields) < 2 or line.endswith("\\") or "<<" in line:
            raise Hold("offline builds require single-line Dockerfile instructions")
        operand = fields[1]
        if op == "FROM":
            seen_from = True
            if (len(fields) not in (2, 4) or (len(fields) == 4
                    and (fields[2].upper() != "AS" or not SERVICE.fullmatch(fields[3])))):
                raise Hold("unsupported Dockerfile FROM")
            if operand != "scratch" and operand.lower() not in stages:
                if not IMAGE.fullmatch(operand):
                    raise Hold("Dockerfile bases must be pinned by digest")
                bases.append(operand)
            if len(fields) == 4:
                if fields[3] in stages:
                    raise Hold("duplicate Dockerfile stage")
                stages.add(fields[3])
        elif op == "COPY" and operand.startswith("--from="):
            if operand[7:] not in stages or len(fields) < 4 or fields[2].startswith("--"):
                raise Hold("COPY may use only a previously declared local build stage")
        elif (op not in {"ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "HEALTHCHECK", "LABEL",
                         "RUN", "SHELL", "STOPSIGNAL", "USER", "VOLUME", "WORKDIR"}
              or (op in {"COPY", "RUN"} and operand.startswith("--"))):
            raise Hold("unsupported offline Dockerfile instruction")
    if not seen_from:
        raise Hold("missing Dockerfile FROM")
    return tuple(dict.fromkeys(bases))


def prepare_builds(root, model, manifest, data, project, scratch):
    if not any("build" in service for service in model["services"].values()):
        return {}
    head = text(git(root, "rev-parse", "HEAD"))
    tree = tracked(root, head)
    if git(root, "status", "--porcelain=v1", "--untracked-files=no"):
        raise Hold("commit tracked edits before building a disposable image")
    if get_blob(root, tree, manifest) != data:
        raise Hold("runtime manifest must match its committed build inputs")
    plans = {}
    for name, service in model["services"].items():
        if "build" not in service:
            continue
        context, dockerfile, paths = build_inputs(service.pop("build"), manifest, tree)
        prefix = "" if context == "." else context + "/"
        destination = scratch / "build" / name
        inventory = []
        total = 0
        for path in paths:
            rel = path.removeprefix(prefix)
            if any(p.lower() in {".env", ".netrc", ".npmrc", ".pypirc", ".ssh", ".docker"}
                   for p in Path(rel).parts):
                raise Hold("credential-like files are not allowed in offline build contexts")
            blob = get_blob(root, tree, path)
            total += len(blob)
            if total > 32 * 1024**2:
                raise Hold("offline build context exceeds size limit")
            target = destination / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blob)
            mode = tree[path][0]
            target.chmod(int(mode[-3:], 8))
            os.utime(target, (0, 0))
            inventory.append([rel, mode, sha256(blob)])
        for parent, _, _ in os.walk(destination, topdown=False):
            os.chmod(parent, 0o755)
            os.utime(parent, (0, 0))
        bases = dockerfile_bases((destination / dockerfile).read_bytes())
        tag = f"{project}-{name}:local"
        service["image"] = tag
        plans[tag] = (destination, dockerfile, bases, sha256(json.dumps(inventory).encode()))
    return plans


def _add_compose_depends_on(service, dependency):
    deps = service.get("depends_on")
    if deps is None:
        service["depends_on"] = [dependency]
    elif isinstance(deps, list):
        if dependency not in deps:
            service["depends_on"] = [*deps, dependency]
    elif isinstance(deps, dict):
        if dependency not in deps:
            service["depends_on"] = dict(deps) | {dependency: {"condition": "service_started"}}


def _prepare_compose_otel(model, project, scratch, otel_store):
    """Inject an isolated per-worktree FROM-scratch otelcol sidecar into a Compose model."""
    if "northlift-otelcol" in model["services"]:
        raise Hold("service name 'northlift-otelcol' is reserved for Northlift observability")
    binary = Path(ensure_otelcol_binary())
    spool_dir = scratch / "otel-spool"
    spool_dir.mkdir(mode=0o700, exist_ok=True)
    ctx_dir = scratch / "otelcol-build"
    ctx_dir.mkdir(mode=0o700, exist_ok=True)
    shutil.copyfile(binary, ctx_dir / "otelcol")
    (ctx_dir / "otelcol").chmod(0o755)
    (ctx_dir / "collector-config.yaml").write_text(compose_collector_config(otel_store), encoding="utf-8")
    (ctx_dir / "Dockerfile").write_text(
        "FROM scratch\n"
        "COPY otelcol /otelcol\n"
        "COPY collector-config.yaml /etc/otelcol/config.yaml\n"
        'ENTRYPOINT ["/otelcol", "--config", "file:/etc/otelcol/config.yaml"]\n',
        encoding="utf-8",
    )
    http_ep = "http://northlift-otelcol:4318"
    grpc_ep = "http://northlift-otelcol:4317"
    for svc_name, svc in model["services"].items():
        svc_env = dict(svc.get("environment") or {})
        effective_svc = str(svc_env.get("OTEL_SERVICE_NAME") or svc_name)
        injected = otel_store.resource_env(http_ep, grpc_ep, service_name=effective_svc)
        svc_env.update(injected)
        svc["environment"] = svc_env
        _add_compose_depends_on(svc, "northlift-otelcol")
    tag = f"{project}-northlift-otelcol:local"
    model["services"]["northlift-otelcol"] = {
        "image": tag,
        "volumes": [f"{spool_dir}:/spool"],
        "ports": [
            {"target": 4318, "published": "0", "host_ip": "127.0.0.1"},
            {"target": 4317, "published": "0", "host_ip": "127.0.0.1"},
        ],
        "logging": {"driver": "local", "options": {"max-size": "1m", "max-file": "2"}},
    }
    plan = (ctx_dir, "Dockerfile", (), sha256((ctx_dir / "collector-config.yaml").read_bytes()))
    return tag, plan, spool_dir / "telemetry.jsonl"


def _compose_probe_otel_env(compose_fn, otel_store):
    code_h, addr_h = compose_fn("port", "northlift-otelcol", "4318")
    code_g, addr_g = compose_fn("port", "northlift-otelcol", "4317")
    port_re = r"127\.0\.0\.1:[1-9][0-9]{0,4}"
    if code_h or not re.fullmatch(port_re, addr_h.strip()) or code_g or not re.fullmatch(port_re, addr_g.strip()):
        raise Hold("Compose did not report allocated loopback ports for northlift-otelcol")
    return otel_store.resource_env("http://" + addr_h.strip(), "http://" + addr_g.strip())


def compose_service(action, root, config, scratch, env, events=None, otel_store=None):
    if not config and action == "setup":
        return 0  # Integrated CI-only consumer; runtime is a separate, reviewed opt-in.
    if (not object_keys(config, "manifest service port probe")
            or not isinstance(config["service"], str)
            or not SERVICE.fullmatch(config["service"])
            or type(config["port"]) is not int or not 1 <= config["port"] <= 65535):
        raise Hold("choose a development manifest, service, port and functional probe in runtime")
    manifest = regular(root, config["manifest"])
    with manifest.open("rb") as stream:
        data = stream.read(64 * 1024 + 1)
    if len(data) > 64 * 1024:
        raise Hold("runtime manifest too large")
    model = parse("yaml", data)
    validate_model(model, config["service"], config["port"])
    probe = regular(root, config["probe"])
    binary = runner_tool("docker-compose")
    if sha256(Path(binary).read_bytes()) != TOOLS["compose"]["binary_sha256"]:
        raise Hold("Compose checksum mismatch")
    project = "northlift-" + secrets.token_hex(8)
    plans = prepare_builds(root, model, config["manifest"], data, project, scratch)
    otel_spool = None
    if otel_store is not None and action != "setup":
        col_tag, col_plan, otel_spool = _prepare_compose_otel(model, project, scratch, otel_store)
        plans[col_tag] = col_plan
    if events or otel_store is not None:
        # Bound on-engine log retention as well as the exported event snapshot.
        for service in model["services"].values():
            service["logging"] = {"driver": "local", "options": {"max-size": "1m", "max-file": "2"}}
    spec = scratch / "compose.json"
    # Freeze reviewed inputs, disable implicit env files and disallow ambient values.
    spec.write_text(json.dumps(model))
    prefix = [binary, "--ansi", "never", "--env-file", "/dev/null", "--project-name", project,
              "--project-directory", str(scratch), "-f", str(spec)]
    clean = env | {"DOCKER_CONFIG": str(scratch / "docker"),
                   "DOCKER_HOST": "unix://" + str(scratch / "no-engine.sock")}

    def compose(*args, timeout=90, capture=True, observe=None):
        return run(prefix + list(args), scratch, clean, timeout, capture=capture, events=observe)

    if compose("config", "--quiet")[0]:
        raise Hold("invalid disposable Compose model")
    if action == "setup":
        return 0  # Rendering needs no engine. A trusted operator preloads public images.
    socket = private_socket(root)
    clean["DOCKER_HOST"] = "unix://" + str(socket)
    docker = shutil.which("docker")
    if not docker:
        raise Hold("Docker client unavailable")
    code, options = run([docker, "info", "--format", "{{json .SecurityOptions}}"],
                        scratch, clean, 10, capture=True)
    if code or "name=rootless" not in (json.loads(options) or []):
        raise Hold("rootless development engine unavailable")

    def engine(*args, timeout=20):
        return run([docker, *args], scratch, clean | {"DOCKER_BUILDKIT": "0"}, timeout, capture=True)

    print(f"Compose project: {project}", flush=True)
    passed = False
    attempted = []
    starting = False
    tailer = SpoolTailer(otel_spool, otel_store).start() if otel_spool is not None else None
    try:
        for tag, (context, recipe, bases, digest) in plans.items():
            base_ids = []
            for base in bases:
                # Docker may omit the key entirely, rather than return a null value.
                code, metadata = engine("image", "inspect", "--format", '{{.Id}} {{json (index .Config "OnBuild")}}', base)
                if code:
                    raise Hold("preload all Dockerfile base digests on the private engine")
                ident, _, triggers = metadata.strip().partition(" ")
                if not IMAGE_ID.fullmatch(ident) or json.loads(triggers):
                    raise Hold("offline build requires a known base image without ONBUILD triggers")
                base_ids.append(f"{base}={ident}")
            attempted.append(tag)
            iid = context.parent / (tag.removesuffix(":local") + ".iid")
            code, output = engine("image", "build", "--network=none", "--pull=false", "--no-cache",
                                  "--force-rm", "--iidfile", str(iid), "--tag", tag, "--file", str(context / recipe),
                                  str(context), timeout=300)
            if code:
                if not events:
                    print(output, file=sys.stderr, end="")
                raise Hold("offline build failed; check local base images and vendored dependencies")
            image = iid.read_text().strip()
            code, seen = engine("image", "inspect", "--format", "{{.Id}}", tag)
            if code or not IMAGE_ID.fullmatch(image) or seen.strip() != image:
                raise Hold("built image identity was not verified")
            print(f"Compose build: {tag} image={image} context_sha256={digest} bases={','.join(base_ids)}", flush=True)
        starting = True
        code, output = compose("up", "--wait", "--wait-timeout", "60", "--no-build", "--pull", "never")
        if code:
            if events:
                events.add("compose-startup-failed")
            else:
                print(output, file=sys.stderr, end="")
            raise Hold("Compose startup failed; check health and pinned images")
        code, address = compose("port", config["service"], str(config["port"]))
        if code or not re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}", address.strip()):
            raise Hold("Compose did not report an allocated loopback port")
        url = "http://" + address.strip()
        print(f"Compose ready at {url}", flush=True)
        if events:
            events.add("ready", port=int(address.strip().split(":")[1]))
            events.flush(force=True)
        if action == "verify":
            probe_env = env | {"NORTHLIFT_URL": url}
            if otel_store is not None:
                probe_env |= _compose_probe_otel_env(compose, otel_store)
            code, output = run([sys.executable, "-I", str(probe)], root,
                               probe_env, 60, capture=True, events=events)
            if code and events:
                events.add("probe-failed")
                print("Northlift workspace: required runtime probe failed", file=sys.stderr)
            print(output, end="")
        elif events:
            code, _ = compose("logs", "--follow", "--no-color", "--no-log-prefix", "--tail", "40",
                              config["service"], timeout=None, observe=events)
        else:
            code, _ = compose("logs", "--follow", "--no-color", "--tail", "40",
                              timeout=None, capture=False)
        passed = code == 0
        return code
    finally:
        try:
            if starting and not passed and action == "verify" and not events:
                _, logs = compose("logs", "--no-color", "--tail", "40", timeout=10)
                print(logs, file=sys.stderr, end="")
        finally:
            try:
                if starting:
                    code, output = compose("down", "--volumes", "--timeout", "6", timeout=25)
                    if code:
                        if not events:
                            print(output, file=sys.stderr, end="")
                        raise OSError("Compose down returned nonzero")
                if tailer is not None:
                    tailer.stop()
                for tag in attempted:
                    code, tags = engine("image", "ls", "--filter", f"reference={tag}",
                                        "--format", "{{.Repository}}:{{.Tag}}")
                    if code or (tag in tags.splitlines() and engine("image", "rm", "--no-prune", tag)[0]):
                        raise OSError("scoped image cleanup returned nonzero")
            except (OSError, subprocess.TimeoutExpired) as exc:
                if tailer is not None:
                    tailer.stop()
                raise Hold(f"cleanup unverified for {project}; inspect only that private project") from exc


def launch(action, root, config, events=None, extra_env=None, otel_store=None):
    with TemporaryDirectory(prefix="northlift-runtime-") as directory:
        scratch = Path(directory)
        env = fixture_env(scratch)
        if extra_env:
            env.update(extra_env)
        runtime = config.get("runtime", {})
        if config["profile"] == "source":
            if runtime and (root / "package.json").is_file() and not (root / "package.json").is_symlink():
                return node_app(action, root, runtime, env, events)
            if action == "setup":
                return 0
            raise Hold("no app runtime for this profile; use northlift-check")
        if config["profile"] == "python-app":
            return python_app(action, root, runtime, env, events)
        return compose_service(action, root, runtime, scratch, env, events, otel_store=otel_store)


def dispatch(action, root):
    try:
        config = consumer_config(root)
        if sys.version.split()[0] != TOOLS["python"]:
            raise Hold(f"Python {TOOLS['python']} required")
        otel_opts = otel_settings(config)
        if action == "setup":
            bootstrap = Path(__file__).with_name("bootstrap.py")
            cmd = [sys.executable, "-E", "-s", str(bootstrap), "--profile", config["profile"], "--required-only"]
            if otel_opts:
                cmd.append("--with-otel")
            if run(cmd, root, os.environ.copy(), 240)[0]:
                raise Hold("pinned workspace prerequisites could not be provisioned")
            return launch(action, root, config)
        if otel_opts:
            directory, identity = location(root)
            path, lock = otel_paths(directory, action)
            with locked(lock):
                store = OtelStore(identity, path, action, otel_opts)
                code = 1
                try:
                    if config["profile"] == "compose-service":
                        code = launch(action, root, config, otel_store=store)
                    else:
                        with otel_session(store) as otel_env:
                            code = launch(action, root, config, extra_env=otel_env)
                except Interrupted as exc:
                    code = 128 + exc.args[0]
                    raise
                finally:
                    store.finish(code)
                return code
        opts = settings(config)
        if not opts:
            return launch(action, root, config)
        directory, identity = location(root)
        path, lock = paths(directory, action)
        with locked(lock):
            evidence = Evidence(identity, path, action, opts)
            code = 1
            try:
                code = launch(action, root, config, evidence)
            except Interrupted as exc:
                code = 128 + exc.args[0]
                raise
            finally:
                evidence.finish(code)
            return code
    except Interrupted as exc:
        return 128 + exc.args[0]
    except Rejected:
        print("Northlift workspace: runtime manifest could not be parsed", file=sys.stderr)
    except Hold as exc:
        print(f"Northlift workspace: {exc}", file=sys.stderr)
    except subprocess.TimeoutExpired:
        print("Northlift workspace: operation timed out", file=sys.stderr)
    except BlockingIOError:
        print("Northlift workspace: this worktree already has an active observation for this action", file=sys.stderr)
    except (OSError, TypeError, ValueError, KeyError):
        print("Northlift workspace: invalid input or unavailable prerequisite", file=sys.stderr)
    return 1


def verify_with_log(root, base, quality_output, *, runtime_only=False):
    # One bounded local log per worktree survives the disposal of a Paseo terminal.
    gitdir = Path(text(git(root, "rev-parse", "--absolute-git-dir")))
    with locked(gitdir / "northlift-verify.lock"):
        return write_verify_log(root, gitdir, base, quality_output or gitdir / "northlift-quality.json", runtime_only)


def write_verify_log(root, gitdir, base, quality_output, runtime_only):
    revision = text(git(root, "rev-parse", "HEAD"))
    log = gitdir / "northlift-verify.log"
    log.unlink(missing_ok=True)
    with StringIO() as output, redirect_stdout(output), redirect_stderr(output):
        code = dispatch("verify", root) if runtime_only else check_changes(root, base, quality_output)
        tail = output.getvalue().encode(errors="replace")[-16384:]
    with NamedTemporaryFile(dir=gitdir, prefix="northlift-verify-", delete=False) as receipt:
        path = Path(receipt.name)
        try:
            receipt.write(f"Northlift local verify: {revision}, exit {code}\n".encode() + tail)
            receipt.flush()
            path.replace(log)
        finally:
            path.unlink(missing_ok=True)
    print(tail.decode(errors="replace"), end="")
    return code


def check_changes(root, base, quality_output):
    from pipeline import unverified
    from replay import launch

    try:
        consumer_config(root)
        # Never fetch or infer a new base on failure. Local refs are not merge authority.
        try:
            base = text(git(root, "rev-parse", "--verify", "--end-of-options", base + "^{commit}"))
        except Hold as exc:
            raise Hold("trusted comparison base unavailable; pass --base or set NORTHLIFT_VERIFY_BASE") from exc
        head = text(git(root, "rev-parse", "HEAD"))
        if git(root, "status", "--porcelain=v1", "--untracked-files=no"):
            raise Hold("commit the changes before isolated verification")
        baseline = quality_output if quality_output and quality_output.is_file() else None
        return launch(argparse.Namespace(root=root, base=base, head=head, forgejo=False,
                                         expect_profile=None, quality_output=quality_output, quality_baseline=baseline))
    except (Hold, OSError, ValueError, subprocess.SubprocessError) as exc:
        return unverified(exc if isinstance(exc, Hold) else "isolated verification could not start", quality_output)


def main():
    if sys.platform != "linux":
        print("Northlift workspaces require Linux", file=sys.stderr)
        return 1
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("setup", "run"):
        commands.add_parser(action)
    for action in ("verify", "check"):
        entry = commands.add_parser(action, help="Run exact-commit verification and advisory feedback offline")
        entry.add_argument("--base", default=os.environ.get("NORTHLIFT_VERIFY_BASE") or "refs/remotes/origin/main")
        entry.add_argument("--quality-output", type=Path)
    commands.add_parser("verify-runtime", help="Run the existing trusted runtime tests or Compose probe")
    obs = commands.add_parser("observe", help="Read only the bounded local diagnostic snapshot")
    obs.add_argument("kind", choices=("logs", "metrics", "traces"))
    obs.add_argument("--source", choices=(*ACTIONS, "verify-runtime"), default="run")
    obs.add_argument("--seconds", type=int, default=300)
    obs.add_argument("--limit", type=int, default=20)
    obs.add_argument("--service", help="Filter OTel telemetry by component/service name")
    obs.add_argument("--trace-id", help="Filter OTel logs or traces by exact trace ID")
    obs.add_argument("--severity", choices=("TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"),
                     help="Minimum log severity for OTel logs")
    obs.add_argument("--metric", help="Filter OTel metrics by exact metric name")
    obs.add_argument("--min-duration-ms", type=float, help="Minimum trace duration in milliseconds")
    obs.add_argument("--errors-only", action="store_true", help="Return only error traces")
    args = parser.parse_args()
    if args.action == "check":
        return check_changes(Path.cwd(), args.base, args.quality_output)
    if args.action == "observe":
        if not (1 <= args.seconds <= 3600 and 1 <= args.limit <= 40):
            obs.error("use 1–3600 seconds and 1–40 records")
        source_action = "verify" if args.source == "verify-runtime" else args.source
        try:
            root = Path.cwd()
            cfg = consumer_config(root)
            if otel_settings(cfg):
                evidence = query_otel(
                    root, cfg, args.kind, source_action, args.seconds, args.limit,
                    service=args.service, trace_id=args.trace_id, severity=args.severity,
                    metric=args.metric, min_duration_ms=args.min_duration_ms,
                    errors_only=args.errors_only,
                )
            else:
                evidence = query(root, cfg, args.kind, source_action, args.seconds, args.limit)
        except (Hold, OSError, ValueError, KeyError, TypeError, RecursionError):
            evidence = {"status": "unverified", "reason": "invalid inputs or observation unavailable"}
        print(json.dumps(evidence, sort_keys=True))
        return 0 if evidence["status"] == "observed" else 1
    for sig in STOP_SIGNALS:
        signal.signal(sig, interrupted)
    if args.action in {"verify", "verify-runtime"}:
        runtime = args.action == "verify-runtime"
        try:
            return verify_with_log(Path.cwd(), getattr(args, "base", None), getattr(args, "quality_output", None),
                                   runtime_only=runtime)
        except (Hold, OSError, Interrupted):
            print("Northlift workspace: verification log unavailable", file=sys.stderr)
            return 1
    return dispatch(args.action, Path.cwd())


if __name__ == "__main__":
    sys.exit(main())
