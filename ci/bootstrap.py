#!/usr/bin/env python3
"""Provision pinned amd64 Linux tools, using only public dependency endpoints."""
import argparse
import fcntl
import io
import os
import platform
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path
from urllib.request import urlopen

from common import (
    CONSUMER_PROFILES,
    POLICY,
    TOOLS,
    Hold,
    call,
    git,
    project_requires_ffmpeg,
    regular,
    sha256,
    text,
    tracked,
)


def retrieve(url, digest):
    with urlopen(url, timeout=30) as response:
        binary = response.read(128 * 1024**2)
    if sha256(binary) != digest:
        raise Hold("download checksum mismatch")
    return binary


def unpack(data, member):
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        stream = archive.extractfile(member)
        if stream is None:
            raise Hold("missing archive member")
        return stream.read()


def binary(destination, name, data, digest=None):
    if digest and sha256(data) != digest:
        raise Hold("binary checksum mismatch")
    with tempfile.NamedTemporaryFile(dir=destination, delete=False) as stream:
        stream.write(data)
        tmp = Path(stream.name)
    try:
        tmp.chmod(0o755)
        tmp.replace(destination / name)
    finally:
        tmp.unlink(missing_ok=True)


def download(name, destination):
    pin = TOOLS[name]
    version = pin["version"]
    if name == "gitleaks":
        data = retrieve(f"https://github.com/gitleaks/gitleaks/releases/download/v{version}/"
                        f"gitleaks_{version}_linux_x64.tar.gz", pin["archive_sha256"])
        binary(destination, name, unpack(data, name), pin["binary_sha256"])
    elif name == "vale":
        data = retrieve(f"https://github.com/errata-ai/vale/releases/download/v{version}/"
                        f"vale_{version}_Linux_64-bit.tar.gz", pin["archive_sha256"])
        binary(destination, name, unpack(data, name), pin["binary_sha256"])
    elif name == "otelcol":
        data = retrieve(
            f"https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/"
            f"v{version}/otelcol_{version}_linux_amd64.tar.gz",
            pin["archive_sha256"],
        )
        binary(destination, "otelcol", unpack(data, "otelcol"), pin["binary_sha256"])
    elif name == "squawk":
        data = retrieve(
            f"https://github.com/sbdchd/squawk/releases/download/v{version}/squawk-linux-musl-x64",
            pin["binary_sha256"],
        )
        binary(destination, "squawk", data, pin["binary_sha256"])
    else:
        data = retrieve(f"https://github.com/docker/compose/releases/download/v{version}/"
                        "docker-compose-linux-x86_64", pin["binary_sha256"])
        binary(destination, "docker-compose", data, pin["binary_sha256"])


def _valid_otelcol_binary(target, expected):
    return (target.is_file() and not target.is_symlink()
            and os.access(target, os.X_OK) and sha256(target.read_bytes()) == expected)


def ensure_otelcol(directory):
    """Idempotently provision and checksum-verify the pinned official otelcol binary."""
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise Hold("otelcol bootstrap supports Linux amd64 only")
    directory = Path(directory)
    if not directory.is_absolute():
        raise Hold("NORTHLIFT_TOOLS must be absolute")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = directory / "otelcol"
    expected = TOOLS["otelcol"]["binary_sha256"]
    if _valid_otelcol_binary(target, expected):
        return target
    fd = os.open(directory / ".otelcol.lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not _valid_otelcol_binary(target, expected):
            download("otelcol", directory)
    return target


def docs_lock_digest():
    return sha256((POLICY / "package.json").read_bytes() + (POLICY / "package-lock.json").read_bytes())


def docs_ready():
    modules = POLICY / "node_modules"
    stamp = modules / ".northlift-lock"
    lint = modules / ".bin/markdownlint-cli2"
    if modules.is_symlink() or stamp.is_symlink() or not (stamp.is_file() and lint.is_file()):
        return False
    if stamp.read_text() != docs_lock_digest():
        return False
    result = call(["node", "--input-type=module", "-e", """
        import { readFileSync } from 'node:fs';
        const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'));
        for (const name of ['markdown-it', 'yaml', 'markdownlint-cli2']) {
          const installed = JSON.parse(readFileSync(`node_modules/${name}/package.json`, 'utf8'));
          if (installed.version !== lock.packages[`node_modules/${name}`].version) process.exit(1);
          await import(name);
        }
        """], cwd=POLICY, timeout=15)
    return result.returncode == 0


def ensure_uv(directory):
    from pipeline import check_tool
    try:
        check_tool([str(directory / "uv"), "--version"], TOOLS["uv"])
        return
    except Hold:
        pass
    # Concurrent worktrees may provision the same version; publish only a complete binary.
    with tempfile.TemporaryDirectory(dir=directory, prefix=".northlift-uv-") as stage:
        proc = call([sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-input",
                     "--only-binary=:all:", "--target", stage, "uv==" + TOOLS["uv"]])
        if proc.returncode:
            raise Hold("uv installation failed")
        check_tool([str(Path(stage) / "bin/uv"), "--version"], TOOLS["uv"])
        binary(directory, "uv", (Path(stage) / "bin/uv").read_bytes())


def ensure_docs():
    # npm's download cache is reusable, not the writable installation in a worktree.
    # Serialize installers because npm ci removes the previous installation first.
    if (POLICY / "node_modules").is_symlink():
        raise Hold("docs dependencies must not be a symlink")
    fd = os.open(POLICY / ".bootstrap.lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if docs_ready():
            return
        stamp = POLICY / "node_modules/.northlift-lock"
        stamp.unlink(missing_ok=True)
        if call(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--prefer-offline"],
                cwd=POLICY).returncode:
            raise Hold("locked docs tools installation failed")
        binary(stamp.parent, stamp.name, docs_lock_digest().encode())
        if not docs_ready():
            stamp.unlink(missing_ok=True)
            raise Hold("locked docs tools installation incomplete")


def required_tools(tools, directory):
    for name in tools:
        if name == "uv":
            ensure_uv(directory)
            continue
        if name == "otelcol":
            ensure_otelcol(directory)
            continue
        key = "compose" if name == "docker-compose" else name
        existing = directory / name
        if not (existing.is_file() and os.access(existing, os.X_OK)
                and sha256(existing.read_bytes()) == TOOLS[key]["binary_sha256"]):
            download(key, directory)
    ensure_docs()


def install_template_worktree(root):
    """Populate only an isolated template worktree, without executing its files."""
    root = root.resolve()
    if Path(text(git(root, "rev-parse", "--show-toplevel"))).resolve() != root:
        raise Hold("expected the template worktree root")
    if (root / ".git").is_symlink() or not (root / ".git").is_file():
        raise Hold("expected a linked template worktree")
    policy = root / "ci/policy"
    if policy.resolve() != policy:
        raise Hold("template policy path must not use symlinks")
    for name in ("package.json", "package-lock.json"):
        if regular(root, f"ci/policy/{name}").read_bytes() != (POLICY / name).read_bytes():
            raise Hold("template worktree changes the trusted docs dependency lock")
    target = policy / "node_modules"
    if policy == POLICY or git(root, "ls-files", "--", "ci/policy/node_modules"):
        raise Hold("refusing to replace source or tracked dependencies")
    fd = os.open(policy / ".bootstrap.lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if target.is_symlink() or (target.exists() and not target.is_dir()):
            raise Hold("template worktree dependency directory must not use symlinks")
        with tempfile.TemporaryDirectory(dir=policy, prefix=".northlift-stage-") as temporary:
            stage = Path(temporary)
            shutil.copytree(POLICY / "node_modules", stage / "node_modules", symlinks=True)
            if target.is_dir():
                target.rename(stage / "previous")
            (stage / "node_modules").rename(target)


def quality_tools(profile, directory, offline):
    """Provision independently of required checks; missing optional tools stay visible."""
    from quality import ERRORS, js_projects, node_tools, python_tools

    def install(target, command, prepare=None):
        if target.is_dir():
            return
        with tempfile.TemporaryDirectory(dir=target.parent, prefix=".northlift-quality-") as tmp:
            stage = Path(tmp) / "tools"
            stage.mkdir(mode=0o700)
            if prepare:
                prepare(stage)
            if call(command(stage), cwd=stage, timeout=90).returncode:
                raise Hold("optional tool installation failed")
            try:
                stage.rename(target)
            except OSError:
                if not target.is_dir():
                    raise

    if profile in ("template", "python-app"):
        try:
            install(python_tools(directory), lambda stage: [
                sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-input",
                "--require-hashes", "--only-binary=:all:", "--no-deps", "--target", str(stage),
                "-r", str(POLICY / "quality-python.txt"), *(["--no-index"] if offline else [])])
        except ERRORS:
            print("Northlift quality: pinned Python wheels not provisioned", file=sys.stderr)
    try:
        # Only the trusted analyzer's lock is installed; never a candidate's scripts or packages.
        if not js_projects(tracked(Path.cwd(), "HEAD")):
            return

        def lock(stage):
            for name in ("package.json", "package-lock.json"):
                shutil.copyfile(POLICY / "quality-js" / name, stage / name)

        install(node_tools(directory), lambda _: ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund",
                                                  *(["--offline"] if offline else [])], lock)
    except ERRORS:
        print("Northlift quality: pinned Knip prerequisites not provisioned", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--doctor", action="store_true")
    parser.add_argument("--profile", choices=("template", *CONSUMER_PROFILES), default="template")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--quality-only", action="store_true", help="Provision optional sensors, not required tools")
    mode.add_argument("--required-only", action="store_true", help="Provision only required tools")
    parser.add_argument("--offline", action="store_true", help="With --quality-only, do not access registries")
    parser.add_argument("--template-worktree", type=Path, help="Install trusted docs dependencies in a linked worktree")
    parser.add_argument("--base", help="Exact base for verification-only provisioning")
    parser.add_argument("--head", help="Exact checked-out revision")
    parser.add_argument("--ffmpeg-output", action="store_true",
                        help="Also report exact Python-app FFmpeg provisioning policy")
    parser.add_argument("--with-otel", action="store_true",
                        help="Also provision or check the pinned official OpenTelemetry Collector binary")
    args = parser.parse_args()
    if bool(args.base) != bool(args.head) or (args.base and (args.doctor or args.quality_only or args.template_worktree)):
        parser.error("comparison provisioning requires --base and --head without doctor, quality-only or template-worktree")
    if args.ffmpeg_output and (not args.base or args.profile != "python-app"):
        parser.error("--ffmpeg-output requires a Python-app comparison")
    if args.template_worktree is not None and (args.profile != "template" or not args.required_only or args.doctor):
        parser.error("--template-worktree requires template --required-only")
    if args.offline and not args.quality_only:
        parser.error("--offline requires --quality-only")
    directory = Path(os.environ.get("NORTHLIFT_TOOLS", Path.home() / ".cache/northlift-ci/tools"))
    bins = ["git", "node", "npm"]
    tools = ["gitleaks", "vale"]
    if args.profile == "python-app":
        tools.append("uv")
    elif args.profile == "compose-service":
        tools.append("docker-compose")
    elif args.profile == "template":
        tools.extend(["docker-compose", "squawk", "uv"])
    if (not args.base and args.profile in ("python-app", "compose-service")
            and any(Path.cwd().glob("migrations/**/*.sql"))):
        tools.append("squawk")
    if args.with_otel and not args.base:
        tools.append("otelcol")
    if sys.version.split()[0] != TOOLS["python"] or any(shutil.which(name) is None for name in bins):
        print("Missing required Python patch or system tools", file=sys.stderr)
        return 1
    if args.doctor:
        from pipeline import check_tool
        try:
            for name in tools:
                key = "compose" if name == "docker-compose" else name
                pin = TOOLS[key]
                check_tool([str(directory / name), "--version"],
                           pin if isinstance(pin, str) else pin["version"])
            if not docs_ready():
                raise Hold("Markdown tools not installed")
        except Hold:
            print("One or more profile tools are missing or do not match the pins", file=sys.stderr)
            return 1
        print("Profile prerequisites present (not an isolation qualification)")
        return 0
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("Tool bootstrap currently supports Linux amd64 only", file=sys.stderr)
        return 1
    if not directory.is_absolute():
        print("NORTHLIFT_TOOLS must be absolute", file=sys.stderr)
        return 1
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if args.quality_only:
            quality_tools(args.profile, directory, args.offline)
            return 0
        if args.base:
            from pipeline import compare
            from verification import IRRELEVANT, selection

            root = Path.cwd()
            compare(root, args.base, args.head)
            # The pinned Markdown parser is itself a required documentation tool.
            required_tools(tools[:2], directory)
            plan = selection(root, args.base, args.head, args.profile)
            runtime = IRRELEVANT not in plan.values()
            if not runtime:
                print("runtime=false")
                if args.ffmpeg_output:
                    print("ffmpeg=false")
                return 0
            if "sql-migrations" in plan and plan["sql-migrations"] != IRRELEVANT and "squawk" not in tools:
                tools.append("squawk")
            required_tools(tools[2:], directory)
            ffmpeg = "false"
            if args.ffmpeg_output:
                try:
                    ffmpeg = ("true" if project_requires_ffmpeg(root, args.base, args.head)
                              else "false")
                except (Hold, ValueError, OSError, TypeError, KeyError):
                    # Let the objective verifier report an unverified policy while
                    # still running checks that do not depend on Python provisioning.
                    ffmpeg = "unverified"
        else:
            required_tools(tools, directory)
        if args.template_worktree is not None:
            install_template_worktree(args.template_worktree)
    except (OSError, ValueError, Hold, tarfile.TarError, KeyError) as exc:
        reason = str(exc) if isinstance(exc, Hold) else type(exc).__name__
        print(f"Tool bootstrap failed; checks remain unverified: {reason}", file=sys.stderr)
        return 1
    if not args.required_only:
        quality_tools(args.profile, directory, offline=False)
    if args.base:
        print("runtime=true")
        if args.ffmpeg_output:
            print(f"ffmpeg={ffmpeg}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
