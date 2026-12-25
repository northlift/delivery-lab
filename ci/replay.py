"""Launch the local external CI profile in an offline Linux sandbox."""
import io
import os
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

from common import CONSUMER, SHA, SOURCE, TOOLS, Hold, call, git, read_json, source_revision, text
from replay_cache import require as require_replay_cache


def system_tool(name):
    if path := shutil.which(name, path=os.defpath):
        return path
    raise Hold(f"{name} required for isolated replay")


def git_env(home):
    # No host or global Git config, and never fetch objects on demand.
    return {"HOME": str(home), "PATH": os.defpath, "LC_ALL": "C.UTF-8",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""}


def snapshot(root, head, scratch):
    home = scratch / "empty"
    home.mkdir()
    git = [system_tool("git"), "--no-replace-objects"]
    env = git_env(home)
    result = call([*git, "rev-parse", "--show-toplevel"], cwd=root, env=env)
    if result.returncode or Path(text(result.stdout)).resolve() != root:
        raise Hold("use the root of a local Git worktree")
    # An object pack contains only HEAD's reachable history. Do not run a
    # checkout on the host or copy the consumer's config, hooks or untracked data.
    pack = scratch / "candidate.pack"
    with pack.open("wb") as stream:
        result = subprocess.run([*git, "pack-objects", "--stdout", "--revs"], cwd=root, env=env,
                                input=(head + "\n").encode(), stdout=stream,
                                stderr=subprocess.DEVNULL, timeout=120)
    if result.returncode:
        raise Hold("exact candidate history unavailable")
    rev = source_revision()
    archive = call([*git, "archive", rev, "ci"], cwd=SOURCE, env=env)
    if archive.returncode:
        raise Hold("trusted Northlift source unavailable")
    with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as stream:
        template = scratch / "template"
        stream.extractall(template, filter="data")
    (template / "ci/policy/node_modules").mkdir(exist_ok=True)
    return rev, pack, template


def launch(args):
    if (sys.platform != "linux" or os.getuid() == 0 or args.forgejo
            or sys.version.split()[0] != TOOLS["python"]
            or not all(SHA.fullmatch(x) for x in (args.base, args.head))):
        raise Hold("external replay requires an unprivileged Linux host, pinned Python and exact Git commits")
    bwrap = system_tool("bwrap")
    checkout = args.root.resolve()
    template_check = checkout == SOURCE and args.expect_profile == "template"
    if not template_check and (SOURCE.is_relative_to(checkout) or checkout.is_relative_to(SOURCE)):
        raise Hold("use a separate consumer repository or explicitly verify the trusted template")
    with TemporaryDirectory(prefix="northlift-replay-", dir="/tmp") as directory:
        scratch = Path(directory)
        rev, pack, template = snapshot(checkout, args.head, scratch)
        if template_check and args.head != rev:
            raise Hold("template replay requires current clean trusted source")
        mutation = getattr(args, "mutation", None)
        output = getattr(args, "quality_output", None)
        baseline = getattr(args, "quality_baseline", None)
        reports = scratch / "reports"
        reports.mkdir(mode=0o700)
        command = [bwrap, "--unshare-all", "--unshare-user", "--disable-userns", "--new-session",
                   "--die-with-parent", "--clearenv", "--proc", "/proc", "--dev", "/dev",
                   "--tmpfs", "/tmp", "--tmpfs", "/home/replay", "--tmpfs", "/work",
                   "--ro-bind", "/usr", "/usr", "--ro-bind-try", "/bin", "/bin",
                   "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
                   "--ro-bind", str(pack), "/candidate.pack",
                   "--ro-bind", str(template), "/template",
                   "--ro-bind", str(SOURCE / "ci/policy/node_modules"), "/template/ci/policy/node_modules"]
        python = Path(sys.executable).resolve()
        prefix = Path(sys.base_prefix).resolve()
        if not python.is_relative_to(prefix) or Path.home().resolve().is_relative_to(prefix):
            raise Hold("use an installed Python toolchain, not a home or filesystem root")
        if not python.is_relative_to(Path("/usr")):
            # Mount a dedicated interpreter installation, not the caller's home.
            if not (prefix / "lib/python3.12/os.py").is_file():
                raise Hold("expected a dedicated Python 3.12 installation")
            command += ["--ro-bind", str(prefix), "/python"]
            python = Path("/python") / python.relative_to(prefix)
        tools = Path(os.environ.get("NORTHLIFT_TOOLS", Path.home() / ".cache/northlift-ci/tools"))
        if not tools.is_absolute():
            raise Hold("NORTHLIFT_TOOLS must be absolute")
        for name in ("gitleaks", "vale", "uv", "docker-compose", "squawk", "ffmpeg", "ffprobe"):
            tool = tools / name
            if tool.is_file() and os.access(tool, os.X_OK):
                command += ["--ro-bind", str(tool.resolve()), f"/tools/{name}"]
        from quality import ERRORS, REPORT_BYTES, node_tools, python_tools, write_report

        for tool in (python_tools(tools), node_tools(tools)):
            if tool.is_dir() and tool.resolve().parent == tools.resolve():
                command += ["--ro-bind", str(tool.resolve()), "/tools/" + tool.name]
        if mutation:
            packages = SOURCE / "tools/mutation/.venv/lib/python3.12/site-packages"
            if packages.is_symlink() or not (packages / "mutmut/__main__.py").is_file():
                raise Hold("provision the trusted locked mutation tool environment before replay")
            command += ["--ro-bind", str(packages), "/mutation-tools"]
        if output:
            command += ["--bind", str(reports), "/quality-output"]
        if baseline:
            try:
                write_report(scratch / "baseline.json", read_json(baseline, REPORT_BYTES))
            except ERRORS:
                write_report(scratch / "baseline.json", {})
            command += ["--ro-bind", str(scratch / "baseline.json"), "/quality-baseline.json"]
        if not template_check:
            config = json.loads(git(checkout, "show", f"{args.head}:{CONSUMER}"))
            if isinstance(config, dict) and config.get("profile") == "python-app":
                command += ["--ro-bind", str(require_replay_cache(checkout, head=args.head)), "/uv-input"]
        env = git_env("/home/replay") | {"NORTHLIFT_TOOLS": "/tools", "UV_CACHE_DIR": "/work/cache",
                                        "UV_OFFLINE": "1", "UV_PYTHON_DOWNLOADS": "never",
                                        "PATH": "/tools:/usr/bin:/bin"}
        if template_check:
            # The template's contracts clone synthetic local repositories.
            # The sandbox still has no host repository or network access.
            env["GIT_ALLOW_PROTOCOL"] = "file"
        for key, value in env.items():
            command += ["--setenv", key, value]
        command += ["--remount-ro", "/", "--chdir", "/work", "--", str(python), "-I", "-B", "-c",
                    "import sys; sys.path.insert(0, '/template/ci'); from replay import inside; inside()",
                    "" if template_check else rev, args.base, args.head, args.expect_profile or "",
                    "1" if output else "", "1" if baseline else "", "1" if getattr(args, "quality_full", False) else "",
                    mutation or "", getattr(args, "test_path", None) or ""]
        result = subprocess.run(command, cwd=scratch, timeout=900, env=git_env(scratch / "empty"),
                                stdin=subprocess.DEVNULL, capture_output=True)
        if result.returncode not in (0, 1) or not result.stdout:
            raise Hold("sandbox or isolated checkout unavailable; no unsandboxed fallback")
        if output:
            try:
                candidate_report = reports / "result.json"
                if candidate_report.is_symlink() or not candidate_report.is_file():
                    raise Hold("sidecar missing")
                report = read_json(candidate_report, REPORT_BYTES)
            except ERRORS:
                report = {"schema": 1, "status": "unverified", "reason": "isolated quality output unavailable"}
            try:
                write_report(output, report)
            except ERRORS:
                print("Northlift quality: output unavailable", file=sys.stderr)
        sys.stdout.write(result.stdout.decode(errors="replace"))
        if result.stderr:
            sys.stderr.write(result.stderr.decode(errors="replace"))
        return result.returncode


def inside():
    """Internal entry, reached only by the launcher after entering Bubblewrap."""
    import argparse

    from pipeline import check, unverified

    source, base, head, profile, output, baseline, full, mutation, test_path = sys.argv[1:]
    root = Path("/work/checkout")
    try:
        root.mkdir()
        cli = ["git", "--no-replace-objects", "-C", str(root), "-c", "core.hooksPath=/dev/null"]
        subprocess.run([*cli, "init", "-q", "--template="], check=True, capture_output=True)
        with Path("/candidate.pack").open("rb") as stream:
            subprocess.run([*cli, "index-pack", "--stdin"], stdin=stream, check=True, capture_output=True)
        subprocess.run([*cli, "checkout", "--quiet", "--detach", head], check=True, capture_output=True)
        if not source:
            # Execute the contracts against the tested template and the same
            # read-only dependency store as the verifier, not the host tree.
            (root / "ci/policy/node_modules").symlink_to("/template/ci/policy/node_modules")
        if Path("/uv-input").is_dir():
            # uv writes locks and metadata. Copy instead of sharing writable cache state.
            subprocess.run(["cp", "-a", "--reflink=auto", "/uv-input", "/work/cache"],
                           check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        sys.exit(unverified("isolated checkout or cache could not be prepared"))
    if mutation:
        from quality_mutation import run
        sys.exit(run(root, base, head, source, mutation, test_path))
    sys.exit(check(argparse.Namespace(root=root, base=base, head=head, forgejo=False,
                                      expect_profile=profile or None,
                                      quality_output=Path("/quality-output/result.json") if output else None,
                                      quality_baseline=Path("/quality-baseline.json") if baseline else None,
                                      quality_full=bool(full)), source=source or None, isolated=True))
