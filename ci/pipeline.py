#!/usr/bin/env python3
"""Fail-closed local/candidate check. Native run metadata is verified separately."""
import argparse
import json
import os
import re
import shutil
import sys
from pathlib import Path
from time import monotonic

from common import (
    CONSUMER,
    SHA,
    TOOLS,
    Hold,
    Rejected,
    call,
    changed,
    consumer_config_for_checks,
    git,
    object_keys,
    policy_path,
    project_requires_ffmpeg,
    read_json,
    regular,
    sha256,
    text,
    tracked,
)
from verification import IRRELEVANT, NOT_APPLICABLE_REASONS, OPTIONAL, PROFILES, selection

QUALITY_LABELS = {
    "complete": ("applicable", "available"),
    "partial": ("applicable", "partial"),
    "unverified": ("applicable", "unavailable"),
    "disabled": ("disabled", "not-assessed"),
    "unsupported": ("not-applicable", "not-assessed"),
    "unchanged": ("not-applicable", "not-assessed"),
}


def label_quality_report(report):
    """Keep analyzer applicability and evidence availability separate from enforcement."""
    analyzers = report.get("analyzers")
    if not isinstance(analyzers, dict):
        return
    for entry in analyzers.values():
        if not isinstance(entry, dict) or entry.get("enforcement") != "advisory":
            continue
        labels = QUALITY_LABELS.get(entry.get("status"))
        if labels is not None:
            entry["applicability"], entry["availability"] = labels


def runner_tool(name):
    directory = Path(os.environ.get("NORTHLIFT_TOOLS", Path.home() / ".cache/northlift-ci/tools"))
    binary = directory.resolve() / name
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise Hold("pinned tool unavailable")
    return str(binary)


def check_tool(command, version):
    result = call(command)
    import re
    if result.returncode or not re.search(r"(?<![\d.])" + re.escape(version) + r"(?![\d.])",
                                          text(result.stdout)):
        raise Hold("tool version mismatch")


def _safe_test_id(label):
    match = re.search(r"\(([^()]*)\)\s*$", label)
    value = match.group(1) if match else label.strip()
    return value if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.:-]{0,159}", value) else None


def _unittest_separator(value):
    return len(value) >= 10 and set(value) == {"="}


def _unittest_frame(value):
    match = re.match(r'File "([^"]{1,1024})", line ([1-9][0-9]{0,7}), in ', value)
    if match is None:
        return None
    source = Path(match.group(1)).name
    if source in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", source):
        return None, None
    return source, int(match.group(2))


def _parse_unittest_line(value, current, failures, in_traceback):
    header = re.fullmatch(r"(FAIL|ERROR): (.{1,512})", value)
    if header is not None:
        if current is not None:
            failures.append(current)
        current = {"kind": "failure" if header.group(1) == "FAIL" else "error",
                   "test_id": _safe_test_id(header.group(2)), "exception": None,
                   "source": None, "line": None}
        return current, False
    if current is None:
        return current, False
    if value.startswith("Traceback (most recent call last):"):
        return current, True
    if not in_traceback:
        return current, False
    frame = _unittest_frame(value)
    if frame is not None:
        current["source"], current["line"] = frame
        return current, True
    exception = re.match(r"([A-Za-z_][A-Za-z0-9_.]{0,127}):", value)
    if exception is None:
        return current, True
    current["exception"] = exception.group(1)
    return current, False


def _unittest_failure_records(lines):
    failures, current, in_traceback, in_runner_output = [], None, False, False
    for line in lines:
        value = line.strip()
        if _unittest_separator(value):
            in_runner_output = True
            continue
        if in_runner_output:
            current, in_traceback = _parse_unittest_line(value, current, failures, in_traceback)
    if current is not None:
        failures.append(current)
    return failures


def unittest_failure_summary(stderr, returncode):
    raw = stderr if isinstance(stderr, bytes) else str(stderr or "").encode("utf-8", "replace")
    truncated_input = len(raw) > 65536
    lines = raw[-65536:].decode("utf-8", "replace").splitlines()
    failures = _unittest_failure_records(lines)
    failure_count = sum(item["kind"] == "failure" for item in failures)
    error_count = sum(item["kind"] == "error" for item in failures)
    return {"schema": 1, "check": "contracts", "exit_code": returncode,
            "status": "available" if failures else "unavailable",
            "failure_count": failure_count, "error_count": error_count,
            "tests": failures[:8], "truncated": truncated_input or len(failures) > 8}


def pytest_failures(output):
    # Never retain messages, parameter IDs, paths, locals or captured logs.
    import os
    import re
    names = []
    for line in output.decode("utf-8", "replace").splitlines():
        match = re.match(r"^(FAILED|ERROR) [^ ]+?\.py::(?:\w+::)*(test_[a-z0-9_]{1,80})(?=\[| |$)", line)
        if match:
            name = match[2]
            if (re.search(r"token|password|secret|ghp_|github_pat_|[a-z0-9]{24}", name)
                    or any(v and len(v) >= 4 and v.lower() in name for v in os.environ.values())):
                name = "[redacted]"
            names.append({"status": match[1], "test": name})
            if len(names) == 20:
                break
    return names


def run_required(args, root, *, offline=False, env=None, failure_summary=None):
    if offline:
        env = dict(env or os.environ, UV_OFFLINE="1")
    proc = call(args, cwd=root, timeout=600, env=env)
    if proc.returncode:
        if failure_summary == "pytest":
            error = Rejected("pytest failed")
            error.failures = pytest_failures(proc.stdout)
            raise error
        if failure_summary == "unittest":
            summary = unittest_failure_summary(proc.stderr, proc.returncode)
            print("Northlift unittest diagnostic (untrusted, bounded): " +
                  json.dumps(summary, sort_keys=True, separators=(",", ":")), file=sys.stderr)
        raise Rejected("required command failed")
    return proc.stdout


def forgejo_ffmpeg_path():
    value = os.environ.get("NORTHLIFT_FFMPEG")
    runner_temp = os.environ.get("RUNNER_TEMP")
    if not value or not runner_temp:
        raise Hold("checksum-verified FFmpeg was not provisioned")
    path, temp = Path(value), Path(runner_temp)
    if not path.is_absolute() or not temp.is_absolute() or path.is_symlink():
        raise Hold("FFmpeg is outside the verified media extraction")
    resolved, temporary = path.resolve(), temp.resolve()
    if not resolved.is_relative_to(temporary) or not resolved.parent.name.startswith("northlift-media."):
        raise Hold("FFmpeg is outside the verified media extraction")
    return path


def local_ffmpeg_path():
    value = shutil.which("ffmpeg")
    if not value:
        raise Hold("FFmpeg unavailable")
    return Path(value)


def verified_ffmpeg(*, forgejo):
    path = forgejo_ffmpeg_path() if forgejo else local_ffmpeg_path()
    if not path.is_file() or not os.access(path, os.X_OK):
        raise Hold("FFmpeg unavailable")
    if call([str(path), "-version"]).returncode:
        raise Hold("FFmpeg unavailable")
    return path


def check_one(name, root, rev, files, *, require_ffmpeg=False, replay=False, forgejo=False, coverage=None):
    base, head = rev
    if name == "fixture":
        return
    if name == "contracts":
        if coverage is not None:
            result = coverage.collect(run_required, [sys.executable], root, failure_summary="unittest")
        else:
            result = run_required([sys.executable, "-m", "unittest", "discover", "-s", "tests"], root,
                                  failure_summary="unittest")
        from bundle_contract import verify as verify_bundle_contract
        verify_bundle_contract(root, base, head)
        return result
    if name == "gitleaks":
        binary = runner_tool("gitleaks")
        if sha256(Path(binary).read_bytes()) != TOOLS["gitleaks"]["binary_sha256"]:
            raise Hold("scanner checksum mismatch")
        # Ignore candidate-supplied ignore files, config and inline allow markers.
        from tempfile import TemporaryDirectory
        with TemporaryDirectory(prefix="northlift-scan-") as directory:
            config = Path(directory) / "rules.toml"
            config.write_text('[extend]\nuseDefault = true\n')
            ignores = Path(directory) / ".gitleaksignore"
            ignores.touch()
            env = {k: v for k, v in os.environ.items() if not k.startswith("GITLEAKS_")}
            result = call([binary, "git", "--no-banner", "--redact=100", "--ignore-gitleaks-allow",
                           "--config", str(config), "--gitleaks-ignore-path", str(ignores),
                           "--exit-code", "23", "--log-opts=" + base + ".." + head, "."],
                          cwd=root, env=env)
        if result.returncode == 23:
            raise Rejected("synthetic or suspected secret found")
        if result.returncode:
            raise Hold("scanner unavailable")
        return
    if name == "docs":
        from delivery_checks import (
            DELIVERY_VERIFY_PATH,
            OPS_DIAGNOSTICS_PATH,
            check_delivery_contracts,
        )
        from doc_checks import docs
        docs(root, base, head, files, runner_tool)
        before_tree, after_tree = tracked(root, base), tracked(root, head)
        if {DELIVERY_VERIFY_PATH, OPS_DIAGNOSTICS_PATH} & (before_tree.keys() | after_tree.keys()):
            check_delivery_contracts(root, before_tree, after_tree)
        return
    if name == "compose":
        from compose_checks import compose
        compose(root, base, head, files, runner_tool)
        hook = "tests/ci/compose_contract.py"
        if hook in tracked(root, head):
            from tempfile import TemporaryDirectory
            with TemporaryDirectory(prefix="northlift-compose-check-") as home:
                env = {"HOME": home, "PATH": os.defpath, "LC_ALL": "C.UTF-8",
                       "DOCKER_CONFIG": home, "DOCKER_HOST": "unix:///dev/null",
                       "NORTHLIFT_TOOLS": str(Path(runner_tool("docker-compose")).parent)}
                run_required([sys.executable, "-I", str(regular(root, hook))], root, env=env)
        elif hook in tracked(root, base):
            raise Hold("project Compose contract removed")
        return
    if name == "sql-migrations":
        from sql_checks import sql_migrations
        sql_migrations(root, base, head, runner_tool)
        return

    if require_ffmpeg:
        verified_ffmpeg(forgejo=forgejo)
    regular(root, "uv.lock")
    uv = runner_tool("uv")
    check_tool([uv, "--version"], TOOLS["uv"])
    if name == "locked-python":
        sync = [uv, "sync", "--locked", "--python", sys.executable]
        if replay:
            if not Path("/uv-input").is_dir():
                raise Hold("offline replay needs a warmed cache")
            # Missing offline wheels are provisioning failures, not failing tests.
            try:
                run_required(sync + ["--offline", "--link-mode", "copy"], root)
            except Rejected as exc:
                raise Hold("offline locked setup did not complete") from exc
        else:
            run_required(sync, root)
    elif name == "offline-cli":
        hook = regular(root, "tests/ci/offline_cli.py")
        run_required([uv, "run", "--locked", "--no-sync", "python", str(hook)], root, offline=True)
    else:
        if name == "pytest" and coverage is not None:
            return coverage.collect(run_required, [uv, "run", "--locked", "--no-sync", "python"], root, failure_summary="pytest")
        args = {"pytest": ["python", "-m", "pytest", "-q"], "ruff": ["ruff", "check", "--no-fix", "."], "mypy": ["mypy"]}
        run_required([uv, "run", "--locked", "--no-sync", *args[name]], root, offline=True,
                     failure_summary="pytest" if name == "pytest" else None)


def compare(root, base, head):
    if not all(SHA.fullmatch(x) for x in (base, head)):
        raise Hold("exact Git revisions required")
    for rev in (base, head):
        if text(git(root, "cat-file", "-t", rev)) != "commit":
            raise Hold("revision must identify a commit")
    if text(git(root, "rev-parse", "HEAD")) != head:
        raise Hold("wrong checkout")
    git(root, "merge-base", "--is-ancestor", base, head)
    if git(root, "status", "--porcelain=v1", "--untracked-files=no"):
        raise Hold("tracked worktree must match HEAD")
    return text(git(root, "rev-parse", head + "^{tree}"))


def empty_result():
    return {"schema": 1, "run": None, "profile": None, "checks": {},
            "policy_changed": None, "outcome": "unverified"}


def unverified(reason, output=None):
    if output is not None:
        from quality import ERRORS, write_report
        try:
            write_report(output, {"schema": 1, "status": "unverified", "reason": "isolated analysis unavailable"})
        except ERRORS:
            print("Northlift quality: output unavailable", file=sys.stderr)
    print(f"Northlift replay: {reason}", file=sys.stderr)
    print(json.dumps(empty_result(), sort_keys=True))
    return 1


def valid_renovate(raw, repository):
    expected = Path(__file__).with_name("policy").joinpath("renovate.json").read_bytes()
    if raw == expected:
        return True
    # Any enrolled northlift/* consumer (never template or docker-stacks) may use the
    # canonical Tier 1 automerge policy; actual merge authority is still gated by
    # Forgejo branch protection merge_whitelist_usernames.
    if (not isinstance(repository, str) or not repository.startswith("northlift/")
            or repository.lower() in {"northlift/ci-cd-template", "northlift/docker-stacks"}):
        return False
    config = json.loads(expected)
    del config["vulnerabilityAlerts"]["automerge"]
    config["enabledManagers"] = ["pep621", "dockerfile", "github-actions"]
    config["lockFileMaintenance"]["automerge"] = True
    config["packageRules"][1]["automerge"] = True
    config["packageRules"][2]["automerge"] = True
    return raw == (json.dumps(config, indent=2) + "\n").encode()


def check(args, *, source=None, isolated=False):
    root = args.root.resolve()
    result = empty_result()
    quality = None
    ffmpeg_policy_valid = True
    try:
        if sys.version.split()[0] != TOOLS["python"]:
            raise Hold("Python patch version mismatch")
        tree = compare(root, args.base, args.head)
        if source is not None:
            if args.forgejo:
                raise Hold("external checkout mode is local only")
            config, ffmpeg_policy_valid = consumer_config_for_checks(root, source=source)
            policy = sha256(b"northlift-external-v1\0" + config["source"].encode())
            profile = {"schema": 1, "profile": config["profile"]}
        else:
            policy = sha256(git(root, "ls-tree", "-r", args.head, "ci", ".ci-bundle.json"))
            profile = read_json(regular(root, "ci/profile.json"), 4096)
        from report import identity
        result["run"] = identity(args.base, args.head, tree, policy, args.forgejo)
        files = changed(root, args.base, args.head)
        if source is not None and not git(root, "ls-tree", args.head, "--", CONSUMER):
            raise Hold("external pin must be tracked")
        result["policy_changed"] = any(map(policy_path, files))
        if (not object_keys(profile, "schema profile") or type(profile["schema"]) is not int
                or profile["schema"] != 1 or not isinstance(profile["profile"], str)
                or profile["profile"] not in PROFILES):
            raise Hold("invalid profile")
        if result["run"]["event"] != "local" and profile["profile"] == "fixture":
            raise Hold("fixture profile is offline only")
        if args.expect_profile is not None and profile["profile"] != args.expect_profile:
            raise Hold("unexpected consumer profile")
        result["profile"] = profile["profile"]
        selected = profile["profile"]
        from fitness import POLICIES, emit, required

        before, after = tracked(root, args.base), tracked(root, args.head)
        if "renovate.json" in before or "renovate.json" in after:
            repo = result["run"].get("repo")
            if not args.forgejo:
                repo = os.environ.get("GITHUB_REPOSITORY")
            if "renovate.json" not in after or not valid_renovate(git(root, "show", args.head + ":renovate.json"), repo):
                raise Rejected("unexpected Renovate policy")
        inputs = before.keys() | after.keys()
        optional = OPTIONAL.get(selected)
        supported = {POLICIES[optional]} if optional else set()
        unexpected = (set(POLICIES.values()) & inputs) - supported
        if unexpected:
            for policy in sorted(unexpected):
                emit("fitness", policy, "unverified", reason="fitness policy does not match the profile")
            raise Hold("fitness policy does not match the profile")
        plan = selection(root, args.base, args.head, selected, files=files, trees=(before, after))
        python_checks = {"locked-python", "pytest", "ruff", "mypy", "offline-cli"}
        requires_ffmpeg = None
        result.update(schema=2, selection=plan, seconds={})
        with quality_run(args, root, result, (before, after), isolated or args.forgejo) as coverage:
            pending = result["checks"] = {
                name: "not-applicable" if reason in NOT_APPLICABLE_REASONS else "unverified"
                for name, reason in plan.items()
            }
            for name in pending:
                if pending[name] == "not-applicable":
                    continue
                if name in python_checks and ffmpeg_policy_valid and requires_ffmpeg is None:
                    try:
                        requires_ffmpeg = project_requires_ffmpeg(
                            root, args.base, args.head, trees=(before, after))
                    except (Hold, ValueError, OSError, TypeError, KeyError):
                        ffmpeg_policy_valid = False
                if name in python_checks and not ffmpeg_policy_valid:
                    pending[name] = "unverified"
                    continue
                if name in {"imports", "pytest", "ruff", "mypy", "offline-cli"} and pending["locked-python"] != "pass":
                    if name == "imports":
                        emit(name, POLICIES[name], "unverified", reason="locked Python setup has not passed")
                    continue
                started = monotonic()
                try:
                    if name == optional:
                        required(name, root, after, before)
                    else:
                        check_one(name, root, (args.base, args.head), files,
                                  require_ffmpeg=bool(requires_ffmpeg), replay=source is not None,
                                  forgejo=args.forgejo, coverage=coverage)
                except Rejected as exc:
                    if name == "pytest" and hasattr(exc, "failures"):
                        result["pytest_failures"] = exc.failures
                    pending[name] = "fail"
                except (Hold, ValueError, OSError, ImportError, TypeError, KeyError):
                    pending[name] = "unverified"
                else:
                    pending[name] = "pass"
                finally:
                    result["seconds"][name] = round(monotonic() - started, 3)
            if coverage is not None:
                quality = coverage.quality
        compare(root, args.base, args.head)
        if source is not None and consumer_config_for_checks(root, source=source) != (config, ffmpeg_policy_valid):
            raise Hold("external pin changed during checks")
        result["outcome"] = ("unverified" if "unverified" in pending.values() else
                             "fail" if "fail" in pending.values() else "pass")
    except (Hold, ValueError, OSError, TypeError, KeyError):
        quality = None
        if source is not None:
            print("Northlift replay: check the committed pin, profile, and exact base/head ancestry", file=sys.stderr)
    if (source is not None and ffmpeg_policy_valid
            and result["checks"].get("locked-python") == "unverified"):
        print("Northlift replay: locked artifacts unavailable in the replay seed; rerun workspace.py setup from the reviewed revision with a fresh seed",
              file=sys.stderr)
    if quality is not None:
        quality.collect_static()
        label_quality_report(quality.report)
        # Tool execution is not authority; discard findings if the tested tree drifted.
        try:
            compare(root, args.base, args.head)
        except Hold:
            quality = None
            result["outcome"] = "unverified"
    from quality import ERRORS, summarize, write_report
    if quality is not None:
        summarize(quality.report)
    if getattr(args, "quality_output", None):
        try:
            write_report(args.quality_output, quality.report if quality is not None else
                         {"schema": 1, "status": "unverified", "reason": "exact analysis unavailable"})
        except ERRORS:
            print("Northlift quality: output unavailable", file=sys.stderr)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["outcome"] == "pass" else 1


def quality_run(args, root, result, trees, isolated):
    from contextlib import contextmanager
    from tempfile import TemporaryDirectory

    @contextmanager
    def prepare():
        if result["profile"] == "fixture":
            yield None
            return
        from quality import ERRORS, Quality, status
        from quality_coverage import CoverageRun

        with TemporaryDirectory(prefix="northlift-coverage-") as directory:
            tools = Path(os.environ.get("NORTHLIFT_TOOLS", Path.home() / ".cache/northlift-ci/tools")).resolve()
            quality = Quality(root, tools, result["run"], result["profile"], trees, isolated=isolated,
                              full=getattr(args, "quality_full", False))
            coverage = CoverageRun(quality, directory, getattr(args, "quality_baseline", None))
            try:
                suite = {"python-app": "pytest", "template": "contracts"}.get(result["profile"])
                coverage.prepare(None if result["selection"].get(suite) == IRRELEVANT else suite)
            except ERRORS:
                coverage.start = None
                coverage.entry = status("coverage", "unverified", "coverage setup did not complete")
            yield coverage
            coverage.attach()
    return prepare()


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    cli = commands.add_parser("check")
    cli.add_argument("--root", type=Path, default=Path.cwd())
    cli.add_argument("--base", required=True)
    cli.add_argument("--head", required=True)
    cli.add_argument("--forgejo", action="store_true")
    cli.add_argument("--external", action="store_true", help="Run locally in an offline Bubblewrap sandbox")
    cli.add_argument("--expect-profile", choices=tuple(PROFILES))
    cli.add_argument("--quality-output", type=Path, help="Write an advisory sidecar, separate from the check receipt")
    cli.add_argument("--quality-baseline", type=Path, help="Previously verified coverage sidecar for the exact base")
    cli.add_argument("--quality-full", action="store_true", help="Scan unchanged inputs and include Knip production mode")
    args = parser.parse_args()
    if args.external:
        import subprocess
        import tarfile

        try:
            from replay import launch  # type: ignore[import-not-found]
            return launch(args)
        except Hold as exc:
            return unverified(exc, args.quality_output)
        except ImportError:
            return unverified("use the trusted template checkout, not an installed CI bundle", args.quality_output)
        except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError):
            return unverified("isolated replay could not be prepared", args.quality_output)
    return check(args)


if __name__ == "__main__":
    sys.exit(main())
