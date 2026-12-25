"""Template release contract: generated python-app bundle through real checks."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from common import Hold, Rejected, git, tracked

RELEASE = "v0.0.0"
RUFF_RELEASE = "v0.0.1"
MYPY_RELEASE = "v0.0.2"
FIXTURE = "examples/python-app"


def _run(args, cwd, timeout=240, env=None):
    try:
        return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                              env=env, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Hold("bundle contract helper could not run") from exc


def _git(root, *args):
    proc = _run(["git", *args], root, timeout=60)
    if proc.returncode:
        raise Hold("bundle contract Git setup failed")
    return proc.stdout.strip()


def _configure_git(root):
    _git(root, "config", "user.name", "Northlift Contract")
    _git(root, "config", "user.email", "contract@northlift.invalid")
    _git(root, "config", "core.hooksPath", os.devnull)


def _copy_fixture(template_root, head, consumer):
    tree = tracked(template_root, head)
    prefix = FIXTURE + "/"
    names = [name for name in tree if name.startswith(prefix)]
    if not names:
        raise Hold("python-app contract fixture is missing")
    for name in names:
        blob = git(template_root, "cat-file", "blob", tree[name][2])
        target = consumer / name[len(prefix):]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)


def _export(template_root, source, revision, release, bundle):
    proc = _run([sys.executable, str(template_root / "tools/bundle.py"), "export",
                 "--source", source, "--revision", revision, "--release", release,
                 "--profile", "python-app", bundle], template_root, timeout=60)
    if proc.returncode:
        raise Hold("bundle contract export failed")


def _install(template_root, consumer, bundle):
    proc = _run([sys.executable, str(template_root / "tools/bundle.py"),
                 "install", "--repo", consumer, "--apply", bundle], template_root, timeout=60)
    if proc.returncode:
        raise Hold("bundle contract install failed")


def _commit(root, message):
    _git(root, "add", "--all")
    _git(root, "commit", "-qm", message)
    return _git(root, "rev-parse", "HEAD")


def _nested_environment():
    env = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("COVERAGE_", "NORTHLIFT_SUITE_"))
        and key not in {"UV_OFFLINE", "PYTHONPATH", "VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT"}
    }
    env["NORTHLIFT_TOOLS"] = str(Path(
        env.get("NORTHLIFT_TOOLS", Path.home() / ".cache/northlift-ci/tools")).resolve())
    return env


def _nested_check(template_root, consumer, base, head):
    proc = _run([sys.executable, "ci/pipeline.py", "check", "--root", ".",
                 "--base", base, "--head", head, "--expect-profile", "python-app"],
                consumer, timeout=300, env=_nested_environment())
    try:
        receipt = json.loads(proc.stdout)
    except (TypeError, ValueError):
        raise Rejected("python-app contract check did not emit a receipt") from None
    if not isinstance(receipt, dict) or not isinstance(receipt.get("checks"), dict):
        raise Rejected("python-app contract receipt is malformed")
    return proc, receipt


def _linked_modules(template_root, consumer):
    source = template_root / "ci/policy/node_modules"
    if not source.is_dir():
        raise Hold("template docs dependencies are not provisioned")
    target = consumer / "ci/policy/node_modules"
    if target.exists() or target.is_symlink():
        return
    target.symlink_to(source, target_is_directory=True)


def _diagnostic(consumer, executable, *args):
    venv = consumer / ".venv/bin" / executable
    if not venv.is_file():
        raise Hold("consumer pinned tool environment was not created")
    return _run([str(venv), *args], consumer, timeout=90)


def _mutation_source(source, branch, release, base_revision, path, mutate):
    _git(source, "checkout", "-q", "-B", branch, base_revision)
    target = source / path
    target.write_text(mutate(target.read_text()))
    revision = _commit(source, f"contract mutation: {branch}")
    _git(source, "tag", "-f", release, revision)
    return revision


def _mutation(template_root, source, consumer, base, base_revision, release,
              path, mutate, tool, diagnostic, receipt_check):
    mutation = _mutation_source(source, f"contract-{release}", release, base_revision, path, mutate)
    bundle = Path(consumer).parent / f"bundle-{release}"
    _export(template_root, source, mutation, release, bundle)
    _git(consumer, "checkout", "-q", "-B", f"consumer-{release}", base)
    _install(template_root, consumer, bundle)
    _linked_modules(template_root, consumer)
    head = _commit(consumer, f"consumer mutation {release}")
    proc, receipt = _nested_check(template_root, consumer, base, head)
    if proc.returncode == 0 or receipt.get("outcome") != "fail":
        raise Rejected(f"consumer mutation {release} was not rejected")
    checks = receipt["checks"]
    if checks.get("locked-python") != "pass" or checks.get(receipt_check) != "fail":
        raise Rejected(f"consumer mutation {release} failed outside {receipt_check}")
    direct = _diagnostic(consumer, tool, *diagnostic)
    if direct.returncode == 0:
        raise Rejected(f"consumer mutation {release} lacked the intended diagnostic")
    return direct.stdout + direct.stderr


def _clone_source(template_root, source, root, head):
    proc = _run(["git", "clone", "--quiet", "--no-checkout", str(template_root), str(source)],
                root, timeout=90)
    if proc.returncode:
        raise Hold("bundle contract source clone failed")
    _git(source, "config", "user.name", "Northlift Contract")
    _git(source, "config", "user.email", "contract@northlift.invalid")
    if _run(["git", "-C", str(source), "cat-file", "-e", head + "^{commit}"], root).returncode:
        if _run(["git", "-C", str(source), "fetch", "--quiet", str(template_root), head],
                root, timeout=90).returncode:
            raise Hold("bundle contract source revision unavailable")
    _git(source, "checkout", "-q", "--detach", head)
    _git(source, "tag", "-f", RELEASE, head)


def _extend_fixture_type_scope(consumer):
    path = consumer / "pyproject.toml"
    body = path.read_text()
    old = 'files = ["example.py"]'
    if old not in body:
        raise Hold("python-app fixture mypy scope changed")
    path.write_text(body.replace(old, 'files = ["example.py", "ci"]', 1))


def _clean_consumer(template_root, consumer, head, bundle):
    consumer.mkdir()
    _git(consumer, "init", "-q", "-b", "main")
    _configure_git(consumer)
    _copy_fixture(template_root, head, consumer)
    _extend_fixture_type_scope(consumer)
    base = _commit(consumer, "fixture consumer baseline")
    _install(template_root, consumer, bundle)
    _linked_modules(template_root, consumer)
    return base, _commit(consumer, "install generated bundle")


def _require_clean(template_root, consumer, base, head):
    proc, receipt = _nested_check(template_root, consumer, base, head)
    checks = receipt.get("checks", {})
    names = ("gitleaks", "docs", "locked-python", "pytest", "ruff", "mypy", "offline-cli")
    if (proc.returncode or receipt.get("outcome") != "pass"
            or any(checks.get(name) != "pass" for name in names)):
        failed = ",".join(name for name in names if checks.get(name) != "pass")
        raise Rejected(
            f"generated python-app bundle does not pass consumer checks (failed={failed})"
        )

def _swap_imports(body):
    first = "import argparse\nimport json\n"
    if first not in body:
        raise Hold("pipeline import fixture changed")
    return body.replace(first, "import json\nimport argparse\n", 1)


def _break_type(body):
    return body + "\n\nBROKEN_CONTRACT: int = \"wrong-type\"\n"


def verify(template_root, base, head):
    """Build and check the shipped python-app fixture plus two regressions."""
    template_root = Path(template_root).resolve()
    if base == head:
        return
    with TemporaryDirectory(prefix="northlift-bundle-contract-") as tmp:
        root = Path(tmp)
        source, consumer = root / "source", root / "consumer"
        _clone_source(template_root, source, root, head)
        bundle = root / f"bundle-{RELEASE}"
        _export(template_root, source, head, RELEASE, bundle)
        base_consumer, clean_head = _clean_consumer(template_root, consumer, head, bundle)
        _require_clean(template_root, consumer, base_consumer, clean_head)
        ruff_output = _mutation(
            template_root, source, consumer, clean_head, head, RUFF_RELEASE,
            "ci/pipeline.py", _swap_imports, "ruff", ("check", "--no-fix", "."), "ruff",
        )
        if "I001" not in ruff_output:
            raise Rejected("ruff regression did not produce the import-order diagnostic")
        mypy_output = _mutation(
            template_root, source, consumer, clean_head, head, MYPY_RELEASE,
            "ci/quality.py", _break_type, "mypy", (), "mypy",
        )
        if "quality.py" not in mypy_output or "assignment" not in mypy_output:
            raise Rejected("mypy regression did not produce the type diagnostic")
