"""Locate the dedicated Python replay seed; only reviewed workspace setup writes it."""
import hashlib
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from common import Hold, TOOLS, git, regular, text

RECOVERY = 'run python3.12 "$NORTHLIFT_HOME/ci/workspace.py" setup from this reviewed revision'


def location(root, *, head=None):
    override = os.environ.get("NORTHLIFT_REPLAY_UV_CACHE")
    if override:
        return Path(override), False
    common_dir = text(git(root, "rev-parse", "--path-format=absolute", "--git-common-dir"))
    inputs = [git(root, "show", f"{head}:{name}") if head else regular(root, name).read_bytes()
              for name in ("pyproject.toml", "uv.lock")]
    key = hashlib.sha256()
    for value in (common_dir.encode(), sys.version.encode(), sys.platform.encode(),
                  os.uname().machine.encode(), TOOLS["uv"].encode(), *inputs):
        key.update(hashlib.sha256(value).digest())
    return Path.home() / ".cache/northlift-ci/replay-uv-v2" / key.hexdigest(), True


def ready(path, root):
    if not path.is_absolute():
        raise Hold("NORTHLIFT_REPLAY_UV_CACHE must be absolute")
    resolved = path.resolve()
    if (Path.home().resolve().is_relative_to(resolved) or root.resolve().is_relative_to(resolved)
            or resolved.is_relative_to(root.resolve()) or path.is_symlink()):
        raise Hold("use a dedicated replay cache outside the checkout, not a symlink or home ancestor")
    return path.is_dir() and (path / "CACHEDIR.TAG").is_file()


def require(root, *, head=None):
    path, managed = location(root, head=head)
    if not ready(path, root):
        recovery = RECOVERY if managed else "correct or unset NORTHLIFT_REPLAY_UV_CACHE, then " + RECOVERY
        raise Hold(f"replay cache missing or incomplete at {path}; {recovery}")
    return path.resolve()


def prepare(root, warm):
    path, managed = location(root)
    if ready(path, root):
        return
    if not managed:
        require(root)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="warming-", dir=path.parent) as temp:
        scratch = Path(temp)
        seed = scratch / "cache"
        warm(seed, scratch / "venv")
        if not ready(seed, root):
            raise Hold(f"locked provisioning did not create a replay seed; {RECOVERY}")
        # uv caches are directories. Publish only after sync succeeds; concurrent
        # provisioning can leave a complete seed, never a partial replacement.
        try:
            seed.rename(path)
        except OSError:
            if not ready(path, root):
                raise
