#!/usr/bin/env python3
"""Export only committed template files; install and revert only managed files."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
from common import CONSUMER_PROFILES, HEX, SHA, Hold, git, object_keys, read_json, safe_path, sha256, text, tracked
from common import MANAGED_BLOB as BLOB

LOCK = ".ci-bundle.json"
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?")
PROFILES = CONSUMER_PROFILES


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()


def managed_path(root, name):
    if name != LOCK and (not isinstance(name, str) or not BLOB.fullmatch(name)):
        raise Hold("path outside managed inventory")
    path = root
    parts = safe_path(name).parts
    for i, part in enumerate(parts):
        path = path / part
        if path.is_symlink() or (path.exists() and not (path.is_dir() if i + 1 < len(parts) else path.is_file())):
            raise Hold("managed path collision")
    return path


def lock_read(root):
    obj = read_json(managed_path(root, LOCK))
    if (not object_keys(obj, "schema release source profile files")
            or type(obj["schema"]) is not int or obj["schema"] != 1
            or not isinstance(obj["release"], str) or not TAG.fullmatch(obj["release"])
            or not isinstance(obj["source"], str) or not SHA.fullmatch(obj["source"])
            or obj["profile"] not in PROFILES or not isinstance(obj["files"], dict)
            or not {"ci/profile.json", "ci/pipeline.py", "ci/common.py", "ci/report.py"}.issubset(obj["files"])):
        raise Hold("invalid bundle lock")
    for name, digest in obj["files"].items():
        managed_path(root, name)
        if name == LOCK or not isinstance(digest, str) or not HEX.fullmatch(digest):
            raise Hold("invalid inventory")
    return obj


def inventory(root, lock, exact=False):
    files = {}
    for name, digest in lock["files"].items():
        path = managed_path(root, name)
        if not path.is_file() or path.stat().st_size > 2 * 1024**2:
            raise Hold("missing or oversized managed file")
        files[name] = path.read_bytes()
        if sha256(files[name]) != digest:
            raise Hold("managed contents differ from lock")
    if exact:
        names = {p.relative_to(root).as_posix() for p in root.rglob("*") if not p.is_dir() or p.is_symlink()}
        if names != set(files) | {LOCK}:
            raise Hold("unexpected bundle content")
    profile = read_json(managed_path(root, "ci/profile.json"), 4096)
    if profile != {"schema": 1, "profile": lock["profile"]}:
        raise Hold("profile differs from lock")
    files[LOCK] = canonical(lock)
    if managed_path(root, LOCK).read_bytes() != files[LOCK]:
        raise Hold("noncanonical lock")
    return files


def release_profiles(source, revision):
    tree = tracked(source, revision)
    return tuple(p for p in PROFILES if f"ci/profiles/{p}.json" in tree)


def export(source, revision, release, profile, destination):
    if not SHA.fullmatch(revision) or not TAG.fullmatch(release):
        raise Hold("full SHA and versioned release required")
    if text(git(source, "rev-parse", "--verify", "refs/tags/" + release + "^{commit}")) != revision:
        raise Hold("local release tag does not bind the source")
    files = {}
    for path, (mode, kind, oid) in tracked(source, revision).items():
        if not BLOB.fullmatch(path):
            continue
        if mode not in {"100644", "100755"} or kind != "blob":
            raise Hold("unsupported managed source")
        files[path] = git(source, "cat-file", "blob", oid)
    files["ci/profile.json"] = git(source, "show", f"{revision}:ci/profiles/{profile}.json")
    lock = {"schema": 1, "release": release, "source": revision, "profile": profile,
            "files": {k: sha256(v) for k, v in files.items()}}
    destination.mkdir(mode=0o700)
    for path, blob in (files | {LOCK: canonical(lock)}).items():
        file = managed_path(destination, path)
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(blob)
    inventory(destination, lock_read(destination), exact=True)


def replace(path, data):
    if data is None:
        path.unlink()
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".ci-bundle-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def install(root, bundle, apply):
    if Path(text(git(root, "rev-parse", "--show-toplevel"))).resolve() != root:
        raise Hold("consumer must be the Git worktree root")
    lock_file = managed_path(root, LOCK)
    current = inventory(root, lock_read(root)) if lock_file.exists() else {}
    target = inventory(bundle, lock_read(bundle), exact=True) if bundle else {}
    if current and target and lock_read(root)["profile"] != lock_read(bundle)["profile"]:
        raise Hold("profile replacement is not an upgrade")
    # A manually edited lock cannot authorize changes to a committed file.
    existing = tracked(root, "HEAD")
    paths = sorted((set(current) | set(target)) - {LOCK}) + [LOCK]
    if git(root, "diff", "--cached", "--name-only", "-z", "--", *paths):
        raise Hold("staged managed changes")
    for name in paths:
        file = managed_path(root, name)
        if name in existing:
            mode, kind, oid = existing[name]
            if mode != "100644" or kind != "blob" or current.get(name) != git(root, "cat-file", "blob", oid):
                raise Hold("committed managed file differs")
        elif name not in current and file.exists():
            raise Hold("existing consumer file collides")
    actions = {p: ("replace" if p in current and p in target else
                   "add" if p in target else "remove")
               for p in paths if current.get(p) != target.get(p)}
    if apply:
        completed = []
        try:
            for path in actions:
                replace(managed_path(root, path), target.get(path))
                completed.append(path)
        except OSError:
            for path in reversed(completed):
                replace(managed_path(root, path), current.get(path))
            raise
    return actions


def main():
    parser = argparse.ArgumentParser()
    subs = parser.add_subparsers(dest="command", required=True)
    exp = subs.add_parser("export")
    exp.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    exp.add_argument("--revision", required=True)
    exp.add_argument("--release", required=True)
    exp.add_argument("--profile", choices=PROFILES, required=True)
    exp.add_argument("bundle", type=Path)
    subs.add_parser("verify-export").add_argument("bundle", type=Path)
    for cmd in ("install", "revert"):
        i = subs.add_parser(cmd)
        i.add_argument("--repo", type=Path, required=True)
        i.add_argument("--apply", action="store_true")
        i.add_argument("bundle", type=Path, nargs="?" if cmd == "revert" else None)
    args = parser.parse_args()
    try:
        if args.command == "export":
            export(args.source.resolve(), args.revision, args.release, args.profile, args.bundle.absolute())
        elif args.command == "verify-export":
            inventory(args.bundle.resolve(), lock_read(args.bundle.resolve()), exact=True)
        else:
            actions = install(args.repo.resolve(), args.bundle.resolve() if args.bundle else None, args.apply)
            print(json.dumps({"applied": args.apply, "changes": actions}, sort_keys=True))
        return 0
    except (Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("bundle operation refused; verify tag, inventory, and clean managed paths", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
