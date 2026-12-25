"""Render supported Compose models from tracked inputs, without a Docker daemon."""
import json
import posixpath
import re
from pathlib import Path
from tempfile import TemporaryDirectory

from common import TOOLS, Hold, Rejected, call, object_keys, safe_path, sha256, tracked
from doc_checks import get_blob, parse

INVENTORY = "ci-local/compose.json"
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
TOP = {"name", "version", "services", "volumes", "networks", "configs", "secrets"}
POWER = {"include", "extends", "label_file", "develop", "credential_spec", "provider", "models"}
CONTROL = (".forgejo/", "ci/", "ci-local/", "tests/", "scripts/")
CONTROL_FILES = {".ci-bundle.json", ".gitignore", "paseo.json", "renovate.json"}


def manifest_set(tree):
    names = {"compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"}
    return {p for p in tree if Path(p).name in names}


def classify(paths, owners):
    if any(not isinstance(path, str) for path in paths):
        raise Hold("unknown change impact")
    affected = set()
    for path in paths:
        hits = {stack for stack, owned in owners.items() if path in owned
                or any(p.endswith("/") and path.startswith(p) for p in owned)}
        if len(hits) > 1:
            raise Rejected("shared stack input")
        affected.update(hits)
        if hits or path.lower().endswith((".md", ".markdown")) or path.startswith(CONTROL) or path in CONTROL_FILES:
            continue
        raise Hold("unclassified stack input")
    if len(affected) > 1:
        raise Rejected("more than one managed stack affected")
    return affected


def build_inputs(build, manifest, tree):
    """Resolve a static Compose build to regular tracked inputs, never the host."""
    if isinstance(build, str):
        build = {"context": build}
    if not isinstance(build, dict) or set(build) - {"context", "dockerfile"}:
        raise Hold("build accepts only a local context and Dockerfile")
    raw = build.get("context", ".")
    if (not isinstance(raw, str) or not raw or raw.startswith(("/", "~"))
            or any(c in raw for c in "$:\\") or any(ord(c) < 32 or ord(c) == 127 for c in raw)
            or any(p.lower() == ".git" for p in raw.split("/"))):
        raise Hold("build context must be a literal repository directory")
    context = posixpath.normpath(posixpath.join(posixpath.dirname(manifest), raw))
    if context != ".":
        safe_path(context)
    dockerfile = safe_path(build.get("dockerfile", "Dockerfile")).as_posix()
    if "$" in dockerfile or ":" in dockerfile:
        raise Hold("build Dockerfile must be a literal path within the context")
    prefix = "" if context == "." else context + "/"
    paths = sorted(p for p in tree if p.startswith(prefix))
    if (not paths or len(paths) > 4096 or prefix + dockerfile not in tree
            or any(tree[p][0] not in {"100644", "100755"} or tree[p][1] != "blob" for p in paths)):
        raise Rejected("build requires a bounded regular tracked context and Dockerfile")
    for path in paths:
        safe_path(path)
    return context, dockerfile, paths


def resolve_model(root, manifest, rule, tree, scratch):
    if not object_keys(rule, "owned_inputs synthetic"):
        raise Rejected("invalid stack inventory")
    if (not isinstance(rule["owned_inputs"], list) or not isinstance(rule["synthetic"], dict)
            or any(v not in {"dir", "file"} for v in rule["synthetic"].values())):
        raise Rejected("invalid stack inventory")
    model = parse("yaml", get_blob(root, tree, manifest))
    if not isinstance(model, dict) or any(k not in TOP and not k.startswith("x-") for k in model):
        raise Hold("unsupported Compose model")
    if not isinstance(model.get("services"), dict) or not model["services"]:
        raise Rejected("missing Compose services")
    used = {manifest}
    env = {"HOME": str(scratch), "PATH": "/usr/bin:/bin", "DOCKER_CONFIG": str(scratch / "docker"),
           "DOCKER_HOST": "unix://" + str(scratch / "no-docker.sock")}
    fake = scratch / "input"
    fake.mkdir()

    def path_reference(raw, env_file=False):
        if (not isinstance(raw, str) or not raw or any(c in raw for c in "$\\\x00\n\r")
                or raw.startswith("~") or ":" in raw):
            raise Hold("unsupported path reference")
        if raw in rule["synthetic"]:
            kind = rule["synthetic"][raw]
            if env_file and kind != "file":
                raise Rejected("synthetic env input must be a file")
            destination = fake / "synthetic" / sha256(raw.encode())
            destination.parent.mkdir(exist_ok=True)
            if kind == "dir":
                destination.mkdir(exist_ok=True)
            else:
                destination.touch()
            return str(destination)
        if raw.startswith("/"):
            raise Hold("unapproved host input")
        path = posixpath.normpath(posixpath.join(posixpath.dirname(manifest), raw))
        safe_path(path)
        contents = [path] if path in tree else sorted(p for p in tree if p.startswith(path.rstrip("/") + "/"))
        if not contents or (env_file and contents != [path]):
            raise Rejected("required referenced input missing")
        for name in contents:
            blob = get_blob(root, tree, name)
            # Never expand a tracked env file; it might contain an actual value.
            dest = fake / safe_path(name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"" if env_file else blob)
            used.add(name)
        if contents != [path]:
            used.add(path.rstrip("/") + "/")
        return str(fake / path)

    def env_refs(entries):
        if not isinstance(entries, list):
            entries = [entries]
        out = []
        for entry in entries:
            if isinstance(entry, dict):
                if set(entry) - {"path", "required", "format"}:
                    raise Hold("unsupported env-file option")
                out.append(dict(entry, path=path_reference(entry.get("path"), env_file=True)))
            else:
                out.append(path_reference(entry, env_file=True))
        return out

    for index, service in enumerate(model["services"].values()):
        if not isinstance(service, dict) or set(service).intersection(POWER):
            raise Hold("unsupported Compose service input")
        if "build" in service:
            _, dockerfile, paths = build_inputs(service["build"], manifest, tree)
            used.update(paths)
            # Compose's static render sees only inert placeholders. Never run a
            # Dockerfile or expose the source context to a Docker endpoint in CI.
            context = fake / "build" / str(index)
            placeholder = context / dockerfile
            placeholder.parent.mkdir(parents=True)
            placeholder.write_text("FROM scratch\n")
            service["build"] = {"context": str(context), "dockerfile": dockerfile}
        if "env_file" in service:
            service["env_file"] = env_refs(service["env_file"])
        for i, volume in enumerate(service.get("volumes", [])):
            if isinstance(volume, dict):
                if volume.get("type") == "bind":
                    volume["source"] = path_reference(volume.get("source"))
            elif isinstance(volume, str):
                source, colon, rest = volume.partition(":")
                if colon and (source.startswith((".", "/", "~")) or "/" in source or "$" in source):
                    service["volumes"][i] = path_reference(source) + colon + rest
            else:
                raise Rejected("invalid Compose mount")
    for section in ("configs", "secrets"):
        for item in (model.get(section) or {}).values():
            if not isinstance(item, dict):
                raise Rejected("invalid Compose resource")
            if "file" in item:
                item["file"] = path_reference(item["file"])
            if "environment" in item:
                variable = item["environment"]
                if not isinstance(variable, str) or not IDENT.fullmatch(variable):
                    raise Hold("unsupported environment input")
                env[variable] = "ci-synthetic"
            if "content" in item or "driver_opts" in item:
                raise Hold("unsupported Compose resource input")
    if any(isinstance(v, dict) and "driver_opts" in v for v in (model.get("volumes") or {}).values()):
        raise Hold("unsupported volume driver inputs")
    for entry in rule["owned_inputs"]:
        path = safe_path(entry.removesuffix("/")).as_posix()
        if path != entry and not entry.endswith("/"):
            raise Hold("invalid owned path")
        exists = any(p.startswith(entry) for p in tree) if entry.endswith("/") else path in tree
        if not exists:
            raise Rejected("missing reviewed input")
        used.add(entry)
    data = json.dumps(model)
    for variable in re.findall(r"(?<!\$)\$\{([A-Za-z_][A-Za-z0-9_]*)", data):
        if not variable.startswith(("COMPOSE_", "DOCKER_")):
            env[variable] = "ci-synthetic"
    env_file = scratch / "empty.env"
    env_file.touch()
    spec = scratch / "compose.json"
    spec.write_text(data)
    return used, env, env_file, spec


def render(root, tree, binary, select):
    spec = json.loads(get_blob(root, tree, INVENTORY))
    if (not object_keys(spec, "schema stacks") or type(spec["schema"]) is not int or spec["schema"] != 1
            or not isinstance(spec["stacks"], dict) or not spec["stacks"]
            or set(spec["stacks"]) != manifest_set(tree)):
        raise Hold("incomplete Compose inventory")
    owners = {}
    for manifest, rule in spec["stacks"].items():
        with TemporaryDirectory(prefix="northlift-compose-") as temporary:
            scratch = Path(temporary)
            owners[manifest], env, env_file, model = resolve_model(root, manifest, rule, tree, scratch)
            if select:
                proc = call([binary, "--project-name", "synthetic", "--project-directory", str(scratch),
                             "--env-file", str(env_file), "-f", str(model), "config", "--quiet"],
                            cwd=scratch, env=env)
                if proc.returncode:
                    raise Rejected("invalid Compose model")
    return owners


def compose(root, base, head, touched, runner_tool):
    binary = runner_tool("docker-compose")
    if sha256(Path(binary).read_bytes()) != TOOLS["compose"]["binary_sha256"]:
        raise Hold("Compose checksum mismatch")
    before, after = tracked(root, base), tracked(root, head)
    new = render(root, after, binary, True)
    old = render(root, before, binary, False) if INVENTORY in before else {}
    classify(touched, {key: old.get(key, set()) | new.get(key, set()) for key in old.keys() | new.keys()})
