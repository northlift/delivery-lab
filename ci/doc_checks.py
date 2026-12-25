"""Deterministic docs checks over Git objects, not docs-site or model output."""
import ast
import json
import os
import posixpath
import re
import subprocess
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import unquote, urlsplit

from common import (
    POLICY,
    SHA,
    TOOLS,
    Hold,
    Rejected,
    call,
    git,
    object_keys,
    safe_path,
    sha256,
    tracked,
)

DOC = re.compile(r"\.(md|markdown)$", re.I)
ID = re.compile(r"[a-zA-Z0-9_.-]{1,80}")
SETTINGS = "ci-local/docs.json"
IMPACT = "ci-local/docs-impact.json"
RUNBOOK = {"preconditions", "expected-results", "stop-and-escalate", "recovery"}
MD_FINDING = re.compile(r"^doc\.md:(\d+)(?::\d+)? (MD\d+)\b")
FIELD = re.compile(r"[A-Za-z][A-Za-z0-9 _.-]{0,79}")
FLAG = re.compile(r"--[a-z][a-z0-9-]*")


def parse(kind, blob):
    try:
        run = subprocess.run(["node", str(POLICY / "parse.mjs"), kind], input=blob,
                             capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Hold("docs parser unavailable") from exc
    if run.returncode:
        raise Rejected("invalid structured content")
    return json.loads(run.stdout)


def get_blob(root, tree, name):
    safe_path(name)
    row = tree.get(name)
    if not row or row[0] not in {"100644", "100755"}:
        raise Rejected("missing or unsafe source input")
    blob = git(root, "cat-file", "blob", row[2])
    if len(blob) > 1024**2:
        raise Hold("oversized input must be reviewed")
    return blob


def docs_map(root, tree, cache):
    parsed = {}
    for name, (mode, kind, oid) in tree.items():
        if DOC.search(name):
            data = get_blob(root, tree, name)
            if oid not in cache:
                cache[oid] = parse("markdown", data)
            parsed[name] = cache[oid]
    return parsed


def broken(tree, docs):
    result = Counter()
    for name, info in docs.items():
        for href in info["links"]:
            url = urlsplit(href)
            if url.scheme or url.netloc or href.startswith("//"):
                continue
            path = unquote(url.path)
            if not path:
                target = name
            elif path.startswith("/"):
                target = posixpath.normpath(path.lstrip("/"))
            else:
                target = posixpath.normpath(posixpath.join(posixpath.dirname(name), path))
            fragment = unquote(url.fragment)
            exists = (target in tree and tree[target][0] in {"100644", "100755"}
                      or not fragment and any(p.startswith(target.rstrip("/") + "/") for p in tree))
            if not exists or target in docs and fragment and fragment not in docs[target]["headings"]:
                result[name, target, fragment] += 1
    return result


def styles(blob, vale, lint, scratch):
    source = scratch / "doc.md"
    source.write_bytes(blob)
    lines = blob.decode().splitlines()
    found = Counter()

    def source_line(number):
        return lines[number - 1].strip() if 1 <= number <= len(lines) else f"<outside-source:{number}>"

    if re.search(rb"<!--\s*(?:markdownlint|vale)\b", blob, re.I):
        found["inline-suppression", ""] += 1
    out = call([lint, "--config", str(scratch / ".markdownlint-cli2.jsonc"), "doc.md"], cwd=scratch)
    combined = (out.stdout + out.stderr).decode()
    matches = [MD_FINDING.match(line) for line in combined.splitlines()]
    matches = [m for m in matches if m]
    if out.returncode not in (0, 1) or out.returncode == 1 and not matches:
        raise Hold("Markdown tool did not complete")
    for m in matches:
        found[m[2], source_line(int(m[1]))] += 1
    clean_env = dict(os.environ, HOME=str(scratch), XDG_CONFIG_HOME=str(scratch))
    out = call([vale, "--config=" + str(POLICY / "vale.ini"), "--output=JSON", "doc.md"],
               cwd=scratch, env=clean_env)
    if out.returncode not in (0, 1):
        raise Hold("Vale did not complete")
    for alerts in json.loads(out.stdout).values():
        for alert in alerts or []:
            found[alert["Check"], source_line(int(alert["Line"]))] += 1
    return found


def contains(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def value_at(root, tree, file, keys):
    if not isinstance(keys, list) or any(not isinstance(key, str) for key in keys):
        raise Rejected("invalid source selector")
    value = json.loads(get_blob(root, tree, file))
    for key in keys:
        if not isinstance(value, dict) or key not in value:
            raise Rejected("missing source fact")
        value = value[key]
    return value


def check_claim(root, tree, content, claim):
    if not isinstance(claim, dict) or not contains(claim.get("field"), FIELD):
        raise Rejected("invalid claim configuration")
    if object_keys(claim, "field file keys"):
        source = value_at(root, tree, claim["file"], claim["keys"])
    elif object_keys(claim, "field file flag attribute") and contains(claim["flag"], FLAG):
        syntax = ast.parse(get_blob(root, tree, claim["file"]))
        matches = [n for n in ast.walk(syntax) if isinstance(n, ast.Call)
                   and isinstance(n.func, ast.Attribute) and n.func.attr == "add_argument"
                   and any(isinstance(a, ast.Constant) and a.value == claim["flag"] for a in n.args)]
        if len(matches) != 1:
            raise Rejected("documented CLI flag not uniquely declared")
        if claim["attribute"] == "flag":
            source = claim["flag"]
        elif claim["attribute"] == "default":
            defaults = [k.value for k in matches[0].keywords if k.arg == "default"]
            if len(defaults) != 1 or not isinstance(defaults[0], ast.Constant):
                raise Rejected("documented CLI default not a static literal")
            source = defaults[0].value
        else:
            raise Rejected("invalid CLI claim")
    else:
        raise Rejected("invalid claim configuration")
    if type(source) not in (str, bool, int, float) or "\n" in str(source):
        raise Rejected("unsupported source fact")
    values = re.findall(r"^" + re.escape(claim["field"]) + r": \x60([^\x60]+)\x60$", content, re.M)
    if values != [source if isinstance(source, str) else json.dumps(source)]:
        raise Rejected("documentation contradicts configured fact")


def recovery(root, tree, rule, blob):
    if not object_keys(rule, "receipt target environment probe"):
        raise Rejected("invalid recovery policy")
    receipt = json.loads(get_blob(root, tree, rule["receipt"]))
    if (not object_keys(receipt, "schema procedure_fingerprint candidate target environment probe outcome issuer run")
            or type(receipt["schema"]) is not int or receipt["schema"] != 1
            or not contains(receipt["candidate"], SHA) or not contains(receipt["issuer"], ID)
            or not contains(receipt["run"], ID) or receipt["outcome"] != "verified"
            or any(not contains(rule[k], ID) or receipt[k] != rule[k] for k in ("target", "environment", "probe"))
            or receipt["procedure_fingerprint"] != sha256(blob)):
        raise Rejected("recovery receipt missing or stale")
    # Only shape and material binding. A maintainer must authenticate issuer,
    # run, final revision and observations outside candidate-controlled inputs.


def mapped(root, before, after, docs, touched):
    if SETTINGS not in after:
        raise Rejected("docs policy missing")
    settings = json.loads(get_blob(root, after, SETTINGS))
    if not object_keys(settings, "schema documents") or type(settings["schema"]) is not int or settings["schema"] != 1 or not isinstance(settings["documents"], list):
        raise Rejected("invalid docs policy")
    old_docs = [] if SETTINGS not in before else json.loads(get_blob(root, before, SETTINGS))["documents"]
    if {x["path"] for x in old_docs} - {x["path"] for x in settings["documents"]}:
        raise Hold("removal of a canonical document needs a policy migration")
    impacted = []
    canonical = set()
    for rule in settings["documents"]:
        if (not object_keys(rule, "path inputs claims recovery") or rule["path"] not in docs
                or rule["path"] in canonical or not isinstance(rule["inputs"], list)
                or not isinstance(rule["claims"], list)):
            raise Rejected("invalid canonical docs mapping")
        name = rule["path"]
        canonical.add(name)
        inputs = {*rule["inputs"], *(c["file"] for c in rule["claims"])}
        blobs = {p: get_blob(root, after, p) for p in inputs}
        blob = get_blob(root, after, name)
        content = blob.decode()
        if not (re.search(r"^Owner: [A-Za-z0-9_.-]+$", content, re.M)
                and re.search(r"^Scope: [^\n]+$", content, re.M)
                and re.search(r"^Status: (current|proposed|historical)$", content, re.M)):
            raise Rejected("canonical document metadata missing")
        for claim in rule["claims"]:
            check_claim(root, after, content, claim)
        if rule["recovery"] is not None:
            if not RUNBOOK.issubset(docs[name]["headings"]):
                raise Rejected("runbook structure missing")
            payload = json.dumps({p: sha256(data) for p, data in blobs.items()} | {name: sha256(blob)},
                                 sort_keys=True, separators=(",", ":")).encode()
            recovery(root, after, rule["recovery"], payload)
        if inputs.intersection(touched) and name not in touched:
            impacted.append(name)
    if impacted:
        if IMPACT not in touched:
            raise Rejected("affected canonical docs need an impact decision")
        decision = json.loads(get_blob(root, after, IMPACT))
        if (not object_keys(decision, "schema decision documents owner rationale")
                or type(decision["schema"]) is not int or decision["schema"] != 1
                or decision["decision"] != "no-impact" or sorted(impacted) != decision["documents"]
                or not contains(decision["owner"], ID) or not isinstance(decision["rationale"], str)
                or not 8 <= len(decision["rationale"].strip()) <= 500):
            raise Rejected("invalid impact decision")


def docs(root, base, head, touched, runner_tool):
    before, after = tracked(root, base), tracked(root, head)
    cache = {}
    old, new = docs_map(root, before, cache), docs_map(root, after, cache)
    if broken(after, new) - broken(before, old):
        raise Rejected("new broken local link")
    mapped(root, before, after, new, touched)
    vale = runner_tool("vale")
    if sha256(Path(vale).read_bytes()) != TOOLS["vale"]["binary_sha256"]:
        raise Hold("Vale checksum mismatch")
    lint = str(POLICY / "node_modules/.bin/markdownlint-cli2")
    if json.loads((POLICY / "node_modules/markdownlint-cli2/package.json").read_bytes())["version"] != "0.18.1":
        raise Hold("Markdown tool version mismatch")
    with TemporaryDirectory(prefix="northlift-docs-") as tmp:
        scratch = Path(tmp)
        (scratch / ".markdownlint-cli2.jsonc").write_bytes((POLICY / "markdownlint.jsonc").read_bytes())
        for name in set(new).intersection(touched):
            previous = (styles(get_blob(root, before, name), vale, lint, scratch)
                        if name in old else Counter())
            if styles(get_blob(root, after, name), vale, lint, scratch) - previous:
                raise Rejected("new objective style violation")
