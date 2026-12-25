"""Revision-aware maintainability analysis over exact Git trees.

Compares candidate (head) against trusted baseline (base) for complexity,
structural duplication and dependency coupling/cycles. Executed test evidence
is collected by the verification pipeline, never by the static scanner.
"""
import ast
import hashlib
import json
from collections import defaultdict
from io import BytesIO
from tokenize import detect_encoding

from common import (
    HEX,
    MANAGED_BLOB,
    Hold,
    object_keys,
    safe_path,
    sha256,
    tracked,
)
from doc_checks import get_blob

POLICY_PATH = "ci-local/maintainability.json"
MAX_FINDINGS = 24
MAX_PY_FILES = 4000
MAX_PY_BYTES = 32 * 1024 * 1024
EXEMPTION_CHECKS = {"complexity", "duplication", "coupling", "vulture", "docs.readme",
                    "knip.files", "knip.exports", "knip.dependencies", "knip.devDependencies"}
SENSORS = {"maintainability", "vulture", "knip", "coverage", "docs"}


def parse_policy(raw):
    """Parse and validate project-owned ci-local/maintainability.json (schema 1)."""
    cfg = json.loads(raw)
    allowed = {
        "schema",
        "max_complexity",
        "max_fan_out",
        "min_clone_statements",
        "blocking_on_new_regressions",
        "exemptions",
        "branch_coverage",
        "mutation_testing",
        "disabled",
    }
    if (not isinstance(cfg, dict) or set(cfg) - allowed
            or type(cfg.get("schema")) is not int or cfg["schema"] != 1
            or type(cfg.get("max_complexity")) is not int
            or not 2 <= cfg["max_complexity"] <= 50):
        raise Hold("invalid maintainability policy")
    max_fan_out = cfg.get("max_fan_out", 8)
    min_clone = cfg.get("min_clone_statements", 6)
    blocking = cfg.get("blocking_on_new_regressions", False)
    exemptions = cfg.get("exemptions", [])
    if (type(max_fan_out) is not int or not 2 <= max_fan_out <= 50
            or type(min_clone) is not int or not 4 <= min_clone <= 30
            or type(blocking) is not bool
            or not isinstance(exemptions, list) or len(exemptions) > 64):
        raise Hold("invalid maintainability thresholds or exemptions")
    clean_exemptions = []
    for ex in exemptions:
        if (not object_keys(ex, "check file symbol ticket reason")
                or ex["check"] not in EXEMPTION_CHECKS
                or not all(isinstance(ex[k], str) and 1 <= len(ex[k]) <= 200 for k in ("file", "symbol", "ticket", "reason"))):
            raise Hold("each maintainability exemption requires check, file, symbol, ticket, and reason")
        safe_path(ex["file"])
        clean_exemptions.append(ex)
    branch_cov = cfg.get("branch_coverage")
    if branch_cov is not None:
        if (not object_keys(branch_cov, "min_percent")
                or type(branch_cov["min_percent"]) not in (int, float)
                or not 1 <= branch_cov["min_percent"] <= 100):
            raise Hold("invalid branch_coverage policy")
    mutation = cfg.get("mutation_testing")
    if mutation is not None:
        if (not object_keys(mutation, "enabled min_score")
                or type(mutation["enabled"]) is not bool
                or type(mutation["min_score"]) not in (int, float)
                or not 1 <= mutation["min_score"] <= 100):
            raise Hold("invalid mutation_testing policy")
    disabled = cfg.get("disabled", {})
    if (not isinstance(disabled, dict) or set(disabled) - SENSORS or
            any(not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 200
                for reason in disabled.values())):
        raise Hold("opt-outs require a specific sensor and a short justification")
    return {
        "schema": 1,
        "disabled": disabled,
        "max_complexity": cfg["max_complexity"],
        "max_fan_out": max_fan_out,
        "min_clone_statements": min_clone,
        "blocking_on_new_regressions": blocking,
        "exemptions": clean_exemptions,
        "branch_coverage": branch_cov,
        "mutation_testing": mutation,
    }


def _managed_bundle_files(root, tree):
    """Return ONLY verified managed ci/ files matching both allowlist and .ci-bundle.json SHA-256."""
    if ".ci-bundle.json" not in tree or tree[".ci-bundle.json"][0] != "100644":
        return set()
    try:
        lock = json.loads(get_blob(root, tree, ".ci-bundle.json"))
        files = lock.get("files")
        if not isinstance(files, dict):
            return set()
        verified = set()
        for name, digest in files.items():
            if (isinstance(name, str) and MANAGED_BLOB.fullmatch(name)
                    and isinstance(digest, str) and HEX.fullmatch(digest)
                    and name in tree and tree[name][0] in {"100644", "100755"}):
                if sha256(get_blob(root, tree, name)) == digest:
                    verified.add(name)
        return verified
    except (ValueError, Hold):
        return set()


def _load_python_asts(root, tree, cache):
    managed = _managed_bundle_files(root, tree)
    parsed = {}
    count, total_bytes = 0, 0
    for name in sorted(tree):
        row = tree[name]
        if not name.endswith(".py") or name in managed or row[0] not in {"100644", "100755"}:
            continue
        count += 1
        key = (name, row)
        cached = cache.get(key)
        if cached is None:
            blob = get_blob(root, tree, name)
            size, module = len(blob), None
        else:
            size, module = cached
        total_bytes += size
        if count > MAX_PY_FILES or total_bytes > MAX_PY_BYTES:
            raise Hold("Python maintainability input exceeds size limits")
        if cached is None:
            try:
                encoding, _ = detect_encoding(BytesIO(blob).readline)
                module = ast.parse(blob.decode(encoding), filename=name)
            except (SyntaxError, UnicodeError, LookupError) as exc:
                raise Hold("Python maintainability input could not be parsed") from exc
            cache[key] = size, module
        if module is not None:
            parsed[name] = module
    return parsed


def _mccabe_complexity(node):
    score = 1
    for child in ast.walk(node):
        if isinstance(child, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler,
                              ast.With, ast.AsyncWith, ast.IfExp, ast.Match)):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += max(0, len(child.values) - 1)
        elif isinstance(child, ast.comprehension):
            score += 1 + len(child.ifs)
        elif isinstance(child, ast.match_case) and child.guard is not None:
            score += 1
    return score


def _iter_functions(mod):
    """Yield (qualname, node) for all functions/methods with class/scope qualification."""
    def visit(body, prefix):
        for stmt in body:
            if isinstance(stmt, ast.ClassDef):
                yield from visit(stmt.body, f"{prefix}{stmt.name}.")
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qname = f"{prefix}{stmt.name}"
                yield qname, stmt
                yield from visit(stmt.body, f"{qname}.")
    yield from visit(mod.body, "")


def _collect_complexity(asts, max_complexity):
    findings = {}
    for path, mod in asts.items():
        for qname, node in _iter_functions(mod):
            score = _mccabe_complexity(node)
            if score > max_complexity:
                key = ("complexity", path, qname)
                findings[key] = {
                    "id": f"complexity:{path}:{qname}",
                    "check": "complexity",
                    "file": path,
                    "symbol": qname,
                    "line": int(node.lineno),
                    "policy_ref": f"{POLICY_PATH}#max_complexity",
                    "detail": f"McCabe complexity {score} exceeds threshold {max_complexity}",
                    "score": score,
                    "remediation": (
                        f"Extract cohesive helpers from '{qname}' in {path} to reduce branching "
                        f"complexity to <= {max_complexity}."
                    ),
                }
    return findings


def _normalize_stmt(stmt):
    """Produce a structure-preserving AST token string ignoring variable/constant names."""
    parts = [type(stmt).__name__]
    for field, val in ast.iter_fields(stmt):
        if field in ("ctx", "lineno", "col_offset", "end_lineno", "end_col_offset", "type_comment"):
            continue
        if isinstance(stmt, ast.Name) and field == "id":
            parts.append("$VAR")
        elif isinstance(stmt, ast.arg) and field == "arg":
            parts.append("$ARG")
        elif isinstance(stmt, ast.Constant) and field == "value":
            parts.append(f"$LIT:{type(val).__name__}")
        elif isinstance(val, ast.AST):
            parts.append(_normalize_stmt(val))
        elif isinstance(val, list):
            parts.append("[" + ",".join(_normalize_stmt(x) if isinstance(x, ast.AST) else str(x) for x in val) + "]")
        elif field not in ("name", "attr"):
            parts.append(f"{field}={val}")
    return "(" + " ".join(parts) + ")"


def _is_docstring(stmt):
    return (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str))


def _collect_duplication(asts, min_stmts):
    buckets = defaultdict(list)
    for path, mod in asts.items():
        for qname, node in _iter_functions(mod):
            body = [s for s in node.body if not _is_docstring(s)]
            if len(body) < min_stmts:
                continue
            norm = [_normalize_stmt(s) for s in body]
            for i in range(0, len(norm) - min_stmts + 1):
                sig = hashlib.sha256("\n".join(norm[i:i + min_stmts]).encode("utf-8")).hexdigest()[:16]
                buckets[sig].append((path, qname, int(body[i].lineno)))
    findings = {}
    for sig, occs in sorted(buckets.items()):
        # Distinct functions/files only (avoid sliding-window self-overlap in one function).
        unique_sites = {}
        for path, sym, line in occs:
            unique_sites.setdefault((path, sym), line)
        if len(unique_sites) < 2:
            continue
        ordered = sorted((p, s, ln) for (p, s), ln in unique_sites.items())
        primary = ordered[0]
        peer = ordered[1]
        key = ("duplication", peer[0], peer[1], sig)
        findings[key] = {
            "id": f"duplication:{peer[0]}:{peer[1]}:{sig}",
            "check": "duplication",
            "file": peer[0],
            "symbol": peer[1],
            "line": peer[2],
            "policy_ref": f"{POLICY_PATH}#min_clone_statements",
            "detail": (
                f"Structural duplicate ({min_stmts}+ statements, hash {sig}) matches "
                f"{primary[0]}:{primary[1]} (line {primary[2]})"
            ),
            "remediation": (
                f"Extract the shared logic between {primary[0]}:{primary[1]} and {peer[0]}:{peer[1]} "
                "into one project-owned helper if both share the same domain abstraction."
            ),
        }
    return findings


def _module_name(path):
    p = path.removeprefix("src/").removesuffix(".py")
    if p.endswith("/__init__"):
        p = p.removesuffix("/__init__")
    return p.replace("/", ".")


def _tarjan_cycles(graph):
    index = 0
    indices = {}
    lowlink = {}
    stack = []
    on_stack = set()
    sccs = []

    def strongconnect(v):
        nonlocal index
        indices[v] = lowlink[v] = index
        index += 1
        stack.append(v)
        on_stack.add(v)
        for w in sorted(graph.get(v, ())):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                sccs.append(sorted(comp))

    for node in sorted(graph):
        if node not in indices:
            strongconnect(node)
    return sccs


def _collect_coupling(asts, max_fan_out):
    mod_to_path = {_module_name(p): p for p in asts}
    known_mods = set(mod_to_path)
    edges = {m: set() for m in known_mods}
    for path, tree in asts.items():
        mod = _module_name(path)
        pkg = mod if path.endswith("/__init__.py") else (mod.rsplit(".", 1)[0] if "." in mod else "")
        for node in ast.walk(tree):
            targets = []
            if isinstance(node, ast.Import):
                targets = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level and pkg:
                    parts = pkg.split(".")
                    base_parts = parts[: max(0, len(parts) - (node.level - 1))]
                    prefix = ".".join(base_parts)
                    if node.module:
                        targets.append(f"{prefix}.{node.module}" if prefix else node.module)
                    else:
                        for alias in node.names:
                            targets.append(f"{prefix}.{alias.name}" if prefix else alias.name)
                elif node.module:
                    targets.append(node.module)
                    for alias in node.names:
                        targets.append(f"{node.module}.{alias.name}")
            for t in targets:
                cand = t
                while cand:
                    if cand in known_mods and cand != mod:
                        edges[mod].add(cand)
                        break
                    if "." not in cand:
                        break
                    cand = cand.rsplit(".", 1)[0]

    fan_in = defaultdict(int)
    for src, dsts in edges.items():
        for dst in dsts:
            fan_in[dst] += 1

    findings = {}
    advisories = []
    for mod in sorted(known_mods):
        ce = len(edges[mod])
        ca = fan_in[mod]
        path = mod_to_path[mod]
        if ce > max_fan_out:
            key = ("coupling", path, mod)
            findings[key] = {
                "id": f"coupling:fan_out:{mod}",
                "check": "coupling",
                "file": path,
                "symbol": mod,
                "line": 1,
                "policy_ref": f"{POLICY_PATH}#max_fan_out",
                "detail": f"Internal fan-out {ce} (fan-in {ca}) exceeds max_fan_out {max_fan_out}",
                "remediation": (
                    f"Split '{mod}' ({path}) along domain seams or invert dependencies so internal "
                    f"fan-out stays <= {max_fan_out}."
                ),
            }
        elif ce >= max(3, max_fan_out - 1) and (ca + ce) > 0:
            instability = round(ce / (ca + ce), 2)
            if instability >= 0.85:
                advisories.append({
                    "id": f"coupling:instability:{mod}",
                    "category": "advisory",
                    "check": "coupling",
                    "file": path,
                    "symbol": mod,
                    "line": 1,
                    "policy_ref": f"{POLICY_PATH}#max_fan_out",
                    "detail": f"High instability {instability} (fan-out {ce}, fan-in {ca})",
                    "remediation": f"Monitor outbound dependencies in '{mod}' before adding further imports.",
                })

    for comp in _tarjan_cycles(edges):
        cycle_id = " -> ".join(comp)
        anchor = comp[0]
        path = mod_to_path[anchor]
        key = ("coupling", "cycle", cycle_id)
        findings[key] = {
            "id": f"coupling:cycle:{anchor}",
            "check": "coupling",
            "file": path,
            "symbol": cycle_id,
            "line": 1,
            "policy_ref": f"{POLICY_PATH}#coupling",
            "detail": f"Cyclic internal module dependency detected: {cycle_id}",
            "remediation": f"Break the import cycle ({cycle_id}) by extracting shared types into a leaf module.",
        }
    return findings, advisories


def _is_exempt(item, exemptions):
    for ex in exemptions:
        if ex["check"] == item["check"] and ex["file"] == item["file"] and ex["symbol"] == item["symbol"]:
            return ex
    return None


def policy_for(root, base_tree):
    raw = (get_blob(root, base_tree, POLICY_PATH) if POLICY_PATH in base_tree
           else b'{"schema":1,"max_complexity":10}')
    if len(raw) > 16384:
        raise Hold("oversized maintainability policy")
    return parse_policy(raw)


def analyze_revisions(root, base, head, cfg, *, trees=None):
    """Compare head against trusted base and return the common maintainability report."""
    base_tree, head_tree = trees or (tracked(root, base), tracked(root, head))
    # Reuse exact Git blobs only within this comparison. Each tree still
    # applies its own managed-file exclusions and input limits.
    cache = {}
    base_asts = _load_python_asts(root, base_tree, cache)
    head_asts = _load_python_asts(root, head_tree, cache)

    base_all = {}
    head_all = {}
    base_all.update(_collect_complexity(base_asts, cfg["max_complexity"]))
    head_all.update(_collect_complexity(head_asts, cfg["max_complexity"]))
    base_all.update(_collect_duplication(base_asts, cfg["min_clone_statements"]))
    head_all.update(_collect_duplication(head_asts, cfg["min_clone_statements"]))
    base_coup, _ = _collect_coupling(base_asts, cfg["max_fan_out"])
    head_coup, advisories = _collect_coupling(head_asts, cfg["max_fan_out"])
    base_all.update(base_coup)
    head_all.update(head_coup)

    blocking = []
    new_regressions = []
    acknowledged_debt = []
    unverified = []

    for key, item in sorted(head_all.items(), key=lambda kv: kv[1]["id"]):
        ex = _is_exempt(item, cfg["exemptions"])
        if ex is not None:
            acknowledged_debt.append(item | {"category": "acknowledged_debt", "exemption_ticket": ex["ticket"]})
        elif key in base_all:
            acknowledged_debt.append(item | {"category": "acknowledged_debt", "baseline_status": "unchanged-from-base"})
        else:
            if cfg["blocking_on_new_regressions"]:
                blocking.append(item | {"category": "blocking_violation"})
            else:
                new_regressions.append(item | {"category": "new_regression"})

    unverified.extend([
        dict(check="branch_coverage", policy_ref=POLICY_PATH, status="not_collected",
             reason="use the quality sidecar from isolated verification"),
        dict(check="mutation_testing", policy_ref=POLICY_PATH, status="on_demand",
             reason="requires a targeted, isolated mutation run"),
    ])

    return {
        "schema": 1,
        "base": base,
        "head": head,
        "policy_ref": POLICY_PATH,
        "summary": {
            "blocking_violations": len(blocking),
            "new_regressions": len(new_regressions),
            "acknowledged_debt": len(acknowledged_debt),
            "advisory_findings": len(advisories),
            "unverified_checks": len(unverified),
        },
        "blocking_violations": blocking[:MAX_FINDINGS],
        "new_regressions": new_regressions[:MAX_FINDINGS],
        "acknowledged_debt": acknowledged_debt[:MAX_FINDINGS],
        "advisory_findings": advisories[:MAX_FINDINGS],
        "unverified_checks": unverified,
    }
