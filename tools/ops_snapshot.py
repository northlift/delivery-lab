#!/usr/bin/env python3
"""Plan, import and read scoped Prometheus evidence offline. Never contacts a backend."""
import argparse
import json
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
from common import Hold, SHA, object_keys, read_json
from safe_files import private

SERVICE = re.compile(r"[a-z][a-z0-9_-]{0,63}")
STEP = 5
LOOKBACK = 10
MAX_WINDOW = 600


def identity(service, revision):
    if (not isinstance(service, str) or not SERVICE.fullmatch(service)
            or not isinstance(revision, str) or not SHA.fullmatch(revision)):
        raise Hold("exact service and revision required")
    return {"service": service, "revision": revision}


def window(start, end, deployed):
    if (not all(type(x) is int for x in (start, end, deployed)) or not 0 < start < end <= time.time()
            or not 0 <= deployed <= end or not STEP * 2 <= end - start <= MAX_WINDOW
            or (end - start) % STEP):
        raise Hold("invalid observation window")
    return dict(start=start, end=end, deployment_observed=deployed)


def plan(grant):
    if (not object_keys(grant, "schema scope service revision start end expires deployment_observed")
            or type(grant["schema"]) is not int or grant["schema"] != 1 or grant["scope"] != "sandbox"
            or type(grant["expires"]) is not int or not time.time() < grant["expires"]):
        raise Hold("a valid, unexpired sandbox grant is required")
    bounds = window(grant["start"], grant["end"], grant["deployment_observed"])
    labels = identity(grant["service"], grant["revision"])
    selector = 'service="{service}",revision="{revision}"'.format(**labels)
    expression = f"min by (service, revision) (northlift_ready{{{selector}}})"
    return dict(query=expression, start=bounds["start"], end=bounds["end"], step=STEP,
                timeout="2s", lookback_delta=f"{LOOKBACK}s")


def unwrap(obj, labels):
    if obj.get("status") != "success" or obj.get("warnings") or obj["data"]["resultType"] != "matrix":
        raise Hold("incomplete sandbox query")
    series = obj["data"]["result"]
    if (not isinstance(series, list) or len(series) != 1 or series[0]["metric"] != labels
            or "histograms" in series[0]):
        raise Hold("no unique series for the intended service and revision")
    values = series[0]["values"]
    if not isinstance(values, list) or len(values) > MAX_WINDOW // STEP + 1:
        raise Hold("invalid readiness samples")
    return [[stamp, {"0": 0, "1": 1}[value]] for stamp, value in values]


def validated(snapshot, labels):
    if (not object_keys(snapshot, "schema scope service revision start end deployment_observed readiness")
            or type(snapshot["schema"]) is not int or snapshot["schema"] != 1
            or snapshot["scope"] != "sandbox"
            or any(snapshot[k] != v for k, v in labels.items())):
        raise Hold("receipt scope or revision does not match")
    start, end = snapshot["start"], snapshot["end"]
    window(start, end, snapshot["deployment_observed"])
    rows = snapshot["readiness"]
    if (not isinstance(rows, list) or not 1 <= len(rows) <= MAX_WINDOW // STEP + 1
            or any(not isinstance(row, list) or len(row) != 2 or type(row[0]) is not int
                   or not start <= row[0] <= end or (row[0] - start) % STEP
                   or type(row[1]) is not int or row[1] not in (0, 1) for row in rows)
            or [r[0] for r in rows] != sorted({r[0] for r in rows})):
        raise Hold("invalid readiness samples")
    return snapshot


def import_snapshot(grant, raw):
    plan(grant)  # Same selectors and bounded window as the operator query plan.
    labels = identity(grant["service"], grant["revision"])
    return validated(dict(schema=1, scope="sandbox", **labels,
                          **window(grant["start"], grant["end"], grant["deployment_observed"]),
                          readiness=unwrap(raw, labels)), labels)


def result(snapshot):
    # Evaluate only a complete sample grid wholly after the independently observed
    # deployment. Never call an empty, partial or stale window healthy.
    fresh = 0 <= time.time() - snapshot["end"] <= 60
    after = 0 < snapshot["deployment_observed"] <= snapshot["start"] - LOOKBACK
    complete = [r[0] for r in snapshot["readiness"]] == list(range(snapshot["start"], snapshot["end"] + 1, STEP))
    state = "unverified"
    if fresh and after and any(not r[1] for r in snapshot["readiness"]):
        state = "not-ready"
    elif fresh and after and complete:
        state = "ready-in-window"
    return dict(outcome="observed", post_deploy=state, snapshot=snapshot, complete=complete)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("plan-sandbox").add_argument("--grant", type=Path, required=True)
    load = sub.add_parser("import-sandbox")
    load.add_argument("--grant", type=Path, required=True)
    load.add_argument("--response", type=Path, required=True)
    read = sub.add_parser("read")
    read.add_argument("--snapshot", type=Path, required=True)
    read.add_argument("--service", required=True)
    read.add_argument("--revision", required=True)
    read.add_argument("--require-ready", action="store_true")
    args = parser.parse_args()
    try:
        if args.action != "read":
            grant = read_json(private(args.grant), 4096)
            # Native capture is deliberately outside this executable and must be
            # conducted only on the independently scoped sandbox backend.
            out = plan(grant) if args.action == "plan-sandbox" else import_snapshot(
                grant, read_json(private(args.response), 65536))
            print(json.dumps(out, sort_keys=True))
            return 0
        observation = result(validated(read_json(args.snapshot, 16384), identity(args.service, args.revision)))
        print(json.dumps(observation, sort_keys=True))
        return int(args.require_ready and observation["post_deploy"] != "ready-in-window")
    except (Hold, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        print('{"outcome":"unverified"}')
        return 1


if __name__ == "__main__":
    sys.exit(main())
