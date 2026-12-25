"""Strict handoff validation. Pass a trusted metadata record, never candidate commands."""
import argparse
import json
import os
import re
import sys
from pathlib import Path

from common import HEX, SHA, Hold, git, object_keys, read_json, tracked
from fitness import POLICIES
from verification import FULL_REASONS, NOT_APPLICABLE_REASONS, OPTIONAL, PROFILES, selection

REPOSITORY = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
JOB = re.compile(r"[a-z][a-z0-9_-]{0,79}")
FIELDS = "repo event pr run job attempt head base checkout tree policy"


def checked_identity(record):
    if not object_keys(record, FIELDS):
        raise Hold("invalid run identity")
    for k in ("head", "base", "checkout", "tree"):
        if not isinstance(record[k], str) or not SHA.fullmatch(record[k]):
            raise Hold("invalid revision")
    if (record["checkout"] != record["head"] or not isinstance(record["policy"], str)
            or not HEX.fullmatch(record["policy"])):
        raise Hold("invalid checkout or policy")
    if record["event"] == "local":
        if any(record[k] is not None for k in ("repo", "pr", "run", "job", "attempt")):
            raise Hold("unexpected local metadata")
        return record
    if (record["event"] not in ("push", "pull_request")
            or not isinstance(record["repo"], str) or not REPOSITORY.fullmatch(record["repo"])
            or not isinstance(record["job"], str) or not JOB.fullmatch(record["job"])):
        raise Hold("unexpected Forgejo metadata")
    for k in ("run", "attempt", "pr"):
        n = record[k]
        if k == "pr" and record["event"] == "push" and n is None:
            continue
        if k == "pr" and record["event"] == "push" or type(n) is not int or not 0 < n < 2**53:
            raise Hold("invalid run number")
    return record


def identity(base, head, tree, policy, forgejo):
    info = dict(repo=None, event="local", pr=None, run=None, job=None, attempt=None,
                base=base, head=head, checkout=head, tree=tree, policy=policy)
    if forgejo:
        e = os.environ
        event = e["GITHUB_EVENT_NAME"]
        payload = read_json(Path(e["GITHUB_EVENT_PATH"]), 8 * 1024 * 1024)
        if event == "pull_request":
            pr = payload["pull_request"]
            observed = (pr["base"]["sha"], pr["head"]["sha"])
            info["pr"] = pr["number"]
        elif event == "push":
            prior = payload["before"]
            if prior == "0" * 40:
                if payload["ref"] == "refs/heads/main":
                    raise Hold("default branch bootstrap has no comparison")
                # Resolved by the adapter against current main before running code.
                prior = e["NORTHLIFT_EVENT_BASE"]
            observed = (prior, payload["after"])
        else:
            raise Hold("unsupported event")
        if observed != (base, head) or payload["repository"]["full_name"] != e["GITHUB_REPOSITORY"]:
            raise Hold("run does not match event")
        info.update(repo=e["GITHUB_REPOSITORY"], event=event, run=int(e["GITHUB_RUN_ID"]),
                    job=e["GITHUB_JOB"], attempt=int(e["GITHUB_RUN_ATTEMPT"]))
    return checked_identity(info)


def validated_checks(report, root=None):
    if not isinstance(report, dict) or type(report.get("schema")) is not int:
        raise Hold("invalid verification report")
    schema = report["schema"]
    fields = "schema run profile checks policy_changed outcome"
    if schema == 2:
        fields += " selection seconds"
    if schema not in (1, 2) or not object_keys(report, fields) or type(report["policy_changed"]) is not bool:
        raise Hold("invalid verification report")
    profile, checks = report["profile"], report["checks"]
    if not isinstance(profile, str) or profile not in PROFILES or not isinstance(checks, dict):
        raise Hold("invalid check results")
    run = checked_identity(report["run"])
    allowed = set(PROFILES[profile])
    optional = OPTIONAL.get(profile)
    if root is not None:
        git(root, "merge-base", "--is-ancestor", run["base"], run["head"])
        if git(root, "rev-parse", run["head"] + "^{tree}").decode().strip() != run["tree"]:
            raise Hold("verification tree mismatch")
        if optional and POLICIES[optional] in tracked(root, run["base"]).keys() | tracked(root, run["head"]).keys():
            allowed.add(optional)
        if set(checks) != allowed:
            raise Hold("incomplete verification report")
    elif not allowed <= checks.keys() or checks.keys() - allowed - ({optional} if optional else set()):
        raise Hold("incomplete verification report")
    valid = {"pass", "fail", "unverified"}
    if schema == 2:
        valid.add("not-applicable")
        reasons, seconds = report["selection"], report["seconds"]
        if (not isinstance(reasons, dict) or reasons.keys() != checks.keys() or not isinstance(seconds, dict)
                or seconds.keys() - checks.keys() or any(not isinstance(r, str) for r in reasons.values())
                or any(type(t) not in (float, int) or not 0 <= t <= 3600 for t in seconds.values())):
            raise Hold("invalid selection or timing evidence")
        omitted = {name for name, state in checks.items() if state == "not-applicable"}
        if omitted:
            if (root is None or reasons != selection(root, run["base"], run["head"], profile)
                    or omitted != {name for name, reason in reasons.items() if reason in NOT_APPLICABLE_REASONS}):
                raise Hold("not-applicable checks need matching Git evidence")
        elif len(set(reasons.values())) != 1 or not set(reasons.values()) <= FULL_REASONS:
            raise Hold("invalid full verification selection")
        if omitted & seconds.keys() or any(
                state in ("pass", "fail") and name not in seconds for name, state in checks.items()):
            raise Hold("missing execution timing")
    if any(not isinstance(state, str) or state not in valid for state in checks.values()):
        raise Hold("invalid check status")
    outcome = ("unverified" if "unverified" in checks.values() else
               "fail" if "fail" in checks.values() else "pass")
    if outcome != report["outcome"]:
        raise Hold("inconsistent outcome")
    return checks


def handoff(report, trusted, repair_round, root=None):
    if type(repair_round) is not int or repair_round not in (1, 2, 3):
        raise Hold("repair limit")
    checks = validated_checks(report, root)
    if report["outcome"] not in ("fail", "unverified") or report["profile"] == "fixture":
        raise Hold("invalid repair outcome")
    observed = checked_identity(report["run"])
    if observed != checked_identity(trusted) or observed["event"] == "local":
        raise Hold("stale or untrusted result")
    profile = report["profile"]
    return {"schema": 1, "head": observed["head"], "base": observed["base"],
            "repair_round": repair_round, "policy_changed": report["policy_changed"],
            "failed_checks": sorted(k for k, v in checks.items() if v == "fail"),
            "unverified_checks": sorted(k for k, v in checks.items() if v == "unverified"),
            "reproduction_id": profile + "/check"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("trusted_metadata", type=Path)
    parser.add_argument("--repair-round", type=int, required=True)
    parser.add_argument("--repo", type=Path, help="independently fetched Git objects for proportional receipts")
    args = parser.parse_args()
    try:
        print(json.dumps(handoff(read_json(args.report, 8192), read_json(args.trusted_metadata, 4096),
                                 args.repair_round, args.repo), sort_keys=True))
        return 0
    except (Hold, ValueError, TypeError, KeyError, OSError):
        print("report withheld", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
