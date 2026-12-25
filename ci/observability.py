"""Small worktree-local sensor: bounded structured events, no collector or socket."""
from collections import Counter, deque
from contextlib import contextmanager
import fcntl
import json
import math
import os
from pathlib import Path
import re
import selectors
import subprocess
from tempfile import NamedTemporaryFile
import time
import uuid

from common import Hold, git, object_keys, read_json, sha256, text

NAME = re.compile(r"[a-z][a-z0-9_-]{0,47}")
ACTIONS = ("run", "verify")
LIFECYCLE = {"starting", "ready", "finished", "startup-not-ready", "compose-startup-failed", "probe-failed"}
CAPACITY = 96


def named(value):
    return isinstance(value, str) and bool(NAME.fullmatch(value))


def settings(config):
    if "observability" not in config:
        return None
    opts = config["observability"]
    if (not object_keys(opts, "service events") or not named(opts["service"])
            or not isinstance(opts["events"], list) or len(opts["events"]) > 24
            or any(not named(e) or e in LIFECYCLE for e in opts["events"])
            or (config["profile"] == "compose-service"
                and opts["service"] != config.get("runtime", {}).get("service"))):
        raise Hold("observability requires a service and an allowlist of event IDs")
    return opts


def location(root):
    directory = Path(text(git(root, "rev-parse", "--absolute-git-dir")))
    common = git(root, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
    return directory, {"project": sha256(common), "worktree": sha256(os.fsencode(directory)),
                       "head_at_start": text(git(root, "rev-parse", "HEAD"))}


def paths(directory, action):
    if action not in ACTIONS:
        raise Hold("unsupported observation source")
    return directory / f"northlift-{action}-events.json", directory / f"northlift-{action}-events.lock"


@contextmanager
def locked(path, *, exclusive=True):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


class Evidence:
    def __init__(self, identity, path, action, opts):
        self.path = path
        self.events = deque(maxlen=CAPACITY)
        self.allowed = set(opts["events"])
        self.last_write = 0
        self.allow_ready = False
        self.ready = False
        self.bucket, self.count = 0, 0
        self.state = dict(identity, schema=1, invocation=uuid.uuid4().hex, service=opts["service"],
                          action=action, start=time.time(), end=None, revision_status="unverified-live-files",
                          status="running", exit_code=None, dropped=0, evidence="local-runtime")
        self.add("starting")
        self.flush(force=True)

    def add(self, event, **fields):
        now = time.time()
        if len(self.events) == CAPACITY:
            self.state["dropped"] += 1
        self.events.append(dict(event=event, time=now, **fields))

    def flush(self, force=False):
        now = time.monotonic()
        if not force and now - self.last_write < 0.25:
            return
        with NamedTemporaryFile(dir=self.path.parent, prefix="northlift-events-", delete=False) as stream:
            tmp = Path(stream.name)
            try:
                stream.write(json.dumps(dict(self.state, events=list(self.events)), allow_nan=False).encode())
                stream.flush()
                tmp.replace(self.path)
            finally:
                tmp.unlink(missing_ok=True)
        self.last_write = now

    def accept(self, line):
        """Extract only finite classifications; reject payloads rather than redact text."""
        try:
            value = json.loads(line)
        except (ValueError, UnicodeError, RecursionError):
            return
        if not isinstance(value, dict) or not named(value.get("event")):
            return
        event = value["event"]
        if (self.allow_ready and not self.ready and event == "ready" and object_keys(value, "event port")
                and type(value["port"]) is int and 1 <= value["port"] <= 65535):
            self.ready = True
            self.add(event, port=value["port"])
            print(f"App reported ready at http://127.0.0.1:{value['port']}", flush=True)
            return
        if event not in self.allowed or value.keys() - {"event", "status"}:
            return
        status = value.get("status")
        if "status" in value and (type(status) is not int or not 100 <= status <= 599):
            return
        bucket = int(time.monotonic())
        if self.bucket != bucket:
            self.bucket, self.count = bucket, 0
        self.count += 1
        if self.count > 24:
            self.state["dropped"] += 1
            return
        self.add(event, **({"status": status} if status is not None else {}))

    def finish(self, code):
        self.add("finished")
        self.state.update(end=time.time(), exit_code=code,
                          status="stopped" if code >= 128 else "exited" if code == 0 else "unsuccessful")
        self.flush(force=True)


def observe_process(proc, evidence, timeout, require_ready):
    """Read only whole, bounded lines. Never echo raw child output."""
    begin = time.monotonic()
    stream = proc.stdout
    os.set_blocking(stream.fileno(), False)
    evidence.allow_ready = require_ready
    line, discard = bytearray(), False

    def consume(chunk):
        nonlocal discard
        parts = chunk.split(b"\n")
        for part in parts[:-1]:
            if not discard and len(line) + len(part) <= 2048:
                line.extend(part)
                evidence.accept(line)
            line.clear()
            discard = False
        if len(line) + len(parts[-1]) > 2048:
            line.clear()
            discard = True
        if not discard:
            line.extend(parts[-1])

    with selectors.DefaultSelector() as selection:
        selection.register(stream, selectors.EVENT_READ)
        while True:
            elapsed = time.monotonic() - begin
            if require_ready and not evidence.ready and elapsed >= 20:
                evidence.add("startup-not-ready")
                raise Hold("no structured ready event within 20 seconds")
            if timeout is not None and elapsed >= timeout:
                raise subprocess.TimeoutExpired(proc.args, timeout)
            for _, _ in selection.select(0.1):
                block = os.read(stream.fileno(), 8192)
                if block:
                    consume(block)
                else:
                    selection.unregister(stream)
            if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None:
                # A finite drain; descendants may still hold the pipe or emit output.
                for _ in range(32):
                    try:
                        block = os.read(stream.fileno(), 8192)
                    except BlockingIOError:
                        break
                    if not block:
                        break
                    consume(block)
                if require_ready and not evidence.ready:
                    evidence.add("startup-not-ready")
                    raise Hold("application exited without a structured ready event")
                break
            evidence.flush()
    evidence.flush(force=True)


def timestamp(value):
    return type(value) in (float, int) and 0 < value < 2**48 and math.isfinite(value)


def check_snapshot(state, allowed):
    keys = ("project worktree head_at_start schema invocation service action start end revision_status "
            "status exit_code dropped evidence events")
    if (not object_keys(state, keys) or type(state["schema"]) is not int or state["schema"] != 1
            or not isinstance(state["invocation"], str) or not re.fullmatch(r"[0-9a-f]{32}", state["invocation"])
            or state["evidence"] != "local-runtime" or not timestamp(state["start"])
            or (state["end"] is not None and not timestamp(state["end"]))
            or state["revision_status"] != "unverified-live-files" or type(state["dropped"]) is not int
            or not 0 <= state["dropped"] < 2**53
            or state["status"] not in ("running", "exited", "stopped", "unsuccessful")
            or (state["exit_code"] is not None and (type(state["exit_code"]) is not int
                                                   or not -255 <= state["exit_code"] <= 255))
            or not isinstance(state["events"], list) or len(state["events"]) > CAPACITY):
        raise Hold("invalid observation snapshot")
    for row in state["events"]:
        if (not isinstance(row, dict) or not timestamp(row.get("time")) or not named(row.get("event"))
                or row["event"] not in allowed | LIFECYCLE or row.keys() - {"time", "event", "status", "port"}
                or ("status" in row and (type(row["status"]) is not int or not 100 <= row["status"] <= 599))
                or ("port" in row and (row["event"] != "ready" or type(row["port"]) is not int
                                       or not 1 <= row["port"] <= 65535))):
            raise Hold("invalid observation event")


def query(root, config, kind, action, seconds, limit):
    opts = settings(config)
    if not opts:
        return {"status": "disabled"}
    if kind == "traces":
        return {"status": "unsupported", "kind": "traces"}
    directory, identity = location(root)
    path, lock = paths(directory, action)
    if path.is_symlink() or not path.is_file():
        return {"status": "unverified", "reason": "no local observation"}
    state = read_json(path, 24576)
    check_snapshot(state, set(opts["events"]))
    if (any(state.get(k) != v for k, v in identity.items())
            or state.get("service") != opts["service"] or state.get("action") != action):
        return {"status": "unverified", "reason": "observation does not match the current worktree and revision"}
    was_running = state["status"] == "running"
    if was_running:
        try:
            with locked(lock, exclusive=False):
                # A final snapshot may have replaced the one just read. Re-read on the next query.
                state["status"] = "interrupted-or-finished"
        except BlockingIOError:
            pass
    until = time.time()
    since = until - seconds
    rows = [r for r in state.pop("events") if since <= r["time"] <= until]
    result = {"status": "observed" if rows and state["status"] != "interrupted-or-finished" else "unverified",
              "window": {"since": since, "until": until}, "runtime": state,
              "partial": bool(state["dropped"]) or (kind == "logs" and len(rows) > limit)}
    if kind == "metrics":
        result["retained_event_counts"] = dict(Counter(row["event"] for row in rows))
    else:
        result["events"] = rows[-limit:]
    return result
