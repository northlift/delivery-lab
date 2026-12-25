"""Worktree-local OpenTelemetry collection via official otelcol and bounded query engine.

Uses the pinned official OpenTelemetry Collector (`otelcol`) accepting OTLP/HTTP
(Protobuf and JSON, with gzip) and OTLP/gRPC on ephemeral local endpoints,
exporting OTLP JSONL to a private per-worktree scratch spool that is ingested,
redacted, cardinality-bounded, and persisted to a mode-0600 worktree snapshot.
"""
from collections import defaultdict, deque
from contextlib import contextmanager
import json
import math
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory, TemporaryFile
import threading
import time
import uuid

from common import SOURCE, TOOLS, Hold, object_keys, read_json, sha256
from observability import ACTIONS, NAME, location, locked, named

MAX_LINE_BYTES = 1024 * 1024
MAX_SPANS = 512
MAX_METRICS = 512
MAX_LOGS = 512
MAX_ATTRS = 24
MAX_STR_LEN = 256
MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
PROTOCOLS = ("http/protobuf", "http/json", "grpc")

SENSITIVE_KEY = re.compile(
    r"(?:password|passwd|pwd|secret|token|auth(?:orization)?|cookie|"
    r"api[_-]?key|credential|private[_-]?key|session[_-]?id|bearer|ssn|jwt|db\.statement)",
    re.IGNORECASE,
)
SENSITIVE_VALUE_PATTERNS = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}"),
    re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{6,}"),
    re.compile(r"(?i)\b(?:password|passwd|secret|token|api[_-]?key)\s*[=:]\s*[^\s,;\"'&]+"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|glpat|sk|pk)_[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b"),
    re.compile(r"://[^/\s:@]+:[^/\s@]+@"),
)
TRACE_ID_RE = re.compile(r"[0-9a-fA-F]{16,32}")
SPAN_ID_RE = re.compile(r"[0-9a-fA-F]{8,16}")
SEVERITY_ORDER = {"TRACE": 1, "DEBUG": 5, "INFO": 9, "WARN": 13, "ERROR": 17, "FATAL": 21}


def otel_settings(config):
    """Validate optional OTel observability configuration."""
    opts = config.get("observability")
    if not isinstance(opts, dict) or opts.get("mode") != "otel":
        return None
    allowed_keys = {"mode", "service", "components", "events", "backend", "protocol"}
    if set(opts) - allowed_keys or not named(opts.get("service")):
        raise Hold("otel observability requires mode='otel' and a valid service name")
    components = opts.get("components", [opts["service"]])
    if (not isinstance(components, list) or not 1 <= len(components) <= 16
            or any(not named(c) for c in components)):
        raise Hold("otel observability components must be 1-16 valid identifiers")
    events = opts.get("events", [])
    if not isinstance(events, list) or len(events) > 24 or any(not named(e) for e in events):
        raise Hold("otel observability events must be up to 24 valid identifiers")
    raw_backend = opts.get("backend", "otelcol")
    if raw_backend not in ("otelcol", "local-otlp"):
        raise Hold("otel observability backend must be otelcol (or deprecated local-otlp)")
    protocol = opts.get("protocol", "http/protobuf")
    if protocol not in PROTOCOLS:
        raise Hold(f"otel observability protocol must be one of {', '.join(PROTOCOLS)}")
    if config["profile"] == "compose-service" and opts["service"] != config.get("runtime", {}).get("service"):
        raise Hold("otel observability service must match Compose runtime service")
    return {
        "mode": "otel",
        "service": opts["service"],
        "components": list(dict.fromkeys(components)),
        "events": events,
        "backend": "otelcol",
        "protocol": protocol,
    }


def otel_paths(directory, action):
    if action not in ACTIONS:
        raise Hold("unsupported observation source")
    return directory / f"northlift-{action}-otel.json", directory / f"northlift-{action}-otel.lock"


def redact_text(value):
    # Redact bounded raw text BEFORE final truncation so secrets straddling offset 256 are never leaked partially.
    text = str(value)[:4096]
    for pattern in SENSITIVE_VALUE_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text[:MAX_STR_LEN]


def decode_any_value(raw, depth=0):
    """Decode OTLP AnyValue JSON into a sanitized primitive/bounded value."""
    if depth > 4:
        return "[TRUNCATED]"
    if not isinstance(raw, dict):
        return raw
    if "stringValue" in raw:
        return redact_text(raw["stringValue"])
    if "intValue" in raw:
        try:
            return int(raw["intValue"])
        except (ValueError, TypeError):
            return 0
    if "doubleValue" in raw:
        try:
            v = float(raw["doubleValue"])
            return v if math.isfinite(v) else 0.0
        except (ValueError, TypeError):
            return 0.0
    if "boolValue" in raw:
        return bool(raw["boolValue"])
    if "arrayValue" in raw and isinstance(raw["arrayValue"], dict):
        vals = raw["arrayValue"].get("values", [])
        if isinstance(vals, list):
            return [decode_any_value(v, depth + 1) for v in vals[:8]]
    if "kvlistValue" in raw and isinstance(raw["kvlistValue"], dict):
        return sanitize_attrs(raw["kvlistValue"].get("values", []), depth + 1)
    return redact_text(raw)


def sanitize_attrs(raw_attrs, depth=0):
    """Extract and redact OTLP KeyValue list (or plain dict) with strict bounds."""
    out = {}
    if depth > 4:
        return out
    if isinstance(raw_attrs, dict):
        items = list(raw_attrs.items())
    elif isinstance(raw_attrs, list):
        items = []
        for entry in raw_attrs:
            if isinstance(entry, dict) and isinstance(entry.get("key"), str):
                items.append((entry["key"], decode_any_value(entry.get("value"), depth + 1)))
    else:
        return out
    for key, val in items[:MAX_ATTRS]:
        k = str(key)[:64]
        if SENSITIVE_KEY.search(k):
            out[k] = "[REDACTED]"
        elif isinstance(val, (bool, int, float)):
            out[k] = val if (isinstance(val, (bool, int)) or math.isfinite(val)) else 0.0
        elif isinstance(val, dict):
            out[k] = sanitize_attrs(val, depth + 1)
        elif isinstance(val, list):
            out[k] = [
                redact_text(x) if isinstance(x, str) else
                sanitize_attrs(x, depth + 1) if isinstance(x, dict) else x
                for x in val[:8]
            ]
        elif val is not None:
            out[k] = redact_text(val)
    return out


def nano_to_sec(value, fallback):
    try:
        n = int(value)
        if n > 10**12:
            return n / 1e9
        if n > 0:
            return float(n)
    except (ValueError, TypeError):
        pass
    return fallback


def resource_service(resource_obj, default_service):
    attrs = sanitize_attrs((resource_obj or {}).get("attributes", []))
    svc = attrs.get("service.name")
    if isinstance(svc, str) and NAME.fullmatch(svc):
        return svc, attrs
    return default_service, attrs


def _exception_summary(span_obj):
    for ev in (span_obj.get("events") or [])[:8]:
        if not isinstance(ev, dict) or ev.get("name") != "exception":
            continue
        eattrs = sanitize_attrs(ev.get("attributes", []))
        etype = str(eattrs.get("exception.type") or "")
        emsg = str(eattrs.get("exception.message") or "")
        combined = f"{etype}: {emsg}".strip(": ")
        if combined:
            return redact_text(combined)
    return ""


class OtelStore:
    """Thread-safe, bounded, per-worktree OTLP telemetry store."""

    def __init__(self, identity, path, action, opts):
        self.path = path
        self.opts = opts
        self.lock = threading.Lock()
        self.spans = deque(maxlen=MAX_SPANS)
        self.metrics = deque(maxlen=MAX_METRICS)
        self.logs = deque(maxlen=MAX_LOGS)
        self.dropped = {"spans": 0, "metrics": 0, "logs": 0}
        self.invocation = uuid.uuid4().hex
        self.state = dict(
            identity,
            schema=1,
            mode="otel",
            backend="otelcol",
            protocol=opts.get("protocol", "http/protobuf"),
            environment="local",
            invocation=self.invocation,
            service=opts["service"],
            components=opts["components"],
            action=action,
            start=time.time(),
            end=None,
            revision_status="unverified-live-files",
            status="running",
            exit_code=None,
            evidence="local-otel-runtime",
        )
        self.flush()

    def resource_env(self, http_endpoint, grpc_endpoint=None, *, service_name=None):
        svc = service_name or self.opts["service"]
        protocol = self.opts.get("protocol", "http/protobuf")
        endpoint = grpc_endpoint if (protocol == "grpc" and grpc_endpoint) else http_endpoint
        attrs = (
            f"service.name={svc},"
            f"deployment.environment.name=local,"
            f"service.version={self.state['head_at_start']},"
            f"northlift.project={self.state['project']},"
            f"northlift.worktree={self.state['worktree']},"
            f"northlift.head_at_start={self.state['head_at_start']},"
            f"northlift.invocation={self.invocation}"
        )
        env = {
            "OTEL_EXPORTER_OTLP_ENDPOINT": endpoint,
            "OTEL_EXPORTER_OTLP_PROTOCOL": protocol,
            "OTEL_SERVICE_NAME": svc,
            "OTEL_RESOURCE_ATTRIBUTES": attrs,
            "OTEL_TRACES_EXPORTER": "otlp",
            "OTEL_METRICS_EXPORTER": "otlp",
            "OTEL_LOGS_EXPORTER": "otlp",
            "OTEL_BSP_SCHEDULE_DELAY": "200",
            "OTEL_METRIC_EXPORT_INTERVAL": "1000",
            "OTEL_METRIC_EXPORT_TIMEOUT": "1000",
            "OTEL_BLRP_SCHEDULE_DELAY": "200",
            "NORTHLIFT_OTEL_HTTP_ENDPOINT": http_endpoint,
            "NORTHLIFT_PROJECT_ID": self.state["project"],
            "NORTHLIFT_WORKTREE_ID": self.state["worktree"],
            "NORTHLIFT_HEAD_AT_START": self.state["head_at_start"],
            "NORTHLIFT_INVOCATION_ID": self.invocation,
        }
        if grpc_endpoint:
            env["NORTHLIFT_OTEL_GRPC_ENDPOINT"] = grpc_endpoint
        return env

    def ingest_payload(self, payload):
        if not isinstance(payload, dict):
            return 0
        total = 0
        if "resourceSpans" in payload:
            total += self.ingest_traces(payload)
        if "resourceMetrics" in payload:
            total += self.ingest_metrics(payload)
        if "resourceLogs" in payload:
            total += self.ingest_logs(payload)
        return total

    def ingest_traces(self, payload):
        now = time.time()
        accepted = 0
        with self.lock:
            for rs in (payload.get("resourceSpans") or [])[:32]:
                svc, _ = resource_service(rs.get("resource"), self.opts["service"])
                for ss in (rs.get("scopeSpans") or [])[:32]:
                    for sp in (ss.get("spans") or [])[:128]:
                        if not isinstance(sp, dict):
                            continue
                        trace_id = str(sp.get("traceId", "")).lower()
                        span_id = str(sp.get("spanId", "")).lower()
                        if not TRACE_ID_RE.fullmatch(trace_id) or not SPAN_ID_RE.fullmatch(span_id):
                            continue
                        parent_id = str(sp.get("parentSpanId", "")).lower()
                        if parent_id and not SPAN_ID_RE.fullmatch(parent_id):
                            parent_id = ""
                        start_s = nano_to_sec(sp.get("startTimeUnixNano"), now)
                        end_s = nano_to_sec(sp.get("endTimeUnixNano"), start_s)
                        dur_ms = max(0.0, round((end_s - start_s) * 1000.0, 3))
                        status_obj = sp.get("status") if isinstance(sp.get("status"), dict) else {}
                        raw_code = status_obj.get("code", 0)
                        if raw_code in (2, "STATUS_CODE_ERROR", "ERROR"):
                            status_code = "ERROR"
                        elif raw_code in (1, "STATUS_CODE_OK", "OK"):
                            status_code = "OK"
                        else:
                            status_code = "UNSET"
                        status_msg = redact_text(status_obj.get("message", "")) if status_obj.get("message") else ""
                        if not status_msg:
                            status_msg = _exception_summary(sp)
                        if len(self.spans) == MAX_SPANS:
                            self.dropped["spans"] += 1
                        self.spans.append({
                            "trace_id": trace_id,
                            "span_id": span_id,
                            "parent_span_id": parent_id or None,
                            "service": svc,
                            "name": redact_text(sp.get("name", "span"))[:96],
                            "kind": sp.get("kind", 0),
                            "start": start_s,
                            "end": end_s,
                            "duration_ms": dur_ms,
                            "status": status_code,
                            "error_message": status_msg,
                            "attributes": sanitize_attrs(sp.get("attributes", [])),
                        })
                        accepted += 1
        return accepted

    def ingest_metrics(self, payload):
        now = time.time()
        accepted = 0
        with self.lock:
            for rm in (payload.get("resourceMetrics") or [])[:32]:
                svc, _ = resource_service(rm.get("resource"), self.opts["service"])
                for sm in (rm.get("scopeMetrics") or [])[:32]:
                    for m in (sm.get("metrics") or [])[:64]:
                        if not isinstance(m, dict) or not isinstance(m.get("name"), str):
                            continue
                        mname = redact_text(m["name"])[:96]
                        unit = redact_text(m.get("unit", ""))[:24]
                        for kind, key in (("sum", "sum"), ("gauge", "gauge"), ("histogram", "histogram")):
                            block = m.get(key)
                            if not isinstance(block, dict):
                                continue
                            for dp in (block.get("dataPoints") or [])[:64]:
                                row = self._parse_metric_point(dp, svc, mname, kind, unit, now)
                                if row is None:
                                    continue
                                if len(self.metrics) == MAX_METRICS:
                                    self.dropped["metrics"] += 1
                                self.metrics.append(row)
                                accepted += 1
        return accepted

    @staticmethod
    def _parse_histogram_point(dp, row):
        try:
            cnt = int(dp.get("count", 0) or 0)
            total_sum = float(dp.get("sum", 0.0) or 0.0)
            if not math.isfinite(total_sum):
                return None
            row["count"] = cnt
            row["sum"] = total_sum
            for bound_key in ("min", "max"):
                if bound_key in dp:
                    bv = float(dp[bound_key])
                    if math.isfinite(bv):
                        row[bound_key] = bv
            if isinstance(dp.get("explicitBounds"), list) and isinstance(dp.get("bucketCounts"), list):
                bounds = [float(b) for b in dp["explicitBounds"][:32]]
                buckets = [int(c) for c in dp["bucketCounts"][:33]]
                if all(math.isfinite(b) for b in bounds):
                    row["bounds"] = bounds
                    row["buckets"] = buckets
        except (ValueError, TypeError):
            return None
        return row

    @staticmethod
    def _parse_metric_point(dp, svc, mname, kind, unit, now):
        if not isinstance(dp, dict):
            return None
        row = {
            "service": svc, "name": mname, "type": kind, "unit": unit,
            "time": nano_to_sec(dp.get("timeUnixNano"), now),
            "attributes": sanitize_attrs(dp.get("attributes", [])),
        }
        if kind == "histogram":
            return OtelStore._parse_histogram_point(dp, row)
        raw_v = dp.get("asDouble", dp.get("asInt", 0))
        try:
            val = float(raw_v) if raw_v is not None else 0.0
        except (ValueError, TypeError):
            return None
        if not math.isfinite(val):
            return None
        row["value"] = val
        return row

    def ingest_logs(self, payload):
        now = time.time()
        accepted = 0
        with self.lock:
            for rl in (payload.get("resourceLogs") or [])[:32]:
                svc, _ = resource_service(rl.get("resource"), self.opts["service"])
                for sl in (rl.get("scopeLogs") or [])[:32]:
                    for lr in (sl.get("logRecords") or [])[:128]:
                        if not isinstance(lr, dict):
                            continue
                        ts = nano_to_sec(lr.get("timeUnixNano") or lr.get("observedTimeUnixNano"), now)
                        sev_text = str(lr.get("severityText", "INFO")).upper()[:16]
                        if sev_text not in SEVERITY_ORDER:
                            try:
                                sev_num = int(lr.get("severityNumber", 9) or 9)
                            except (ValueError, TypeError):
                                sev_num = 9
                            sev_text = ("FATAL" if sev_num >= 21 else "ERROR" if sev_num >= 17 else
                                        "WARN" if sev_num >= 13 else "INFO" if sev_num >= 9 else "DEBUG")
                        body_val = decode_any_value(lr.get("body", ""))
                        trace_id = str(lr.get("traceId", "")).lower()
                        span_id = str(lr.get("spanId", "")).lower()
                        if len(self.logs) == MAX_LOGS:
                            self.dropped["logs"] += 1
                        self.logs.append({
                            "time": ts,
                            "service": svc,
                            "severity": sev_text,
                            "body": redact_text(body_val),
                            "trace_id": trace_id if TRACE_ID_RE.fullmatch(trace_id) else None,
                            "span_id": span_id if SPAN_ID_RE.fullmatch(span_id) else None,
                            "attributes": sanitize_attrs(lr.get("attributes", [])),
                        })
                        accepted += 1
        return accepted

    def flush(self):
        with self.lock:
            doc = dict(
                self.state,
                dropped=dict(self.dropped),
                spans=list(self.spans),
                metrics=list(self.metrics),
                logs=list(self.logs),
            )
        with NamedTemporaryFile(dir=self.path.parent, prefix="northlift-otel-", delete=False) as stream:
            tmp = Path(stream.name)
            try:
                os.chmod(tmp, 0o600)
                stream.write(json.dumps(doc, allow_nan=False).encode("utf-8"))
                stream.flush()
                tmp.replace(self.path)
            finally:
                tmp.unlink(missing_ok=True)

    def finish(self, code):
        with self.lock:
            self.state.update(
                end=time.time(),
                exit_code=code,
                status="stopped" if code >= 128 else "exited" if code == 0 else "unsuccessful",
            )
        self.flush()


class SpoolTailer:
    """Incrementally ingests OTLP JSONL lines written by otelcol's file exporter."""

    def __init__(self, spool_path, store, poll_interval=0.15):
        self.spool_path = Path(spool_path)
        self.store = store
        self.poll_interval = poll_interval
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._offset = 0
        self._inode = None
        self._carry = b""
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def _run(self):
        while not self._stop.wait(self.poll_interval):
            self.drain()

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self.drain(final=True)

    def _read_available(self):
        try:
            fd = os.open(self.spool_path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            return b""
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return b""
            if self._inode is not None and (st.st_ino != self._inode or st.st_size < self._offset):
                self._offset = 0
                self._carry = b""
            self._inode = st.st_ino
            if st.st_size == self._offset:
                return b""
            os.lseek(fd, self._offset, os.SEEK_SET)
            parts = []
            remaining = MAX_LINE_BYTES * 16
            while remaining > 0:
                buf = os.read(fd, min(262144, remaining))
                if not buf:
                    break
                parts.append(buf)
                remaining -= len(buf)
            self._offset = os.lseek(fd, 0, os.SEEK_CUR)
            return b"".join(parts)
        finally:
            os.close(fd)

    def _ingest_lines(self, lines):
        ingested = 0
        for raw_line in lines:
            raw_line = raw_line.strip()
            if not raw_line or len(raw_line) > MAX_LINE_BYTES:
                continue
            try:
                payload = json.loads(raw_line)
            except (ValueError, UnicodeError):
                continue
            ingested += self.store.ingest_payload(payload)
        return ingested

    def drain(self, *, final=False):
        with self._lock:
            chunk = self._read_available()
            if not chunk and not (final and self._carry):
                return 0
            lines = (self._carry + chunk).split(b"\n")
            self._carry = b"" if final else lines.pop()
            ingested = self._ingest_lines(lines)
            if ingested:
                self.store.flush()
            return ingested


def _two_free_loopback_ports():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2:
        s1.bind(("127.0.0.1", 0))
        s2.bind(("127.0.0.1", 0))
        return s1.getsockname()[1], s2.getsockname()[1]


def _wait_port(port, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.05)
    return False


def _tools_dir():
    return Path(os.environ.get("NORTHLIFT_TOOLS", Path.home() / ".cache/northlift-ci/tools"))


def find_otelcol_binary():
    """Locate the checksum-verified pinned official otelcol binary in NORTHLIFT_TOOLS."""
    expected = TOOLS["otelcol"]["binary_sha256"]
    cand = _tools_dir() / "otelcol"
    if cand.is_file() and not cand.is_symlink() and os.access(cand, os.X_OK):
        if sha256(cand.read_bytes()) == expected:
            return str(cand)
    return None


def ensure_otelcol_binary(*, auto_provision=True):
    """Return the verified pinned otelcol binary, auto-provisioning when missing or corrupted."""
    binary = find_otelcol_binary()
    if binary:
        return binary
    if auto_provision and os.environ.get("NORTHLIFT_OTEL_NO_AUTO_PROVISION") != "1":
        from bootstrap import ensure_otelcol
        try:
            return str(ensure_otelcol(_tools_dir()))
        except (Hold, OSError, ValueError) as exc:
            raise Hold(f"pinned otelcol unavailable and automatic provisioning failed: {exc}") from None
    raise Hold("pinned otelcol binary is unavailable in NORTHLIFT_TOOLS; run 'workspace.py setup' or 'bootstrap.py --with-otel'")


def compose_collector_config(store):
    """Render a self-contained static otelcol config for an isolated Compose sidecar container."""
    template_path = SOURCE / "ci/otel/collector-config.yaml"
    if not template_path.is_file():
        raise Hold("shared OTel Collector config missing")
    replacements = {
        "${env:NORTHLIFT_OTEL_BIND_HOST}": "0.0.0.0",
        "${env:NORTHLIFT_OTEL_HTTP_PORT}": "4318",
        "${env:NORTHLIFT_OTEL_GRPC_PORT}": "4317",
        "${env:NORTHLIFT_OTEL_SPOOL_FILE}": "/spool/telemetry.jsonl",
        "${env:NORTHLIFT_PROJECT_ID}": store.state["project"],
        "${env:NORTHLIFT_WORKTREE_ID}": store.state["worktree"],
        "${env:NORTHLIFT_HEAD_AT_START}": store.state["head_at_start"],
        "${env:NORTHLIFT_INVOCATION_ID}": store.invocation,
    }
    rendered = template_path.read_text(encoding="utf-8")
    for token, value in replacements.items():
        rendered = rendered.replace(token, value)
    return rendered


@contextmanager
def otel_session(store):
    """Run an ephemeral worktree-local official otelcol subprocess for host-side runtimes.

    Accepts OTLP/HTTP (Protobuf and JSON) and OTLP/gRPC on OS-assigned loopback
    ports, exports redacted OTLP JSONL to a private scratch spool, ingests it
    into the bounded per-worktree snapshot, and terminates cleanly on exit.
    """
    binary = ensure_otelcol_binary()
    config_path = SOURCE / "ci/otel/collector-config.yaml"
    if not config_path.is_file():
        raise Hold("shared OTel Collector config missing")
    http_port, grpc_port = _two_free_loopback_ports()
    with TemporaryDirectory(prefix="northlift-otel-spool-") as spool_dir:
        spool_file = Path(spool_dir) / "telemetry.jsonl"
        col_env = {
            "PATH": os.defpath,
            "LC_ALL": "C.UTF-8",
            "NORTHLIFT_OTEL_BIND_HOST": "127.0.0.1",
            "NORTHLIFT_OTEL_HTTP_PORT": str(http_port),
            "NORTHLIFT_OTEL_GRPC_PORT": str(grpc_port),
            "NORTHLIFT_OTEL_SPOOL_FILE": str(spool_file),
            "NORTHLIFT_PROJECT_ID": store.state["project"],
            "NORTHLIFT_WORKTREE_ID": store.state["worktree"],
            "NORTHLIFT_HEAD_AT_START": store.state["head_at_start"],
            "NORTHLIFT_INVOCATION_ID": store.invocation,
        }
        tailer = SpoolTailer(spool_file, store).start()
        with TemporaryFile() as stderr_file:
            proc = subprocess.Popen(
                [binary, "--config", f"file:{config_path}"],
                env=col_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=stderr_file,
                start_new_session=True,
            )
            try:
                if not (_wait_port(http_port, 10.0) and _wait_port(grpc_port, 10.0)):
                    stderr_file.seek(max(0, stderr_file.tell() - 2048))
                    err = stderr_file.read().decode(errors="replace")
                    raise Hold(f"otelcol did not bind loopback OTLP ports: {err.strip()}")
                http_ep = f"http://127.0.0.1:{http_port}"
                grpc_ep = f"http://127.0.0.1:{grpc_port}"
                yield store.resource_env(http_ep, grpc_ep)
            finally:
                for sig, grace in ((signal.SIGTERM, 5), (signal.SIGKILL, 2)):
                    try:
                        os.killpg(proc.pid, sig)
                    except ProcessLookupError:
                        pass
                    try:
                        proc.wait(timeout=grace)
                        break
                    except subprocess.TimeoutExpired:
                        continue
                tailer.stop()
                store.flush()


def _percentile(sorted_vals, pct):
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(math.ceil(pct * len(sorted_vals))) - 1))
    return round(sorted_vals[idx], 3)


def _histogram_quantile(bounds, buckets, q):
    total = sum(buckets)
    if total <= 0:
        return 0.0
    target = q * total
    cumulative = 0
    prev = 0.0
    for i, count in enumerate(buckets):
        cumulative += count
        if cumulative >= target:
            if i < len(bounds):
                return round(bounds[i], 3)
            return round(prev, 3)
        if i < len(bounds):
            prev = bounds[i]
    return round(prev, 3)


def _query_traces(meta, state, spans, since, until, limit, *, service, trace_id, min_duration_ms, errors_only):
    filtered = [s for s in spans if since <= s["end"] <= until]
    if trace_id:
        tid = trace_id.lower()
        filtered = [s for s in filtered if s["trace_id"] == tid]
    by_trace = defaultdict(list)
    for sp in filtered:
        by_trace[sp["trace_id"]].append(sp)
    traces = []
    for tid, group in by_trace.items():
        group.sort(key=lambda s: (s["start"], s["parent_span_id"] is not None))
        services = sorted({s["service"] for s in group})
        has_error = any(s["status"] == "ERROR" for s in group)
        total_ms = round(max((s["end"] for s in group), default=0.0)
                         - min((s["start"] for s in group), default=0.0), 6) * 1000.0
        total_ms = round(max([total_ms] + [s["duration_ms"] for s in group]), 3)
        if service and service not in services:
            continue
        if errors_only and not has_error:
            continue
        if min_duration_ms is not None and total_ms < min_duration_ms:
            continue
        slowest = max(group, key=lambda s: s["duration_ms"])
        error_spans = [
            {"service": s["service"], "name": s["name"], "span_id": s["span_id"],
             "duration_ms": s["duration_ms"], "error_message": s["error_message"],
             "attributes": s["attributes"]}
            for s in group if s["status"] == "ERROR"
        ]
        traces.append({
            "trace_id": tid,
            "services": services,
            "span_count": len(group),
            "duration_ms": total_ms,
            "has_error": has_error,
            "error_components": sorted({s["service"] for s in group if s["status"] == "ERROR"}),
            "slowest_span": {"service": slowest["service"], "name": slowest["name"],
                             "duration_ms": slowest["duration_ms"]},
            "error_spans": error_spans[:8],
            "spans": group[:24],
        })
    traces.sort(key=lambda t: (-int(t["has_error"]), -t["duration_ms"]))
    return meta | {
        "status": "observed" if traces else "unverified",
        "partial": bool(state["dropped"]["spans"]) or len(traces) > limit,
        "total_traces": len(traces),
        "traces": traces[:limit],
    }


def _query_metrics(meta, state, metrics, since, until, limit, *, service, metric):
    filtered = [m for m in metrics if since <= m["time"] <= until]
    if service:
        filtered = [m for m in filtered if m["service"] == service]
    if metric:
        filtered = [m for m in filtered if m["name"] == metric]
    grouped = defaultdict(list)
    for m in filtered:
        key = (m["service"], m["name"], m["type"], m["unit"], json.dumps(m["attributes"], sort_keys=True))
        grouped[key].append(m)
    series = []
    for (svc, mname, mtype, unit, attr_json), pts in sorted(grouped.items()):
        entry = {"service": svc, "name": mname, "type": mtype, "unit": unit,
                 "attributes": json.loads(attr_json), "points": len(pts)}
        if mtype == "histogram":
            latest = max(pts, key=lambda p: p["time"])
            count = latest.get("count", 0)
            total_sum = latest.get("sum", 0.0)
            entry.update(count=count, sum=round(total_sum, 3),
                         avg=round(total_sum / count, 3) if count else 0.0)
            for bk in ("min", "max"):
                if bk in latest:
                    entry[bk] = round(latest[bk], 3)
            if "bounds" in latest and "buckets" in latest:
                entry["p50"] = _histogram_quantile(latest["bounds"], latest["buckets"], 0.50)
                entry["p95"] = _histogram_quantile(latest["bounds"], latest["buckets"], 0.95)
                entry["p99"] = _histogram_quantile(latest["bounds"], latest["buckets"], 0.99)
        else:
            vals = sorted(p["value"] for p in pts)
            latest = max(pts, key=lambda p: p["time"])["value"]
            entry.update(min=round(vals[0], 3), max=round(vals[-1], 3),
                         avg=round(sum(vals) / len(vals), 3),
                         p95=_percentile(vals, 0.95), latest=round(latest, 3))
        series.append(entry)
    return meta | {
        "status": "observed" if series else "unverified",
        "partial": bool(state["dropped"]["metrics"]) or len(series) > limit,
        "total_series": len(series),
        "series": series[:limit],
    }


def query_otel(root, config, kind, action, seconds, limit, *,
               service=None, trace_id=None, severity=None, metric=None,
               min_duration_ms=None, errors_only=False):
    """Query bounded, redacted worktree-local OTel telemetry."""
    opts = otel_settings(config)
    if not opts:
        return None
    directory, identity = location(root)
    path, lock = otel_paths(directory, action)
    if path.is_symlink() or not path.is_file():
        cmd = "workspace.py verify-runtime" if action == "verify" else "workspace.py run"
        return {
            "status": "unverified",
            "mode": "otel",
            "reason": f"no local OTel observation for source '{action}'; run '{cmd}' first",
        }
    state = read_json(path, MAX_SNAPSHOT_BYTES)
    required_keys = ("project worktree head_at_start schema mode backend invocation service components "
                     "action start end revision_status status exit_code evidence dropped spans metrics logs")
    optional_keys = {"protocol", "environment"}
    if (not isinstance(state, dict)
            or not set(required_keys.split()).issubset(state)
            or bool(set(state) - (set(required_keys.split()) | optional_keys))
            or state["schema"] != 1 or state["mode"] != "otel"):
        raise Hold("invalid OTel observation snapshot")
    if (any(state.get(k) != v for k, v in identity.items())
            or state.get("service") != opts["service"] or state.get("action") != action):
        return {"status": "unverified", "mode": "otel",
                "reason": "OTel observation does not match current worktree and revision"}
    if state["status"] == "running":
        try:
            with locked(lock, exclusive=False):
                state["status"] = "interrupted-or-finished"
        except BlockingIOError:
            pass
    until = time.time()
    since = until - seconds
    spans = state.pop("spans")
    metrics = state.pop("metrics")
    logs = state.pop("logs")
    meta = {
        "mode": "otel",
        "window": {"since": since, "until": until},
        "runtime": state,
    }
    if state["status"] == "interrupted-or-finished":
        return meta | {"status": "unverified", "reason": "observation interrupted before final flush"}

    if kind == "traces":
        return _query_traces(meta, state, spans, since, until, limit,
                             service=service, trace_id=trace_id,
                             min_duration_ms=min_duration_ms, errors_only=errors_only)
    if kind == "metrics":
        return _query_metrics(meta, state, metrics, since, until, limit, service=service, metric=metric)

    filtered = [r for r in logs if since <= r["time"] <= until]
    if service:
        filtered = [r for r in filtered if r["service"] == service]
    if trace_id:
        tid = trace_id.lower()
        filtered = [r for r in filtered if r.get("trace_id") == tid]
    if severity:
        min_level = SEVERITY_ORDER.get(severity.upper(), 0)
        filtered = [r for r in filtered if SEVERITY_ORDER.get(r["severity"], 0) >= min_level]
    return meta | {
        "status": "observed" if filtered else "unverified",
        "partial": bool(state["dropped"]["logs"]) or len(filtered) > limit,
        "total_logs": len(filtered),
        "logs": filtered[-limit:],
    }
