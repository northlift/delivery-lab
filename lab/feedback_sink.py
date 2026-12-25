#!/usr/bin/env python3
"""Local feedback sink for the disposable Northlift E2E lab.

Verifies HMAC-signed feedback events, records each event id once, and exposes a
read-only ledger endpoint for the lab harness. It is intentionally small and
contains no production host configuration.
"""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ci"))
sys.path.insert(0, str(ROOT / "tools"))

from common import Hold
from delivery_policy import trusted_file
from paseo_feedback import validate_feedback_event

MAX_BODY = 65536


def load_ledger(path: Path):
    if not path.exists():
        return {"schema": 1, "events": {}, "duplicates": 0}
    with path.open("r", encoding="utf-8") as stream:
        data = json.load(stream)
    if not isinstance(data, dict) or not isinstance(data.get("events"), dict):
        raise Hold("feedback ledger is invalid")
    return data


def write_ledger(path: Path, data: dict):
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(data, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp, path)


def read_signed_event(headers, stream, secret: bytes):
    if headers.get("Transfer-Encoding"):
        return (400, {"status": "bad-request"}), None
    try:
        length = int(headers.get("Content-Length", ""))
    except ValueError:
        return (400, {"status": "bad-request"}), None
    if not 0 < length <= MAX_BODY:
        return (413, {"status": "too-large"}), None
    raw = stream.read(length)
    signature = headers.get("X-Northlift-Signature", "")
    expected = hmac.new(secret, raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature.strip(), expected):
        return (403, {"status": "invalid-signature"}), None
    try:
        event = validate_feedback_event(json.loads(raw))
    except (ValueError, TypeError, Hold):
        return (400, {"status": "invalid-event"}), None
    if not isinstance(event, dict):
        return (400, {"status": "invalid-event"}), None
    return None, event


def store_event(server, event: dict):
    with server.lock:
        data = load_ledger(server.ledger_path)
        event_id = event["event_id"]
        if event_id in data["events"]:
            data["duplicates"] = int(data.get("duplicates", 0)) + 1
            write_ledger(server.ledger_path, data)
            return 200, {"status": "duplicate-ignored", "event_id": event_id}
        data["events"][event_id] = {
            "event": event,
            "signature_verified": True,
            "received_at": int(time.time()),
        }
        write_ledger(server.ledger_path, data)
    return 202, {"status": "recorded", "event_id": event_id}


class FeedbackServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def _reply(self, code, body):
        raw = json.dumps(body, sort_keys=True).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _peer_allowed(self):
        peer = self.client_address[0] if self.client_address else ""
        return peer in self.server.allowed_peers

    def _guard(self, expected_path):
        if not self._peer_allowed():
            self._reply(403, {"status": "forbidden"})
            return False
        if self.path != expected_path:
            self._reply(404, {"status": "not-found"})
            return False
        return True

    def do_GET(self):
        if not self._guard("/ledger"):
            return
        with self.server.lock:
            data = load_ledger(self.server.ledger_path)
        self._reply(200, {
            "schema": 1,
            "events": list(data["events"].values()),
            "duplicates": data.get("duplicates", 0),
        })

    def do_POST(self):
        if not self._guard(self.server.hook_path):
            return
        failure, event = read_signed_event(self.headers, self.rfile, self.server.secret)
        if failure:
            self._reply(*failure)
            return
        status, body = store_event(self.server, event)
        self._reply(status, body)


def make_server(cfg: dict, *, host: str, port: int):
    secret = trusted_file(Path(cfg["secret_file"]), secret=True).read_bytes().strip()
    ledger_path = Path(cfg["ledger_path"])
    trusted_file(ledger_path.parent, directory=True)
    server = FeedbackServer((host, port), Handler)
    server.secret = secret
    server.allowed_peers = set(cfg["allowed_peers"])
    server.ledger_path = ledger_path
    server.lock = threading.Lock()
    server.hook_path = cfg.get("path", "/hooks/northlift/feedback")
    return server


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=18196)
    args = parser.parse_args()
    cfg = json.loads(trusted_file(args.config).read_text(encoding="utf-8"))
    server = make_server(cfg, host=args.host, port=args.port)
    server.serve_forever()


if __name__ == "__main__":
    main()
