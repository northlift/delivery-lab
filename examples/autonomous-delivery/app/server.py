#!/usr/bin/env python3
"""Minimal disposable HTTP + SQLite service for Northlift autonomous delivery qualification.

Endpoints:
  GET  /health         - Container liveness (process alive)
  GET  /ready          - Dependency readiness (SQLite quick_check + schema check)
  GET  /version        - Deployed revision and service metadata
  GET  /metrics        - Prometheus metrics (northlift_* series)
  POST /api/items      - Create item (computes subtotal/total; isolates synthetic test runs)
  GET  /api/items/<id> - Fetch item by id
  DELETE /api/items/<id> - Delete item by id (cleanup for synthetic verification writes)
  DELETE /api/verification-runs/<id>/items - Clean synthetic rows for one verification run
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import threading
import time
import uuid

SERVICE = os.environ.get("NORTHLIFT_SERVICE", "delivery-pilot")
ENVIRONMENT = os.environ.get("NORTHLIFT_ENVIRONMENT", "staging")
REVISION = os.environ.get("NORTHLIFT_DEPLOY_REVISION", "0" * 40)
IMAGE_DIGEST = os.environ.get("NORTHLIFT_IMAGE_DIGEST", "sha256:" + "0" * 64)
DB_PATH = os.environ.get("PILOT_DB_PATH", "/tmp/pilot.db")
PORT = int(os.environ.get("PORT", "8080"))
SCHEMA_VERSION = 1
VERIFY_ITEMS_PATH = re.compile(r"/api/verification-runs/(verify-[0-9a-f]{12})/items")

_METRICS_LOCK = threading.Lock()
_REQUESTS = {}
_ERRORS = {}
_LATENCY_BUCKETS = [0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0]
_LATENCY_COUNTS = {b: 0 for b in _LATENCY_BUCKETS}
_LATENCY_INF = 0


def init_db(db_path=DB_PATH):
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path, timeout=5) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS items (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                unit_price INTEGER NOT NULL,
                quantity INTEGER NOT NULL,
                total INTEGER NOT NULL,
                synthetic INTEGER NOT NULL DEFAULT 0,
                verify_run TEXT NOT NULL DEFAULT ''
            )
            """
        )
        conn.commit()


def compute_item_total(unit_price: int, quantity: int) -> int:
    """Business logic: positive integer subtotal with 10% bulk discount for quantity >= 10."""
    subtotal = unit_price * quantity
    if quantity >= 10:
        return subtotal - (subtotal // 10)
    return subtotal


def check_db_ready(db_path=DB_PATH) -> bool:
    try:
        with sqlite3.connect(db_path, timeout=2) as conn:
            row = conn.execute("PRAGMA quick_check").fetchone()
            return bool(row and row[0] == "ok")
    except sqlite3.Error:
        return False


def _record_metrics(status: int, elapsed_s: float, error_code: str | None = None):
    with _METRICS_LOCK:
        _REQUESTS[status] = _REQUESTS.get(status, 0) + 1
        if error_code:
            _ERRORS[error_code] = _ERRORS.get(error_code, 0) + 1
        global _LATENCY_INF
        _LATENCY_INF += 1
        for b in _LATENCY_BUCKETS:
            if elapsed_s <= b:
                _LATENCY_COUNTS[b] += 1


def _render_metrics(db_path=DB_PATH) -> str:
    ready = 1 if check_db_ready(db_path) else 0
    labels = f'environment="{ENVIRONMENT}",service="{SERVICE}",revision="{REVISION}"'
    lines = [
        f"northlift_ready{{{labels}}} {ready}",
        f'northlift_build_info{{{labels},image_digest="{IMAGE_DIGEST}"}} 1',
    ]
    with _METRICS_LOCK:
        for status, count in sorted(_REQUESTS.items()):
            lines.append(f'northlift_http_requests_total{{{labels},status="{status}"}} {count}')
        for code, count in sorted(_ERRORS.items()):
            lines.append(f'northlift_errors_total{{{labels},error_code="{code}"}} {count}')
        for b in _LATENCY_BUCKETS:
            lines.append(f'northlift_http_request_duration_seconds_bucket{{{labels},le="{b}"}} {_LATENCY_COUNTS[b]}')
        lines.append(f'northlift_http_request_duration_seconds_bucket{{{labels},le="+Inf"}} {_LATENCY_INF}')
    return "\n".join(lines) + "\n"


def make_handler(db_path=DB_PATH, revision=REVISION):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            sys.stdout.write(f"INFO {self.command} {self.path} {fmt % args}\n")
            sys.stdout.flush()

        def _send_json(self, code, payload, started, error_code=None):
            raw = json.dumps(payload, sort_keys=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Northlift-Revision", revision)
            self.end_headers()
            self.wfile.write(raw)
            _record_metrics(code, time.monotonic() - started, error_code)

        def do_GET(self):
            started = time.monotonic()
            if self.path == "/health":
                self._send_json(200, {"status": "ok"}, started)
                return
            if self.path == "/ready":
                ok = check_db_ready(db_path)
                self._send_json(200 if ok else 503, {"ready": ok, "dependencies_ok": ok}, started,
                                None if ok else "db_not_ready")
                return
            if self.path == "/version":
                self._send_json(200, {
                    "service": SERVICE,
                    "environment": ENVIRONMENT,
                    "revision": revision,
                    "schema_version": SCHEMA_VERSION,
                }, started)
                return
            if self.path == "/metrics":
                body = _render_metrics(db_path).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/api/items/"):
                item_id = self.path.removeprefix("/api/items/").strip("/")
                with sqlite3.connect(db_path, timeout=5) as conn:
                    row = conn.execute(
                        "SELECT id, name, unit_price, quantity, total, synthetic, verify_run FROM items WHERE id = ?",
                        (item_id,),
                    ).fetchone()
                if not row:
                    self._send_json(404, {"error": "not_found"}, started, "item_not_found")
                    return
                self._send_json(200, {
                    "id": row[0],
                    "name": row[1],
                    "unit_price": row[2],
                    "quantity": row[3],
                    "total": row[4],
                    "synthetic": bool(row[5]),
                    "verify_run": row[6],
                }, started)
                return
            self._send_json(404, {"error": "unknown_route"}, started, "route_not_found")

        def do_POST(self):
            started = time.monotonic()
            if self.path != "/api/items":
                self._send_json(404, {"error": "unknown_route"}, started, "route_not_found")
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 8192:
                    raise ValueError("invalid payload size")
                body = json.loads(self.rfile.read(length))
                name = str(body["name"])
                unit_price = int(body["unit_price"])
                quantity = int(body["quantity"])
                if not name or unit_price < 0 or quantity <= 0:
                    raise ValueError("invalid item values")
            except (ValueError, KeyError, TypeError):
                self._send_json(400, {"error": "invalid_request"}, started, "bad_request")
                return
            verify_run = (self.headers.get("X-Northlift-Verify-Run") or "")[:64]
            synthetic = bool(body.get("synthetic", False) or verify_run)
            total = compute_item_total(unit_price, quantity)
            item_id = ("syn-" if synthetic else "itm-") + uuid.uuid4().hex[:12]
            with sqlite3.connect(db_path, timeout=5) as conn:
                conn.execute(
                    "INSERT INTO items (id, name, unit_price, quantity, total, synthetic, verify_run) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (item_id, name[:120], unit_price, quantity, total, int(synthetic), verify_run),
                )
                conn.commit()
            self._send_json(201, {
                "id": item_id,
                "name": name[:120],
                "unit_price": unit_price,
                "quantity": quantity,
                "total": total,
                "synthetic": synthetic,
                "verify_run": verify_run,
            }, started)

        def do_DELETE(self):
            started = time.monotonic()
            run_items = VERIFY_ITEMS_PATH.fullmatch(self.path)
            if run_items:
                self._cleanup_verification_run(run_items[1], started)
                return
            if not self.path.startswith("/api/items/"):
                self._send_json(404, {"error": "unknown_route"}, started, "route_not_found")
                return
            item_id = self.path.removeprefix("/api/items/").strip("/")
            with sqlite3.connect(db_path, timeout=5) as conn:
                cur = conn.execute("DELETE FROM items WHERE id = ?", (item_id,))
                conn.commit()
            if cur.rowcount == 0:
                self._send_json(404, {"error": "not_found"}, started, "item_not_found")
                return
            self._send_json(200, {"deleted": True, "id": item_id}, started)

        def _cleanup_verification_run(self, run_id, started):
            if self.headers.get_all("X-Northlift-Verify-Run") != [run_id]:
                self._send_json(403, {"error": "wrong_verification_run"}, started)
                return
            with sqlite3.connect(db_path, timeout=5) as conn:
                conn.execute("DELETE FROM items WHERE synthetic = 1 AND verify_run = ?", (run_id,))
                conn.commit()
            self._send_json(200, {"cleaned": True}, started)

    return Handler


def create_server(host="0.0.0.0", port=PORT, *, db_path=DB_PATH, revision=REVISION):
    init_db(db_path)
    srv = ThreadingHTTPServer((host, port), make_handler(db_path=db_path, revision=revision))
    srv.daemon_threads = True
    return srv


if __name__ == "__main__":
    server = create_server()
    sys.stdout.write(f"INFO delivery-pilot listening on :{PORT} revision={REVISION}\n")
    sys.stdout.flush()
    try:
        server.serve_forever()
    finally:
        server.server_close()
