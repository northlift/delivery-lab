import hashlib
import hmac
import http.client
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "ci")]

from lab import feedback_sink  # noqa: E402


class LabFeedbackSink(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.base.chmod(0o700)
        self.secret = b"lab-feedback-test-secret"
        self.secret_file = self.base / "secret"
        self.secret_file.write_bytes(self.secret + b"\n")
        self.secret_file.chmod(0o600)
        self.ledger = self.base / "ledger.json"
        self.cfg = {
            "secret_file": str(self.secret_file),
            "allowed_peers": ["127.0.0.1"],
            "ledger_path": str(self.ledger),
            "path": "/hooks/northlift/feedback",
        }
        self.event = {
            "schema": 1,
            "event_id": "evt-lab-test-0001",
            "delivery_id": "delivery-lab-test",
            "timestamp": int(time.time()),
            "repo": "northlift/delivery-pilot",
            "environment": "production",
            "stack_id": "a" * 24,
            "revision": "b" * 40,
            "outcome": "verified",
            "verdict": "verified",
            "circuit_open": False,
        }

    def start(self, cfg=None):
        server = feedback_sink.make_server(cfg or self.cfg, host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def request(self, port, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()

    def signed(self, raw):
        return hmac.new(self.secret, raw, hashlib.sha256).hexdigest()

    def test_record_duplicate_signature_and_validation(self):
        port = self.start()
        raw = json.dumps(self.event, sort_keys=True).encode("utf-8")
        headers = {"Content-Type": "application/json",
                   "X-Northlift-Signature": self.signed(raw)}
        self.assertEqual(self.request(port, "POST", "/hooks/northlift/feedback", raw, headers),
                         (202, {"status": "recorded", "event_id": self.event["event_id"]}))
        self.assertEqual(self.request(port, "POST", "/hooks/northlift/feedback", raw, headers),
                         (200, {"status": "duplicate-ignored", "event_id": self.event["event_id"]}))
        ledger = json.loads(self.ledger.read_text(encoding="utf-8"))
        self.assertEqual(ledger["schema"], 1)
        self.assertEqual(ledger["duplicates"], 1)
        self.assertTrue(ledger["events"][self.event["event_id"]]["signature_verified"])
        self.assertEqual(ledger["events"][self.event["event_id"]]["event"]["revision"], "b" * 40)

        bad = {"Content-Type": "application/json", "X-Northlift-Signature": "0" * 64}
        self.assertEqual(self.request(port, "POST", "/hooks/northlift/feedback", raw, bad),
                         (403, {"status": "invalid-signature"}))
        invalid = dict(self.event, event_id="evt-lab-test-0002", verdict="unknown")
        invalid_raw = json.dumps(invalid, sort_keys=True).encode("utf-8")
        self.assertEqual(self.request(port, "POST", "/hooks/northlift/feedback", invalid_raw,
                                      {"Content-Type": "application/json",
                                       "X-Northlift-Signature": self.signed(invalid_raw)}),
                         (400, {"status": "invalid-event"}))
        status, body = self.request(port, "GET", "/ledger")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["events"]), 1)
        self.assertEqual(body["duplicates"], 1)

    def test_unauthorized_peer_is_forbidden(self):
        cfg = dict(self.cfg, allowed_peers=["10.0.0.1"])
        port = self.start(cfg)
        self.assertEqual(self.request(port, "GET", "/ledger"),
                         (403, {"status": "forbidden"}))
        raw = json.dumps(self.event, sort_keys=True).encode("utf-8")
        self.assertEqual(self.request(port, "POST", "/hooks/northlift/feedback", raw,
                                      {"Content-Type": "application/json",
                                       "X-Northlift-Signature": self.signed(raw)}),
                         (403, {"status": "forbidden"}))


if __name__ == "__main__":
    unittest.main()
