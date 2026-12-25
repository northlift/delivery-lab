import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "ci")]

from lab import labctl  # noqa: E402


class LabConfig(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.run_dir = self.base / "run"
        self.run_dir.mkdir(mode=0o700)

    def test_parse_subids(self):
        import pwd
        user = pwd.getpwuid(__import__("os").getuid()).pw_name
        sub = self.base / "subuid"
        sub.write_text(f"other:1000:65536\n{user}:200000:65536\n{user}:bad:range\n", encoding="utf-8")
        self.assertEqual(labctl.parse_subids(sub, __import__("os").getuid()), [(200000, 65536)])
        self.assertEqual(labctl.parse_subids(self.base / "missing", 12345), [])

    def test_profile_configs_are_pinned_and_private(self):
        labctl.write_private(self.run_dir / "secrets" / "ops-broker-token", "broker-secret-value\n")
        labctl.write_lab_profile_configs(self.run_dir)
        prom = self.run_dir / "config" / "prometheus.yml"
        broker_path = self.run_dir / "config" / "ops-broker-policy.json"
        self.assertEqual(prom.stat().st_mode & 0o777, 0o600)
        self.assertEqual(broker_path.stat().st_mode & 0o777, 0o600)
        prom_text = prom.read_text(encoding="utf-8")
        self.assertIn("scrape_interval: 1s", prom_text)
        self.assertIn("delivery-pilot:8080", prom_text)
        broker = json.loads(broker_path.read_text(encoding="utf-8"))
        self.assertEqual(broker["schema"], 1)
        self.assertEqual(broker["backend"], {
            "kind": "prometheus-http", "url": "http://prometheus:9090",
            "auth": {"kind": "none"},
        })
        self.assertEqual(broker["audit_log"], str(self.run_dir / "state" / "ops-broker-audit.jsonl"))
        grant = broker["grants"][0]
        self.assertEqual(grant["id"], "lab-delivery")
        self.assertEqual(grant["token_sha256"],
                         hashlib.sha256(b"broker-secret-value").hexdigest())
        self.assertEqual(grant["environment"], "production")
        self.assertEqual(grant["service"], "delivery-pilot")
        self.assertEqual(grant["max_window_seconds"], 600)
        self.assertEqual(
            set(grant["capabilities"]),
            {"availability", "error_rate", "latency", "resource_utilization",
             "operational_errors", "deployment_identity", "post_deploy_recovery"},
        )


    def test_candidate_boundary_probe_matches_lab_addresses(self):
        import re
        text = (ROOT / "lab" / "templates" / "check.yml").read_text(encoding="utf-8")
        block = text.split("targets = [", 1)[1].split("]", 1)[0]
        found = {
            name: (host, int(port))
            for name, host, port in re.findall(r'\("([^"]+)", "([^"]+)", ([0-9]+)\)', block)
        }
        expected = {
            "registry": (labctl.IP["registry"], 5443),
            "komodo-core": (labctl.IP["komodo-core"], 9120),
            "komodo-periphery": (labctl.IP["komodo-periphery"], 8120),
            "feedback-sink": (labctl.IP["feedback-sink"], 18196),
            "delivery-receiver": (labctl.IP["delivery-receiver"], 18195),
            "target-app": (labctl.TARGET_IP["delivery-pilot"], 8080),
        }
        self.assertEqual(found, expected)
        lib = (ROOT / "lab" / "labctl.py").read_text(encoding="utf-8")
        self.assertIn("ipv4_address: {TARGET_IP['delivery-pilot']}", lib)

    def test_secret_values_extracts_leaf_secrets_and_skips_metadata(self):
        secrets_dir = self.base / "secrets-for-scan"
        secrets_dir.mkdir(mode=0o700)
        token = "a" * 48
        secret = "b" * 48
        stack_id = "c" * 24
        (secrets_dir / "registry-credentials.json").write_text(
            json.dumps({"lab-publisher": token, "lab-worker": token}), encoding="utf-8")
        (secrets_dir / "komodo-worker-auth.json").write_text(
            json.dumps({"username": "lab-worker", "stack_id": stack_id,
                        "secret": secret}), encoding="utf-8")
        (secrets_dir / "komodo-admin.env").write_text(
            "KOMODO_INIT_ADMIN_USERNAME=lab-admin\nKOMODO_INIT_ADMIN_PASSWORD=" + secret + "\n",
            encoding="utf-8")
        (secrets_dir / "registry-worker-auth").write_text(
            "Basic " + "d" * 32 + "\n", encoding="utf-8")
        (secrets_dir / "publisher-signing-key.pub").write_text(
            "-----BEGIN PUBLIC KEY-----\n" + "e" * 44 + "\n-----END PUBLIC KEY-----\n",
            encoding="utf-8")
        entries = labctl.secret_values(secrets_dir)
        values = {value for _, value in entries}
        self.assertIn(token, values)
        self.assertIn(secret, values)
        self.assertIn("d" * 32, values)
        self.assertNotIn(stack_id, values)
        self.assertNotIn("lab-worker", values)
        self.assertNotIn("e" * 44, values)

    def test_policy_and_worker_config_default_and_prometheus(self):
        repos = {labctl.PUBLISHER_REPO: {"id": 7}}
        contexts = ["Northlift CI / check (push)"]
        policy, policy_path, worker = labctl.write_lab_policy_and_worker_config(
            self.run_dir, "ignored", repos, "a" * 24, "b" * 24, contexts, "c" * 40)
        self.assertEqual(policy_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.run_dir / "config" / "worker.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual(policy["verification"]["settle_seconds"], 3)
        self.assertNotIn("ops_broker", policy["verification"])
        self.assertEqual(policy["required_contexts"], contexts)
        self.assertEqual(policy["komodo"]["stack_id"], "b" * 24)
        self.assertEqual(policy["image_handoff"]["services"]["app"]["repository"],
                         labctl.REGISTRY_REPO)
        self.assertEqual(policy["image_handoff"]["publisher"]["revision"], "c" * 40)
        self.assertEqual(policy["feedback"]["paseo_state_dir"],
                         str(self.run_dir / "state" / "paseo-feedback"))
        target = worker["targets"][0]
        self.assertEqual(target["repo"], labctl.SOURCE_REPO)
        self.assertEqual(target["branch"], "main")
        self.assertEqual(target["policy_path"], str(policy_path))
        self.assertTrue((self.run_dir / "state" / "git-repo.git").is_dir())

        self.run_dir = self.base / "run-prom"
        self.run_dir.mkdir(mode=0o700)
        policy_p, _, _ = labctl.write_lab_policy_and_worker_config(
            self.run_dir, "ignored", repos, "a" * 24, "b" * 24, contexts, "c" * 40,
            profiles=["prometheus"])
        self.assertEqual(policy_p["verification"]["settle_seconds"], 25)
        broker = policy_p["verification"]["ops_broker"]
        self.assertEqual(broker["url"], "http://ops-broker:18197")
        self.assertEqual(broker["window_seconds"], 10)
        self.assertFalse(broker["verify_traces"])


if __name__ == "__main__":
    unittest.main()
