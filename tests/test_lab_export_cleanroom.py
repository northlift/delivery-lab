import ast
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "lab" / "export-manifest.json"
GLOB_CHARS = set("*?[]{}")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


class LabExportCleanroom(unittest.TestCase):
    def load_manifest(self):
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], 1)
        paths = data["paths"]
        self.assertEqual(len(paths), len(set(paths)), "duplicate export paths")
        return data, paths

    def test_manifest_is_explicit_safe_and_complete(self):
        data, paths = self.load_manifest()
        self.assertEqual(set(data), {"schema", "purpose", "paths"})
        forbidden_paths = {
            "tools/delivery_gitops.py",
            "tools/oci_release.py",
            "tools/day2.py",
            "tools/delivery_enroll.py",
            "tools/promote.py",
            "tools/fleet.py",
            "docs/start-here.md",
            "AGENTS.md",
            "lab/ACCEPTANCE.md",
        }
        self.assertFalse(forbidden_paths.intersection(paths), "forbidden private-only path")
        required = {
            "lab/labctl.py",
            "lab/pins.json",
            "lab/export-manifest.json",
            "lab/templates/check.yml",
            "lab/templates/publish.yml",
            "tools/delivery_policy.py",
            "tools/delivery_trigger.py",
            "tools/image_provenance.py",
            "tools/safe_files.py",
            "examples/autonomous-delivery/app/server.py",
            "tests/test_lab_export_cleanroom.py",
        }
        self.assertTrue(required.issubset(paths))
        for rel in paths:
            with self.subTest(path=rel):
                self.assertIsInstance(rel, str)
                self.assertFalse(rel.startswith("/"))
                self.assertNotIn("..", Path(rel).parts)
                self.assertFalse(GLOB_CHARS.intersection(rel))
                self.assertNotIn("\\", rel)
                target = ROOT / rel
                self.assertTrue(target.is_file(), rel)
                self.assertFalse(target.is_symlink(), rel)
                if (ROOT / ".git").exists():
                    tracked = subprocess.run(
                        ["git", "-C", str(ROOT), "ls-files", "--error-unmatch", "--", rel],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
                    self.assertEqual(tracked.returncode, 0, f"export path is not tracked: {rel}")
        # Production paths remain intact in source, but the public export omits them.
        trigger = ROOT / "tools" / "delivery_trigger.py"
        source = trigger.read_text(encoding="utf-8")
        self.assertIn("from delivery_gitops import overlay", source)
        tree = ast.parse(source)
        top_gitops = any(
            isinstance(node, ast.ImportFrom) and node.module == "delivery_gitops"
            for node in tree.body
        )
        self.assertFalse(top_gitops)
        bootstrap = (ROOT / "tools" / "ops_bootstrap.py").read_text(encoding="utf-8")
        self.assertNotIn("from oci_release import private", bootstrap)
        provenance = (ROOT / "tools" / "image_provenance.py").read_text(encoding="utf-8")
        self.assertNotIn("from day2 import", provenance)

    def test_exported_tree_is_clean_and_self_checking(self):
        if os.environ.get("NORTHLIFT_LAB_EXPORT_INNER") == "1":
            self.skipTest("nested clean-room export check is intentionally skipped")
        _, paths = self.load_manifest()
        with tempfile.TemporaryDirectory() as tmp:
            export = Path(tmp) / "export"
            export.mkdir(mode=0o700)
            for rel in paths:
                target = export / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, target)
            leaked = []
            for path in export.rglob("*"):
                if not path.is_file():
                    continue
                text = path.read_text(encoding="utf-8")
                for match in EMAIL.finditer(text):
                    if not match.group(0).split("@", 1)[1].endswith((".local", ".invalid")):
                        leaked.append((str(path.relative_to(export)), "non-local email"))
            self.assertEqual(leaked, [])

            import_script = """
import importlib
import importlib.util
from pathlib import Path
import sys
root = Path.cwd().resolve()
assert any(Path(p).resolve() == root for p in sys.path if p), sys.path
modules = [
    'lab.labctl', 'lab.feedback_sink', 'lab.publisher_build',
    'tools.delivery_policy', 'tools.delivery_trigger', 'tools.delivery',
    'tools.prod_verify', 'tools.image_provenance', 'tools.komodo_client',
    'tools.paseo_feedback', 'tools.openbao_auth', 'tools.ops_bootstrap',
    'tools.ops_broker', 'tools.ops_snapshot', 'tools.ops_tempo',
    'tools.safe_files', 'tools.bundle', 'ci.bootstrap', 'ci.bundle_contract',
    'ci.common', 'ci.compose_checks', 'ci.delivery_checks', 'ci.doc_checks',
    'ci.fitness', 'ci.maintainability', 'ci.observability', 'ci.otel_local',
    'ci.pipeline', 'ci.quality', 'ci.quality_coverage', 'ci.report',
    'ci.sql_checks', 'ci.verification',
]
for name in modules:
    mod = importlib.import_module(name)
    assert str(Path(mod.__file__).resolve()).startswith(str(root)), (name, mod.__file__)
server_path = root / 'examples' / 'autonomous-delivery' / 'app' / 'server.py'
spec = importlib.util.spec_from_file_location('pilot_fixture_server', server_path)
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)
assert hasattr(server, 'compute_item_total')
assert not (root / 'tools' / 'delivery_gitops.py').exists()
print('IMPORT_OK')
"""
            env = dict(os.environ)
            env["PYTHONPATH"] = str(export)
            env["PYTHONNOUSERSITE"] = "1"
            proc = subprocess.run(
                [sys.executable, "-c", import_script], cwd=export, env=env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("IMPORT_OK", proc.stdout)

            cache = Path(tmp) / "cache"
            doctor_env = dict(os.environ)
            doctor_env["PYTHONPATH"] = str(export)
            doctor_env["NORTHLIFT_LAB_CACHE"] = str(cache)
            doctor = subprocess.run(
                [sys.executable, str(export / "lab" / "labctl.py"), "doctor", "--json"],
                cwd=export, env=doctor_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=120)
            payload = json.loads(doctor.stdout)
            self.assertEqual(payload["schema"], 1)
            checks = {item["name"]: item for item in payload["checks"]}
            self.assertEqual(checks["lab_assets"]["status"], "ok")
            self.assertIn(payload["status"], ("ok", "blocked"))
            self.assertIn(doctor.returncode, (0, 77))
            if payload["status"] == "blocked":
                self.assertEqual(doctor.returncode, 77)
                self.assertTrue(payload["blocked_reasons"])

            test_env = dict(doctor_env)
            test_env["NORTHLIFT_LAB_EXPORT_INNER"] = "1"
            tests = subprocess.run(
                [sys.executable, "-m", "unittest", "discover", "-s", "tests",
                 "-p", "test_lab_*.py"],
                cwd=export, env=test_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=180)
            self.assertEqual(tests.returncode, 0, tests.stdout + tests.stderr)


if __name__ == "__main__":
    unittest.main()
