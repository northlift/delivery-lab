import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
DIGEST_PIN = re.compile(r"[a-z0-9][a-z0-9._/-]*(?::[0-9][0-9A-Za-z._-]*)?@sha256:[0-9a-f]{64}")
HEX = re.compile(r"[0-9a-f]{64}")


class LabPins(unittest.TestCase):
    def setUp(self):
        self.pins = json.loads((ROOT / "lab" / "pins.json").read_text(encoding="utf-8"))

    def test_schema_and_platform(self):
        self.assertEqual(self.pins["schema"], 1)
        self.assertEqual(self.pins["architecture"], "linux/amd64")

    def test_images_are_digest_pinned(self):
        images = self.pins["images"]
        self.assertEqual(
            set(images),
            {"forgejo", "forgejo_runner", "komodo_core", "komodo_periphery", "mongo",
             "node_slim", "openbao", "prometheus", "python_slim", "registry"},
        )
        for name, ref in images.items():
            with self.subTest(image=name):
                self.assertRegex(ref, DIGEST_PIN)
                self.assertNotRegex(ref, r":latest(?:@|$)")

    def test_engine_assets_are_checksum_pinned(self):
        assets = self.pins["engine"]["assets"]
        self.assertEqual(
            set(assets),
            {"docker", "docker_rootless_extras", "buildkit", "rootlesskit",
             "slirp4netns", "fuse_overlayfs"},
        )
        for name, item in assets.items():
            with self.subTest(asset=name):
                self.assertTrue(item["url"].startswith("https://"))
                self.assertRegex(item["sha256"], HEX)
                self.assertRegex(item["url"], r"29\.10\.2|v0\.35\.2|v3\.4\.0|v1\.3\.8|v1\.18")
        for key in ("docker_version", "buildkit_version", "rootlesskit_version",
                    "slirp4netns_version", "fuse_overlayfs_version"):
            self.assertIsInstance(self.pins["engine"][key], str)

    def test_tools_and_no_vendored_artifacts(self):
        tools = self.pins["tools"]
        self.assertEqual(tools["python"], "3.12.12")
        self.assertEqual(tools["node"], "24")
        for name in ("docker_compose", "gitleaks", "squawk", "uv", "vale"):
            self.assertRegex(tools[name], r"[0-9]+\.[0-9]+")
        vendored = []
        for path in (ROOT / "lab").rglob("*"):
            if path.is_file() and (path.suffix in {".tar", ".tgz", ".gz", ".pem", ".key"}
                                   or path.name.endswith((".tar.gz", ".tar.zst"))):
                vendored.append(str(path.relative_to(ROOT)))
        self.assertEqual(vendored, [])
        self.assertFalse((ROOT / "lab" / "node_modules").exists())


if __name__ == "__main__":
    unittest.main()
