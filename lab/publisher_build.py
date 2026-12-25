#!/usr/bin/env python3
"""Build, push, SBOM, and sign a disposable lab image inside the publisher job.

This script runs in the repository-scoped publisher job container. BuildKit runs
on the host rootless engine and is reached through the lab-only TCP proxy. No
long-lived credential is written to the source repository or receipt artifact.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

REGISTRY = "172.30.250.10:5443"
IMAGE_REPO = f"{REGISTRY}/northlift-lab/delivery-pilot"
SERVICE_REPO = "northlift/delivery-pilot"
SOURCE_URL = f"http://forgejo:3000/{SERVICE_REPO}"
WORKFLOW = os.environ.get("WORKFLOW_PATH", ".forgejo/workflows/publish.yml")
BUILDKIT_ADDR = os.environ.get("BUILDKIT_ADDR", "tcp://buildkit-proxy:1234")


def run(args, **kw):
    return subprocess.run(args, check=True, timeout=300, **kw)


def load_signing_key(tmp: Path) -> Path:
    raw = os.environ.get("PUBLISH_SIGNING_KEY", "").strip()
    if not raw:
        raise SystemExit("publisher signing key secret is missing")
    try:
        pem = base64.b64decode(raw, validate=True)
    except (ValueError, TypeError):
        raise SystemExit("publisher signing key secret is not base64") from None
    if b"PRIVATE KEY" not in pem:
        raise SystemExit("publisher signing key secret is not a private key")
    key = tmp / "signing-key.pem"
    key.write_bytes(pem)
    key.chmod(0o600)
    return key


def main():
    source_repo = os.environ.get("SOURCE_REPO", "")
    source_revision = os.environ.get("SOURCE_REVISION", "")
    run_id_text = os.environ.get("RUN_ID", "")
    if source_repo != SERVICE_REPO:
        raise SystemExit(f"unexpected source repository: {source_repo!r}")
    if not re.fullmatch(r"[0-9a-f]{40}", source_revision):
        raise SystemExit("source revision must be a 40-char git SHA")
    if not re.fullmatch(r"[1-9][0-9]{0,18}", run_id_text):
        raise SystemExit("run id missing")
    run_id = int(run_id_text)
    out = Path(os.environ.get("PUBLISH_OUT_DIR", "/tmp/publish"))
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="publish-") as tmp_name:
        tmp = Path(tmp_name)
        key = load_signing_key(tmp)
        src = tmp / "source"
        run(["git", "clone", "--no-checkout", f"http://forgejo:3000/{source_repo}.git", str(src)])
        run(["git", "-C", str(src), "fetch", "--depth", "1", "origin", source_revision])
        run(["git", "-C", str(src), "checkout", "--detach", "FETCH_HEAD"])
        actual = run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        if actual != source_revision:
            raise SystemExit("source checkout revision mismatch")
        meta = tmp / "meta.json"
        run([
            "buildctl", "--addr", BUILDKIT_ADDR, "build",
            "--frontend", "dockerfile.v0",
            "--local", f"context={src}",
            "--local", f"dockerfile={src}",
            "--opt", "platform=linux/amd64",
            "--opt", f"build-arg:REVISION={source_revision}",
            "--opt", f"build-arg:SOURCE_URL={SOURCE_URL}",
            "--output", f"type=image,name={IMAGE_REPO},push=true",
            "--metadata-file", str(meta),
        ])
        metadata = json.loads(meta.read_text(encoding="utf-8"))
        digest = metadata.get("containerimage.digest")
        if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise SystemExit("buildkit metadata did not report a manifest digest")
        image_ref = f"{IMAGE_REPO}@{digest}"
        issued_at = int(time.time())
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(issued_at)),
                "component": {"type": "application", "name": "delivery-pilot", "version": source_revision},
            },
            "components": [
                {"type": "application", "name": "delivery-pilot", "version": source_revision},
                {"type": "container", "name": "python", "version": "3.12.12-slim-bookworm"},
            ],
        }
        sbom_bytes = json.dumps(sbom, sort_keys=True, indent=2).encode("utf-8") + b"\n"
        receipt = {
            "schema": 1,
            "kind": "northlift.image-build",
            "repo": source_repo,
            "ref": "refs/heads/main",
            "revision": source_revision,
            "workflow": WORKFLOW,
            "run_id": run_id,
            "issued_at": issued_at,
            "images": {"app": image_ref},
            "sbom_sha256": hashlib.sha256(sbom_bytes).hexdigest(),
        }
        receipt_bytes = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
        (out / "receipt.json").write_bytes(receipt_bytes)
        (out / "sbom.cdx.json").write_bytes(sbom_bytes)
        run([
            "openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin",
            "-in", str(out / "receipt.json"), "-out", str(out / "receipt.sig"),
        ])
        sig = (out / "receipt.sig").read_bytes()
        if len(sig) != 64:
            raise SystemExit("Ed25519 signature has unexpected length")
        print(json.dumps({
            "status": "built",
            "revision": source_revision,
            "image": image_ref,
            "run_id": run_id,
            "sbom_sha256": receipt["sbom_sha256"],
        }, sort_keys=True))


if __name__ == "__main__":
    main()
