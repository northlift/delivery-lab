"""Signed Forgejo build output and digest-addressed OCI verification (v1)."""
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from http.client import HTTPException
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from common import Hold, SHA
from delivery_policy import _parse_json_unique, trusted_file

MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
LIMIT = 2 ** 20


def _object(raw):
    try:
        obj = _parse_json_unique(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise Hold("invalid or duplicate provenance JSON") from None
    if not isinstance(obj, dict):
        raise Hold("expected provenance JSON object")
    return obj


def _validate_cyclonedx_component(item, message):
    if (not isinstance(item, dict)
            or not isinstance(item.get("name"), str)
            or not item["name"]
            or not isinstance(item.get("type"), str)):
        raise Hold(message)


def _cyclonedx_header_valid(obj, components, metadata):
    spec = obj.get("specVersion")
    version = obj.get("version")
    return (
        obj.get("bomFormat") == "CycloneDX"
        and isinstance(spec, str)
        and bool(re.fullmatch(r"1\.\d+", spec))
        and type(version) is int
        and version >= 1
        and isinstance(components, list)
        and isinstance(metadata, dict)
    )


def _validate_cyclonedx(raw):
    if not isinstance(raw, bytes):
        raise Hold("invalid CycloneDX SBOM")
    obj = _object(raw)
    components = obj.get("components", [])
    metadata = obj.get("metadata", {})
    if not _cyclonedx_header_valid(obj, components, metadata):
        raise Hold("invalid CycloneDX SBOM")
    for component in components:
        _validate_cyclonedx_component(component, "invalid CycloneDX component")
    subject = metadata.get("component")
    if subject is not None:
        _validate_cyclonedx_component(subject, "invalid CycloneDX subject component")


def _verify_signature(raw, signature, key):
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise Hold("invalid Ed25519 signature length")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            sig = Path(tmp) / "receipt.sig"
            data = Path(tmp) / "receipt.json"
            sig.write_bytes(signature)
            data.write_bytes(raw)
            opts = dict(check=True, timeout=5, capture_output=True, stdin=subprocess.DEVNULL)
            der = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(trusted_file(key)),
                                  "-outform", "DER"], **opts).stdout
            # RFC 8410 SubjectPublicKeyInfo, Ed25519 only.
            if len(der) != 44 or der[:12] != bytes.fromhex("302a300506032b6570032100"):
                raise Hold("expected Ed25519 public key")
            pub = Path(tmp) / "pub.der"
            pub.write_bytes(der)
            subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                            "-inkey", str(pub), "-rawin", "-in", str(data), "-sigfile", str(sig)], **opts)
    except (OSError, subprocess.SubprocessError):
        raise Hold("build receipt signature verification failed") from None


def verify_receipt(policy, revision, evidence, now, *, state=None, require_sbom=False):
    cfg = policy["image_handoff"]
    if not isinstance(evidence, dict):
        raise Hold("missing trusted build evidence")
    raw = evidence.get("receipt")
    run = evidence.get("run_id")
    if (not isinstance(raw, bytes) or not 0 < len(raw) <= 65536
            or type(run) is not int or run <= 0 or not SHA.fullmatch(revision)):
        raise Hold("invalid build evidence")
    _verify_signature(raw, evidence.get("signature"), cfg["signing_public_key_file"])
    obj = _object(raw)
    expected = dict(schema=1, kind="northlift.image-build", repo=policy["repo"],
                    ref="refs/heads/main", revision=revision, workflow=cfg["workflow"], run_id=run)
    signed = obj.pop("sbom_sha256", None) if isinstance(obj.get("sbom_sha256"), str) else None
    if (set(obj) != set(expected) | {"issued_at", "images"}
            or any(type(obj[k]) is not type(v) or obj[k] != v for k, v in expected.items())):
        raise Hold("build receipt identity mismatch")
    if require_sbom and (signed is None or "sbom" not in evidence):
        raise Hold("production build evidence requires a signed SBOM")
    if require_sbom:
        _validate_cyclonedx(evidence["sbom"])
    issued = obj["issued_at"]
    if type(issued) is not int or not 0 <= now - issued <= cfg["max_receipt_age_seconds"]:
        raise Hold("stale or future build receipt")
    images = obj["images"]
    if not isinstance(images, dict) or set(images) != set(cfg["services"]):
        raise Hold("build service set mismatch")
    for name, image in images.items():
        prefix = cfg["services"][name]["repository"] + "@"
        if not isinstance(image, str) or not image.startswith(prefix) or not DIGEST.fullmatch(image[len(prefix):]):
            raise Hold("invalid immutable image reference")
    proof = {"build_run_id": run, "receipt_sha256": hashlib.sha256(raw).hexdigest()}
    if signed is not None or "sbom" in evidence:
        if set(images) != {"app"} or state is None:
            raise Hold("ambiguous SBOM target")
        _store_sbom(state, images["app"], signed, evidence.get("sbom"))
        proof["sbom_sha256"] = signed
    return images, proof


def _store_sbom(state, image, signed, data):
    """Store a digest-addressed CycloneDX SBOM under a trusted state directory."""
    if (
        not isinstance(data, bytes)
        or not isinstance(signed, str)
        or hashlib.sha256(data).hexdigest() != signed
        or not re.fullmatch("[a-f0-9]{64}", signed)
    ):
        raise Hold("SBOM digest mismatch")
    try:
        if json.loads(data).get("bomFormat") != "CycloneDX":
            raise ValueError
    except (ValueError, AttributeError, RecursionError):
        raise Hold("invalid CycloneDX") from None
    value = image.rsplit("@", 1)[-1]
    if not re.fullmatch("sha256:[a-f0-9]{64}", value):
        raise Hold("invalid immutable reference")
    directory = Path(state) / "sboms"
    directory.mkdir(mode=0o700, exist_ok=True)
    trusted_file(directory, directory=True)
    destination = directory / (value + ".cdx.json")
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as stream:
        stream.write(data)
        tmp = Path(stream.name)
    try:
        tmp.chmod(0o600)
        tmp.replace(destination)
    finally:
        tmp.unlink(missing_ok=True)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def _fetch(url, auth_file, accept):
    try:
        auth = trusted_file(auth_file, secret=True).read_text().strip()
        if not re.fullmatch(r"(?:Bearer|Basic) [!-~]+", auth):
            raise Hold("invalid registry authorization header")
        req = Request(url, headers={"Authorization": auth, "Accept": accept})
        with build_opener(ProxyHandler({}), _NoRedirect()).open(req, timeout=12) as res:
            raw = res.read(LIMIT + 1)
            if res.status != 200 or len(raw) > LIMIT:
                raise Hold("invalid registry response")
            return raw
    except (OSError, HTTPException, ValueError):
        raise Hold("registry read failed") from None


def verify_registry(policy, revision, images):
    cfg = policy["image_handoff"]
    result = {}
    for name, ref in images.items():
        host, path = cfg["services"][name]["repository"].split("/", 1)
        base = f"https://{host}/v2/{path}/"
        digest = ref.split("@")[1]
        manifest = _fetch(base + "manifests/" + digest, cfg["registry_auth_file"], MANIFEST)
        if "sha256:" + hashlib.sha256(manifest).hexdigest() != digest:
            raise Hold("manifest digest mismatch")
        obj = _object(manifest)
        desc = obj.get("config")
        if (obj.get("schemaVersion") != 2 or obj.get("mediaType") != MANIFEST or "manifests" in obj
                or not isinstance(desc, dict) or desc.get("mediaType") != CONFIG
                or not DIGEST.fullmatch(str(desc.get("digest")))):
            raise Hold("expected single-platform OCI image manifest")
        config_digest = desc["digest"]
        blob = _fetch(base + "blobs/" + config_digest, cfg["registry_auth_file"], "application/octet-stream")
        if "sha256:" + hashlib.sha256(blob).hexdigest() != config_digest:
            raise Hold("image config digest mismatch")
        config = _object(blob).get("config")
        labels = config.get("Labels") if isinstance(config, dict) else None
        if (not isinstance(labels, dict) or labels.get("net.northlift.deployed-revision") != revision
                or labels.get("org.opencontainers.image.revision") != revision
                or labels.get("org.opencontainers.image.source") != cfg["source_url"]):
            raise Hold("image revision/source mismatch")
        result[name] = config_digest
    return result
