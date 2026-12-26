# Northlift Delivery Lab

[![CI](https://github.com/northlift/delivery-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/northlift/delivery-lab/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/northlift/delivery-lab)](https://github.com/northlift/delivery-lab/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Northlift Delivery Lab is a disposable, self-contained CI/CD and deployment lab.
A real Git change moves through Forgejo CI, protected merge, signed build
receipts and SBOMs, policy-gated Komodo deployment, behavioral verification, and
automatic rollback. Everything runs under rootless Docker with checksum-pinned
inputs, loopback-only ports, and no production access.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/delivery-lab-overview-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/delivery-lab-overview-light.svg">
  <img alt="Northlift Delivery Lab four-stage delivery flow (Change and CI, Build and publish, Deploy and verify, Report and recover) across isolated CI, control, and target Docker networks with loopback-only ports." src="assets/delivery-lab-overview-light.svg" width="880">
</picture>

**[What it proves](#what-it-proves)** · [Quick start](#quick-start) · [Architecture](#architecture) · [Trust boundary](#trust-boundary) · [Verification](#verification) · [License](#license)

## What it proves

- **Verified delivery:** pull request, required Forgejo CI, protected main,
  digest-pinned image, signed build receipt and CycloneDX SBOM, policy-gated
  Komodo deployment, and health and behavior verification.
- **Failure and recovery:** a deliberate regression fails verification and
  rolls back to the last-known-good image; a repaired revision is deployed
  from the restored state with exact revisions, digests, and receipts.
- **Policy and security boundaries:** candidate CI jobs hold no deployment
  secrets or Docker socket; anti-weakening checks, privileged Compose
  escalation, scoped credentials, feedback HMAC, and source filtering are
  exercised as negative probes.
- **Reproducible evidence:** `make lab-e2e` runs eight scenarios, including
  rollback, repair, provenance, and security checks, and writes a redacted JSON
  receipt.

## Quick start

```sh
make lab-doctor   # verify host prerequisites; exits 0 or 77 with JSON reasons
make lab-up       # start rootless engine, Forgejo, runners, registry, Komodo, worker
make lab-e2e      # run all eight delivery, failure, recovery and security scenarios
make lab-down     # remove containers, networks, volumes and processes
```

`make lab-e2e` writes a redacted receipt in the run's `evidence/` directory and
prints its path; `make lab-down` keeps the reusable engine cache and retains a
copy under `~/.cache/northlift-lab/receipts/`. For a cold start, run
`python3.12 lab/labctl.py down --purge-cache` before `make lab-up`. Purging
removes the engine cache, downloads, and retained receipts. Optional observability and secret profiles:
`NORTHLIFT_LAB_PROFILES=prometheus,openbao make lab-up`.

Requires Linux x86_64 with AVX, Python 3.12.12, unprivileged user namespaces,
and 65,536 subuid/subgid mappings; the first run needs outbound HTTPS and about
4 GiB of cache space. Full host details and troubleshooting are in
[lab/README.md](lab/README.md).

## Architecture

The lab runs inside one owner-only rootless Docker engine with three networks:
CI carries the candidate runner and Forgejo; control carries Forgejo, the
publisher, TLS registry, BuildKit proxy, delivery worker, feedback sink, and
Komodo; target carries `delivery-pilot` and the delivery worker's verification
interface. Candidate CI jobs cannot reach the Docker socket, registry push
credentials, Komodo keys, or delivery secrets. A separate publisher runner
builds the merged revision and signs its build receipt, while the delivery
worker enforces policy, deploys through Komodo, verifies behavior, and records
signed feedback.

Key paths: `lab/labctl.py` (lab controller), `tools/delivery.py` and
`tools/delivery_policy.py` (worker policy and deployment),
`tools/image_provenance.py` (receipt verification), `examples/autonomous-delivery/`
(fixture app), and `tests/test_lab_*.py` (hermetic guards).

## Trust boundary

- **Local, disposable, trusted-fixture use only.** Generated credentials,
  certificates, signing keys, stacks, and data stay on loopback-only ports and
  are removed on teardown. Do not run against production infrastructure or
  place real data in the lab.
- **Container separation is an operational boundary, not a hard
  security-isolation proof.** The publisher's BuildKit runs with
  `--oci-worker-no-process-sandbox`; do not use the lab to build or execute
  untrusted repositories.
- **Fail-closed controls:** doctor checks, the engine lock, generated policy
  config, feedback HMAC, and secret extraction are exercised by the hermetic
  suite; runtime policy gates and receipt redaction are verified in
  `make lab-e2e`. The lab is not production evidence or a production isolation
  qualifier.

## Verification

`make test` runs the hosted-safe hermetic suite without Docker or lab
networking: pin validation, generated configuration, fail-closed doctor, lock
and cleanup guards, feedback ledger behavior, and clean-room export checks.
GitHub Actions runs it on Ubuntu 24.04 with Python 3.12.12.

The rootless E2E suite is validated locally from a fresh clone on a clean Ubuntu
24.04 x86_64 KVM virtual machine with a cold cache: the public tests,
`lab-doctor`, all eight `make lab-e2e` scenarios, clean teardown, and
`down --purge-cache` passed, and the redacted receipt contained no secret
values. Hosted runners cannot reliably provide unprivileged user namespaces and
the local engine required by the full lab, so that suite remains a manual local
run.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Runtime
third-party components are inventoried in
[lab/THIRD_PARTY_NOTICES.md](lab/THIRD_PARTY_NOTICES.md).
Report security vulnerabilities as described in [SECURITY.md](SECURITY.md).
