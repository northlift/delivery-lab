# Northlift Delivery Lab

[![CI](https://github.com/northlift/delivery-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/northlift/delivery-lab/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/northlift/delivery-lab)](https://github.com/northlift/delivery-lab/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A one-command, disposable end-to-end environment for the Northlift delivery
pipeline. It runs a real source change through local Git hosting, CI, image
publishing with signed provenance, deployment, functional verification,
rollback, repair, and signed feedback using checksum-pinned local components.

This repository is a sanitized public snapshot for local, trusted-fixture
experimentation. It is non-production and does not connect to private Northlift
infrastructure.

**[What it demonstrates](#what-it-demonstrates)** · [Platform and prerequisites](#platform-and-prerequisites) · [Quick start](#quick-start) · [Safety boundaries](#safety-boundaries) · [Tests and CI](#tests-and-ci) · [License](#license) · [Security](SECURITY.md)

## What it demonstrates

- Real GitHub-style/Forgejo-style change flow with native CI and protected
  owner merge boundaries
- Rootless Docker and BuildKit built from checksum-pinned downloads (no host
  Docker daemon required)
- A local TLS OCI registry, Forgejo and Actions runner, Komodo Core/Periphery
  with MongoDB, delivery receiver/worker, and signed feedback sink
- Successful verified deployment, deliberate failing verification with rollback
  to the last-known-good image, repair, provenance checks, and negative probes
- Optional `prometheus` and `openbao` profiles for observability and secret
  handling evidence

## Platform and prerequisites

Supported platform: **Linux x86_64 (amd64) with AVX** (the pinned MongoDB
image requires AVX), unprivileged user namespaces and subordinate UID/GID
ranges. Run as a normal non-root user; no host Docker daemon or root access
is required.

- Python 3.12.12 exactly (the template bootstrap enforces this patch
  version) on `PATH` as `python3.12`
- `git`, `node`, `npm`, `openssl`, `curl`, and `make`
- standard Linux namespace and network tools: `sysctl`, `ip`, `nsenter`
- Executable `/usr/bin/newuidmap` with distribution-provided setuid permissions
- Subordinate ID ranges of at least 65,536 IDs in `/etc/subuid` and `/etc/subgid`
- Unprivileged user namespaces enabled (`unshare --user --map-root-user true`)
- At least 4 GiB free under `~/.cache/northlift-lab`
- Outbound HTTPS on the first run to download checksum-pinned binaries and
  containers

See [lab/README.md](https://github.com/northlift/delivery-lab/blob/main/lab/README.md)
for the full platform, lifecycle, optional profile, isolation, and
troubleshooting documentation.

## Quick start

```sh
make lab-doctor
make lab-up
make lab-e2e
make lab-down
```

For a genuine cold start:

```sh
python3.12 lab/labctl.py down --purge-cache
make lab-up
make lab-e2e
make lab-down
```

## Safety boundaries

**Local, disposable, trusted-fixture use only.** The lab does not connect to a
live production host, registry, Komodo server, Paseo daemon, or credential
store. Generated accounts, tokens, certificates, signing keys, stacks, and data
are discarded on teardown. Do not place real or personal data in it.

The lab runs containers under one operator-owned rootless Docker daemon.
Container separation is an operational boundary for the fixture exercise, not a
hard security-isolation proof. Do not use the lab to build or execute untrusted
repositories.

## Tests and CI

The hosted-safe suite runs hermetic lab unit tests and clean-room checks without
a Docker daemon or lab network access:

```sh
make test
```

The included GitHub Actions workflow pins `ubuntu-24.04` and Python 3.12.12 so
its interpreter is available from the setup-python version manifest.

The real rootless end-to-end lab is a manual local run because hosted CI runners
cannot reliably provide the required user namespaces and persistent lab engine.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party
components downloaded at runtime remain under their own licenses; see
[lab/THIRD_PARTY_NOTICES.md](https://github.com/northlift/delivery-lab/blob/main/lab/THIRD_PARTY_NOTICES.md).

## Security

See [SECURITY.md](SECURITY.md) for the private vulnerability reporting process.
