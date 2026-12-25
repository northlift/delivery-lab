# Northlift disposable end-to-end lab

This directory contains a self-contained, disposable qualification lab for the
Northlift delivery path. It provisions a local rootless Docker engine and
BuildKit, a local Forgejo service and Actions runners, a TLS OCI registry,
Komodo Core and Periphery with MongoDB, the delivery receiver and worker, a
feedback sink, and an optional Prometheus/OpsBroker and OpenBao setup.

**Local, disposable, trusted-fixture use only.** The lab is non-production:

- Nothing in this directory connects to a live Forgejo host, production
  registry, Komodo server, Paseo daemon, or real credential store.
- All accounts, repositories, tokens, TLS certificates, signing keys, stack
  definitions, and data are generated per run and discarded on teardown.
- The fixture app is a synthetic sample with SQLite data; do not place real or
  personal data in it.
- Containers share one operator-owned rootless Docker daemon. Container
  separation is an operational boundary for this fixture exercise, not a
  hard security-isolation proof. The candidate-job probe checks the expected
  lab boundaries but does not qualify production isolation.
- Do not run this lab as a fallback for the production owner-host operations,
  and do not publish its generated keys or receipts as production evidence.

## Platform and prerequisites

Supported platform: **Linux x86_64 (amd64) with AVX** (the pinned MongoDB
image requires AVX), with unprivileged user namespaces and subordinate
UID/GID ranges. The controller runs as your normal non-root user; no host
Docker daemon or root access is required.

Required host tools and settings:

- Python 3.12.12 exactly (the template bootstrap enforces this patch
  version) on `PATH` as `python3.12`;
- `git`, `node`, `npm`, `openssl`, `curl`, and `make`;
- standard Linux namespace and network tools: `sysctl`, `ip`, `nsenter`;
- executable `/usr/bin/newuidmap` with the matching setuid helper permissions
  supplied by the distribution (the lab downloads its own checksum-pinned
  Docker, BuildKit, rootlesskit, slirp4netns, and fuse-overlayfs binaries);
- subordinate ID ranges of at least 65,536 IDs for the current user in
  `/etc/subuid` and `/etc/subgid`;
- unprivileged user namespaces enabled (`unshare --user --map-root-user true`);
- at least 4 GiB free space under the lab cache
  (`~/.cache/northlift-lab` by default);
- outbound HTTPS access on the first run to download checksum-pinned Docker,
  Docker rootless extras, BuildKit, rootlesskit, slirp4netns, fuse-overlayfs,
  and pinned container images. Later runs reuse the engine image/build cache
  unless it is purged.

Run the structured prerequisite check first. It exits `0` when all checks pass
and `77` with a JSON `status: "blocked"` and `blocked_reasons` when a
prerequisite is missing:

```sh
make lab-doctor
# equivalent: python3.12 lab/labctl.py doctor --json
```

The doctor check never starts an engine or modifies the host. To exercise the
fail-closed path explicitly, for example in a test, point
`NORTHLIFT_LAB_NEWUIDMAP` at a nonexistent executable.

## Quickstart

The supported flow is doctor, up, end-to-end run, then down:

```sh
make lab-doctor
make lab-up
make lab-e2e
make lab-down
```

`make lab-up` acquires an exclusive non-blocking `engine.lock`, starts the
pinned rootless engine, builds the lab runner images, and creates the Forgejo
repositories, runners, registry, Komodo stack inputs, and delivery worker. A
second concurrent `lab-up` exits with a structured `blocked` reason instead of
starting another engine.

`make lab-e2e` runs the delivery scenarios against the active run: owner-gated
bootstrap R0, a safe auto-deployed change R1, a failing functional check R2
with rollback to the verified last-known-good image, a repair R3 based on the
post-rollback state, anti-weakening and Compose escalation cases, negative
security probes, and signed image-provenance checks. Each scenario records
exact revisions, digests, CI run IDs, Komodo identities, verification
receipts, feedback events, durations, and cleanup state. The command prints
the JSON receipt path; the receipt is written under the run's `evidence/`
directory and a redacted copy is retained under
`~/.cache/northlift-lab/receipts/` after teardown. Receipts and logs redact
generated secret values and container environment values.

`make lab-down` removes the run's containers, networks, volumes, and all run
processes, then releases the engine lock. It leaves the persistent engine
image/build cache in `~/.cache/northlift-lab/engine` for the next clean run.
For a genuine cold start, remove that cache and start again:

```sh
python3.12 lab/labctl.py down --purge-cache
make lab-up
make lab-e2e
make lab-down
```

## Optional profiles

Profiles are opt-in and are selected with `--profiles` or
`NORTHLIFT_LAB_PROFILES`:

```sh
python3.12 lab/labctl.py up --profiles prometheus,openbao
python3.12 lab/labctl.py e2e
python3.12 lab/labctl.py down
```

- `prometheus` starts a disposable Prometheus and the read-only OpsBroker,
  enables operational metrics thresholds in the seeded delivery contract, and
  records an OpsBroker metrics query plus audit evidence during the end-to-end
  run.
- `openbao` starts a disposable OpenBao dev server, configures an AppRole and
  KV v2 secret, and validates AppRole login and secret readback through the
  lab's OpenBao helper. No token is persisted in run evidence.

The same profiles can be selected through the make target:

```sh
NORTHLIFT_LAB_PROFILES=prometheus,openbao make lab-up
make lab-e2e
make lab-down
```

## Isolation and operational notes

- Control-plane services use the fixed loopback-only lab ports and dedicated
  lab networks. The registry uses a per-run CA and separate per-service
  credentials for the publisher and worker. Distribution authenticates both
  users from one htpasswd file without per-action ACLs, so the separation is by
  credential distribution rather than registry-enforced pull/push permission.
- Worker and candidate runner jobs use dedicated Forgejo users, scoped tokens,
  and repository-scoped runners. Candidate jobs run in a separate CI network
  and must not receive the Docker socket, registry push credentials, Komodo
  keys, feedback signing secret, or delivery worker token.
- The run directory and generated secrets are owner-only (`0700`/`0600`).
  Generated keys, certificates, engine tarballs, container images, and
  `node_modules` are never committed to the repository.
- If a run is interrupted, run `python3.12 lab/labctl.py down` before starting
  another. The next `lab-up` also removes stale runtime containers, volumes,
  and networks owned by the lab subnets; it does not terminate leftover daemons
  from a crashed run.
- The publisher's BuildKit worker runs without the BuildKit process sandbox
  (`--oci-worker-no-process-sandbox`) and builds the candidate repository's
  Dockerfile. That is acceptable only for the documented trusted-fixture
  scope; do not use this lab to build or execute untrusted repositories.

## Hermetic tests and CI

The hosted-safe `make test` lane runs the hermetic lab unit tests and contract
checks without a Docker daemon or lab network access. These tests cover pin
validation, generated lab configuration, fail-closed doctor and lock guards,
feedback-sink ledger behavior, and a clean-room copy of the explicit
[public export manifest](export-manifest.json). The manifest copies only named
tracked paths (never globs), scans the copied tree for non-local email
addresses, and runs its lab checks independently.

In the source template repository, hosted-safe CI also exposes `make qualify`
where its pinned local prerequisites are present. The real rootless E2E lab
requires a dedicated Linux self-hosted runner and is never scheduled on the
hosted-safe lane. In the source template repository it is available only
through a manual, opt-in workflow. Do not point that workflow at a shared
production runner or provide real deployment secrets.

## Third-party notices

Pinned third-party components, image digests, engine checksums, and tool
versions used by the lab are inventoried in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Verify upstream license texts
and notices before any external redistribution; the lab does not vendor or
redistribute those binaries or images.
