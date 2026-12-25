# Third-party notices for the disposable lab

This is an inventory for the lab's pinned downloads, container images, and
tool versions. It is not a substitute for the upstream license texts. The lab
downloads tools and images at runtime and does not redistribute engine
tarballs, container images, or package caches in the repository. Verify
upstream notices and license texts before any external redistribution.

## Container images

Pinned image references and digests are in [pins.json](pins.json).

| Component | Upstream / pin | License family (verify upstream) |
| --- | --- | --- |
| Forgejo | `codeberg.org/forgejo/forgejo` (`17.0.0`, index digest pinned) | GPL-3.0-or-later |
| Forgejo runner | `data.forgejo.org/forgejo/runner` (digest pinned) | Forgejo runner upstream license; verify artifact notices |
| Komodo Core | `ghcr.io/moghtech/komodo-core` (digest pinned) | GPL-3.0 |
| Komodo Periphery | `ghcr.io/moghtech/komodo-periphery` (digest pinned) | GPL-3.0 |
| MongoDB | `docker.io/library/mongo` (digest pinned) | SSPL-1.0 |
| OpenBao | `quay.io/openbao/openbao` (digest pinned) | MPL-2.0 |
| Docker engine | `docker-29.10.2.tgz` (checksum pinned) | Apache-2.0 |
| Docker BuildKit | `buildkit-v0.35.2` (checksum pinned) | Apache-2.0 |
| Docker Distribution (registry) | `docker.io/library/registry` (digest pinned) | Apache-2.0 |
| rootlesskit | `v3.4.0` (checksum pinned) | Apache-2.0 |
| slirp4netns | `v1.3.8` (checksum pinned) | GPL-2.0 |
| fuse-overlayfs | `v1.18` (checksum pinned) | GPL-2.0-or-later (verify upstream) |
| Prometheus | `docker.io/prom/prometheus` (digest pinned) | Apache-2.0 |
| Python | `python:3.12.12-slim-bookworm` (digest pinned) | PSF-2.0 |
| Node.js | `node:24-bookworm-slim` (digest pinned) | MIT |

## Host and job tools and lockfiles

The lab's pinned tool versions are recorded in [pins.json](pins.json) under
`tools` (Docker Compose 2.40.3, gitleaks 8.30.1, Node.js 24, Python 3.12.12,
squawk 2.51.0, uv 0.9.13, Vale 3.12.0). The template repository's locked tool
definitions and package lockfiles are the source of truth for their transitive
dependencies:

- `ci/policy/tools.json`, `ci/policy/package-lock.json`, and
  `ci/policy/quality-js/package-lock.json` for documentation and JavaScript
  quality tools;
- `ci/policy/quality-python.txt` lock data and the Python bootstrap pins in
  `ci/bootstrap.py`;
- `examples/python-app/uv.lock` for the packaged Python example fixture.

Hosted CI and self-hosted lab workflows pin external actions by full commit
SHA and container images by digest; the exact workflow files present in an
installed or exported checkout are the authoritative inventory.

The engine asset URLs and SHA-256 checksums in [pins.json](pins.json) pin the
rootless Docker, BuildKit, rootlesskit, slirp4netns, and fuse-overlayfs
downloads. No generated lab keys, engine tarballs, container images, or
`node_modules` directories are committed by this lab.
