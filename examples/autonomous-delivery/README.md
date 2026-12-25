# Autonomous delivery pilot example

Minimal disposable Docker Compose application demonstrating Northlift's
policy-based delivery, functional production verification, isolated test data,
and safe automatic rollback.

## Endpoints

- `GET /health` — container liveness probe.
- `GET /ready` — dependency readiness (`PRAGMA quick_check` on SQLite).
- `GET /version` — returns the deployed Git revision (`NORTHLIFT_DEPLOY_REVISION`).
- `GET /metrics` — Prometheus exposition (`northlift_*` series).
- `POST /api/items`, `GET /api/items/<id>`, `DELETE /api/items/<id>` — item
  pricing API with 10% bulk discount (`quantity >= 10`) and isolated synthetic
  test-run tagging via `X-Northlift-Verify-Run`.

## Contracts

- `ci-local/delivery-verify.json` defines revision echo, readiness, and
  isolated functional round-trip checks with guaranteed cleanup.
- `ci-local/ops-diagnostics.json` declares read-only Prometheus and Komodo
  diagnostic capabilities served exclusively through `tools/ops_broker.py`.
- Enrollment remains `ci-only` until an owner explicitly approves an
  outside-checkout delivery policy for this repository.
