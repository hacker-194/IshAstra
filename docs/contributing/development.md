# Development Guide

This guide covers local setup, common commands, and the repository layout for contributors.

## Prerequisites

- Python 3.12 or newer
- Git
- Docker and Docker Compose (only for the single-host stack)
- Kubernetes and Helm (only for cluster deployment work)

The project uses Python for the API, workers, and adapters.

## Local setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -c constraints.txt -e ".[dev,otel]"
ishastra --version
```

Useful optional extras:

- `postgres`: async PostgreSQL support
- `k8s-jobs`: Kubernetes Jobs queue support
- `test`: test tools
- `benchmark`: Locust load tests
- `dr`: disaster recovery helpers
- `vault`, `slsa`: optional integrations

## Common commands

| Task | Command |
| --- | --- |
| Create a signed scope | `ishastra scope-wizard --output scope.json --sign` |
| Run the API server | `ishastra serve --host 127.0.0.1 --port 8000` |
| Run the egress gateway | `ishastra worker gateway` |
| Run tests | `python -m pytest -q --no-cov` |
| Run tests with coverage | `python -m pytest` |
| Lint | `ruff check src tests scripts` |
| Format check | `ruff format --check src tests scripts` |
| Type check | `mypy src/ishastra` |
| Local readiness checks | `make readiness` |
| Build docs | `mkdocs build --strict` |

For a local server, set `ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`,
`ISHASTRA_ENCRYPTION_KEY` and `ISHASTRA_SCOPE_JWKS=config/scope-jwks.json`.
See the [Quick Start](../quickstart/local-dev.md) guide.

## Repository layout

- `src/ishastra/`: application package
  - `api/`: FastAPI routes, auth middleware, and static UI
  - `core/`: scope gate, adapters, queue, jobs, storage, and proof logic
  - `security/`: authorization, egress gateway, and capability tokens
  - `compliance/`: compliance evidence mappings
  - `operator/`, `dr.py`, `slsa.py`, `vault.py`: optional operations and integrations
  - `plugins/`: built-in out-of-process plugin files and template
- `tests/`: unit, integration, security, and end-to-end tests
- `docs/`: MkDocs documentation
- `deploy/`: single-host Compose, Helm chart, monitoring, and reverse-proxy examples
- `scripts/`: maintenance and verification scripts
- `.github/workflows/`: CI, security, and release workflows

## Workflow

1. Create a branch from `main`.
2. Make the smallest change that fixes the issue or adds the feature.
3. Add or update tests for behavior changes.
4. Run the checks that cover the change.
5. Open a pull request and fill in the template.

## Adding an adapter

Read [Custom Adapters](../adapters/custom.md) and the
[Adapter SDK reference](../adapters/sdk.md). The minimal working example is
`examples/adapter-hello/ishastra_adapter_hello.py`.
