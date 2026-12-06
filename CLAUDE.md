# IshAstra

**Version:** 4.0.0 | **Port:** 8000 (API), 8080 (Egress Gateway) | **Stack:** Python 3.12+, FastAPI, uvicorn, Redis, PostgreSQL/SQLite

## What

Authorization-first security assessment platform: every outbound connection is validated against a signed scope document before any network contact. Runs Nuclei, nmap, SQLMap, Nikto through adapters that re-check the Scope Gate. Emits SARIF, signed evidence bundles, and compliance reports.

## Quick Start

```bash
./setup.sh              # First-time setup
ishastra demo           # Self-contained demo (localhost only, SQLite)
# Or with Docker:
cp .env.example .env    # Set POSTGRES_PASSWORD, GRAFANA_PASSWORD
docker compose up -d    # API at http://localhost:8000
```

## Commands

```bash
# Development
pip install -c constraints.txt -e ".[dev]"   # Install with dev dependencies
ishastra serve --host 0.0.0.0 --port 8000    # Start API server
ruff check src tests scripts                 # Lint
mypy src                                     # Type check
pytest                                       # Run tests
pytest tests/unit/ -v                        # Unit tests only
pytest tests/integration/ -v                 # Integration tests (require nmap/nuclei)

# CLI Assessment
ishastra assess run --target https://example.com --scope scope.json --profile web
ishastra assess submit --target https://example.com --scope scope.json --profile web-deep
ishastra assess status --job-id <id>
ishastra assess list --tenant <tenant>

# Scope Management
ishastra scope-wizard                        # Interactive scope creation
ishastra scope-sign --scope scope.json --key key.pem --kid <kid> --output scope-signed.json
ishastra scope-keygen --key key.pem --jwks jwks.json --kid <kid>
ishastra grant --program "Test" --authorized-by "Me" --ref "REF-001" --include example.com --network 10.0.0.0/8 --port 443 --out grant.json

# Evidence & Compliance
ishastra bundle --job <job-id> --scope scope.json --key key.pem --kid <kid> -o evidence.zip
ishastra bundle --verify evidence.zip --jwks jwks.json
ishastra evidence --target https://example.com --scope scope.json --format pdf --output report.pdf

# Docker
cp .env.example .env
# Edit .env: POSTGRES_PASSWORD, GRAFANA_PASSWORD, ISHASTRA_API_KEY, ISHASTRA_AUDIT_HMAC_KEY, ISHASTRA_ENCRYPTION_KEY
docker compose up -d --build

# Worker & Gateway (separate processes)
ishastra worker                              # Redis Streams worker
ishastra gateway                             # Egress gateway (CONNECT proxy)

# Database
ishastra migrate                             # Run migrations
ishastra backup --out ./backups              # Create verified backup
ishastra dr health                           # DR health check
```

## Architecture

```
src/ishastra/
├── api/              # FastAPI REST API (routes, auth, deps, schemas)
├── core/             # Core business logic
│   ├── scope.py      # Scope Gate: 3-layer default-deny authorization
│   ├── jobs.py       # Job orchestration & execution
│   ├── adapters.py   # Built-in adapters (HTTP, Crawler, Nuclei, nmap, etc.)
│   ├── adapter_base.py  # Adapter base class & checked_destination()
│   ├── findings.py   # Finding model & SARIF export
│   ├── store.py      # SQLite/PostgreSQL persistence
│   ├── policies.py   # Engagement policies & API keys
│   ├── queue.py      # In-process / Redis Streams / PostgreSQL queue
│   └── worker_runner.py  # Worker process entry
├── security/
│   ├── egress/       # Egress gateway (CONNECT proxy for tools)
│   └── signing/      # Ed25519 signing for evidence/capabilities
├── operator/         # Kubernetes operator (CRDs: Tenant, Policy, AssessmentJob)
├── compliance/       # NRB, NTA, NCSP control mappings
├── lab/              # Detection benchmark & evaluation
├── plugins/          # Adapter plugin system (ishastra.adapters entry point)
├── cli.py            # All CLI subcommands
├── config.py         # Settings via environment variables
├── proof.py          # IshAstra Proof: cryptographic audit chain
└── bundle.py         # Signed evidence bundles (Ed25519 manifest + SHA-256 pins)
```

**Data Flow:** API → Job Queue (in-process/Redis/k8s) → Worker → Scope Gate (3 layers) → Adapters → Findings Engine → Store → Export (SARIF, Evidence Bundle, HTML, PDF, Compliance)

**Key Principles:**
- Default-deny: every outbound connection passes through `scope.check()` / `scope.destination()`
- Adapter re-checks scope internally — never trust caller validation
- ContextVar per-task scope binding for multi-tenant isolation
- TLA+ verified: 6 invariants, 21.4M states model-checked

## Key Files

```
src/ishastra/core/scope.py           # Scope Gate (Layer 1/2/3 authorization)
src/ishastra/core/jobs.py            # Job prepare/execute/coverage
src/ishastra/core/adapters.py        # Built-in adapters (13 adapters)
src/ishastra/core/adapter_base.py    # Adapter base + checked_destination()
src/ishastra/core/findings.py        # Finding model + SARIF export
src/ishastra/core/store.py           # Persistence (SQLite/PG + RLS)
src/ishastra/core/policies.py        # Engagement policies & API keys
src/ishastra/api/app.py              # FastAPI app factory
src/ishastra/api/security.py         # API key auth + rate limiting
src/ishastra/proof.py                # IshAstra Proof (audit chain)
src/ishastra/bundle.py               # Signed evidence bundles
src/ishastra/cli.py                  # All CLI commands
src/ishastra/config.py               # Settings (env vars)
src/ishastra/security/egress/gateway.py  # Egress CONNECT proxy
```

## Configuration

All configuration via environment variables (see `src/ishastra/config.py`). Key settings:

| Variable | Required | Description |
|----------|----------|-------------|
| `ISHASTRA_API_KEY` | Yes | Admin API key (generate: `secrets.token_urlsafe(32)`) |
| `ISHASTRA_DB` | No | SQLite path (default: `ishastra.db`) |
| `ISHASTRA_DATABASE_URL` | No | PostgreSQL URL (overrides ISHASTRA_DB) |
| `ISHASTRA_SCOPE_FILE` | Yes* | Path to signed scope.json |
| `ISHASTRA_SCOPE_JWKS` | Yes* | Path to JWKS for scope verification |
| `ISHASTRA_AUDIT_HMAC_KEY` | Yes* | Base64 32-byte HMAC key for audit chain |
| `ISHASTRA_ENCRYPTION_KEY` | Yes* | Base64 32-byte key for encrypted auth configs |
| `ISHASTRA_REDIS_URL` | No | Redis URL for queue (default: none = in-process) |
| `ISHASTRA_QUEUE_MODE` | No | `in-process` \| `redis-streams` \| `postgres` |
| `ISHASTRA_LOG_LEVEL` | No | Log level (default: INFO) |
| `ISHASTRA_ENV` | No | `development` \| `production` |
| `ISHASTRA_WORKERS` | No | Worker concurrency (default: 1) |

*Required in production; `ishastra demo` generates them automatically.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).