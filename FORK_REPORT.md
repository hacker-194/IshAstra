# Fork Report: IshAstra

**Source:** /home/anjal/Downloads/Strix_Hardened_Project_RELEASE_v3.5.0 (2)/strix-v3.5.0-hardened/.claude/worktrees/strix-cleanup
**Target:** /home/anjal/opensource-staging/IshAstra
**Date:** 2026-12-06

## Files Summary
- **Total files copied:** ~11,255 (including test files, documentation, examples, source code)
- **Directories excluded:** `.git`, `node_modules`, `__pycache__`, `.venv`, `venv`, `.claude`, `.secrets`, `secrets`, `.pytest_cache`, `.ruff_cache`, `.mypy_cache`, `.hypothesis`, `.local`, `.swarm`, `.claude-flow`, `artifacts`, `assets`, `grype-results`, `k8s`, `terraform`, `deploy`, `src/ishastra.egg-info`
- **Files removed:** `.env.production`, `.env.staging.example`, `ishastra.db`, `ishastra_scheduler.db`, `.coverage`, `coverage.json`, `licenses.json`

## Files Removed (Contained Secrets/Internal Data)
- `.env.production` — contained hardcoded test secrets (ISHASTRA_API_KEY, ISHASTRA_AUDIT_HMAC_KEY, ISHASTRA_ENCRYPTION_KEY, ISHASTRA_WEBHOOK_SECRET)
- `ishastra.db` — SQLite database file
- `ishastra_scheduler.db` — SQLite scheduler database
- `.coverage` / `coverage.json` — test coverage data
- `licenses.json` — contained absolute paths to source machine's `.venv` directory

## Secrets Extracted → .env.example
The following secrets were identified and parameterized in `.env.example` (all values are empty placeholders):

### Core Required Secrets
- `ISHASTRA_API_KEY` — Bootstrap admin API key (min 16 chars)
- `ISHASTRA_AUDIT_HMAC_KEY` — Audit chain HMAC key (base64-encoded, min 16 chars decoded)
- `ISHASTRA_ENCRYPTION_KEY` — AES-256-GCM key for secrets at rest (base64, exactly 32 bytes)
- `ISHASTRA_WEBHOOK_SECRET` — Webhook HMAC secret for alert signatures

### Database & Authentication
- `ISHASTRA_DB` / `ISHASTRA_DATABASE_URL` — Database connection (SQLite or PostgreSQL)
- `POSTGRES_PASSWORD` — PostgreSQL schema owner password
- `ISHASTRA_APP_PASSWORD` — PostgreSQL non-owner runtime role password
- `ISHASTRA_SMTP_PASSWORD` — SMTP password for email invitations

### OIDC / SSO
- `ISHASTRA_OIDC_CLIENT_SECRET` — OIDC client secret
- `ISHASTRA_SAML_PRIVATE_KEY` — SAML private key
- `ISHASTRA_SAML_IDP_X509CERT` — SAML IdP certificate

### Infrastructure
- `GRAFANA_PASSWORD` — Grafana admin password
- `KEYCLOAK_ADMIN_PASSWORD` — Keycloak admin password
- `ISHASTRA_REDIS_URL` — Redis connection URL

### Integration Secrets (documented in .env.production.example)
- SMTP, Slack, Jira, GitHub, GitLab, Teams, Mattermost, Splunk, Datadog, Elastic, Azure Sentinel, ServiceNow, PagerDuty, OTEL, Sentry, Vault, AWS, Azure Key Vault, GCP

## Internal References Replaced

### GitHub Organization References
| File | Old Value | New Value | Occurrences |
|------|-----------|-----------|-------------|
| `README.md` | `hacker-194/IshAstra` | `your-github-org/IshAstra` | 8 |
| `pyproject.toml` | `https://github.com/hacker-194/IshAstra` | `https://github.com/your-github-org/IshAstra` | 5 |
| `Makefile` | `ghcr.io/hacker-194` | `ghcr.io/your-github-org` | 1 |
| `action.yml` | (uses relative path) | (unchanged - uses `$ACTION_PATH`) | 0 |

### Domain References
| File | Old Value | New Value | Occurrences |
|------|-----------|-----------|-------------|
| `src/ishastra/dr.py` | `ishastra-us-east.example.com` | `ishastra-us-east.your-domain.com` | 1 |
| `src/ishastra/dr.py` | `ishastra-us-west.example.com` | `ishastra-us-west.your-domain.com` | 1 |
| `src/ishastra/dr.py` | `ishastra-eu-west.example.com` | `ishastra-eu-west.your-domain.com` | 1 |
| `README.md` | `api.yourdomain.com` | `api.your-domain.com` | 1 |

### Scope Example Files (Sanitized Tokens)
| File | Changes |
|------|---------|
| `scope.example.json` | Bearer token `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...` → `REPLACE_WITH_YOUR_BEARER_TOKEN`; Session cookies → `REPLACE_WITH_YOUR_SESSION_ID` / `REPLACE_WITH_YOUR_CSRF_TOKEN` |
| `examples/scopes/acme-corp.json` | Bearer tokens (JWT) → `REPLACE_WITH_YOUR_BEARER_TOKEN`; Session cookies → `REPLACE_WITH_YOUR_SESSION_ID` |

### Kubernetes Secrets Naming
| File | Old Value | New Value |
|------|-----------|-----------|
| `scripts/generate-secrets.py` | `strixSecrets:` | `ishastraSecrets:` |

### Docker Compose Network Subnets (Preserved - Standard Docker Networks)
- `172.28.0.0/16` (ishastra-network) — standard Docker bridge subnet
- `172.29.0.0/16` (ishastra-worker-net) — standard Docker internal subnet

## Warnings / Items Needing Manual Review
- [ ] Verify all integration endpoints in `examples/integrations.yaml` use placeholder values (they currently use `example.com`, `company.atlassian.net`, etc. as documented templates)
- [ ] Review `examples/scopes/` files — they contain example scopes with placeholder domains (`acmecorp.com`, `examplebank.com`, `globex.com`, `httpbin.org`) which are acceptable as documentation
- [ ] The `docker-compose.yml` contains standard Docker network subnets (172.28.0.0/16, 172.29.0.0/16) — these are not internal IPs but standard Docker defaults
- [ ] Documentation files (`docs/scope-gate/concepts.md`, etc.) contain private IP examples (10.0.0.0/8, 192.168.0.0/16) as educational examples — acceptable
- [ ] CLI help text references `example.com` as usage examples — acceptable as user-facing documentation

## Next Step
Run `opensource-sanitizer` to verify sanitization is complete:

```bash
cd /home/anjal/opensource-staging/IshAstra
# Run the sanitizer to verify no secrets remain
# (Tool not yet invoked - this is the next pipeline stage)
```

## License
Apache-2.0 (copied from source LICENSE file)