# Testing Guide

IshAstra uses pytest. The test suite covers unit, integration, security, and end-to-end paths.

## Test layout

- `tests/unit/`: fast tests with no external services
- `tests/integration/`: database, queue, Kubernetes, and adapter integration tests
- `tests/security/`: scope, authorization, redaction, and adversarial tests
- `tests/e2e/`: API checks against a running server
- `tests/conftest.py`: shared fixtures

## Running tests

```bash
# Full suite without coverage (matches the fast CI path)
python -m pytest -q --no-cov

# Full suite with coverage (60% minimum)
python -m pytest

# One directory or file
python -m pytest tests/unit/ -q --no-cov
python -m pytest tests/unit/test_adapters.py -q --no-cov

# One test
python -m pytest tests/unit/test_repository_consistency.py -q --no-cov
```

Useful commands from the Makefile:

- `make test`: full suite with coverage
- `make test-unit`: unit tests with verbose output
- `make readiness`: lint, format check, type check, tests, PostgreSQL suites when configured, Bandit, pip-audit, and the security gate

## Test markers

Markers are declared in `pyproject.toml`: `unit`, `integration`, `e2e`, `slow`,
`auth`, `scope`, `external`, `asyncio`, and `k8s`. Use `-m <marker>` to select a
group.

## PostgreSQL tests

PostgreSQL suites skip unless `ISHASTRA_TEST_PG_DSN` is set:

```bash
export ISHASTRA_TEST_PG_DSN=postgresql://postgres:postgres@127.0.0.1:5432/ishastra_test
python -m pytest tests/test_rls.py tests/integration/test_pg_queue.py \
  tests/integration/test_pg_job_transitions.py \
  tests/integration/test_verifier_read_only.py -q --no-cov
```

## End-to-end API tests

Start the API server, then run the E2E tests with `ISHASTRA_E2E_BASE_URL`:

```bash
ISHASTRA_E2E_BASE_URL=http://127.0.0.1:18000 python -m pytest tests/e2e/ -m e2e -q --no-cov
```

The Compose stack has its own smoke check:

```bash
ISHASTRA_API_KEY=your-key python scripts/compose_e2e.py --base-url http://127.0.0.1
```

## Example test

```python
from ishastra.core.adapter_base import validate_contract
from ishastra.core.adapters import ADAPTERS


def test_built_in_adapters_have_valid_contracts() -> None:
    for adapter in ADAPTERS.values():
        validate_contract(adapter)
```

## Coverage and quality checks

- Coverage omits optional operator, Kubernetes, plugin, and integration modules; see `[tool.coverage.run]` in `pyproject.toml`.
- Ruff and mypy settings live in `pyproject.toml`.
- CI runs Python 3.12, 3.13, and 3.14.
