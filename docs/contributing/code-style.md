# Code Style Guide

IshAstra is Python 3.12+ only. Use `ruff` for formatting and linting and `mypy` for type checks.

## Tools

```bash
ruff format src tests scripts
ruff check src tests scripts
mypy src/ishastra
```

Configuration lives in `pyproject.toml`:

- line length: 110
- target version: Python 3.12
- lint rules: E, F, W, I, UP, B, SIM, C4, PIE, RET
- mypy: Python 3.12, missing imports ignored, unused ignores warned

## General rules

- Keep changes focused and small.
- Add type hints to public functions and methods.
- Write clear docstrings for public classes and functions.
- Add a test for behavior changes.
- Do not add a new dependency when the standard library or an existing dependency is enough.

## Naming

| Item | Style | Example |
| --- | --- | --- |
| Classes | PascalCase | `ScopeGate` |
| Functions and methods | snake_case | `checked_destination` |
| Constants | UPPER_SNAKE_CASE | `ADAPTER_PLUGIN_GROUP` |
| Private helpers | Leading underscore | `_load_plugin_adapters` |
| Type variables | PascalCase suffix | `ModelT` |

## Imports

Order imports as standard library, third-party, then local package imports. Ruff's import sorting enforces this.

```python
from __future__ import annotations

import threading
from typing import Any

from ishastra.core.adapter_base import Adapter, AdapterResult
from ishastra.core.findings import Finding
```

## Async code

Use async functions for I/O in the API and clients. Keep blocking tool calls off the event loop; adapters use `threading.Event` for cancellation and run synchronously inside worker threads.

## Errors and validation

- Fail closed on scope, authentication, and egress checks.
- Raise specific exceptions instead of returning silent failures.
- Include actionable messages in errors.
- Validate external input at trust boundaries.

## Documentation

- Update docs when behavior or configuration changes.
- Keep examples runnable and aligned with the current API.
