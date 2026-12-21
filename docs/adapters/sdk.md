# Adapter SDK Reference

The adapter API lives in `ishastra.core.adapter_base`, `ishastra.core.findings`,
and `ishastra.core.adapters`.

```python
from ishastra.core.adapter_base import (
    Adapter,
    AdapterCancelled,
    AdapterError,
    AdapterNotApplicable,
    AdapterResult,
    AdapterTimeout,
    checked_destination,
    validate_contract,
)
from ishastra.core.adapters import ADAPTERS, ADAPTER_PLUGIN_GROUP, PROFILES, select
from ishastra.core.findings import Finding
```

## `Adapter`

Base class for every built-in and custom adapter.

| Attribute | Type | Meaning |
| --- | --- | --- |
| `id` | `str` | Unique adapter ID |
| `version` | `str` | Adapter version |
| `asset_types` | `tuple[str, ...]` | Supported asset types |
| `requires` | `tuple[str, ...]` | External binaries required |
| `protocols` | `tuple[str, ...]` | `tcp`, `http`, or `https` |
| `scan_modes` | `tuple[str, ...]` | `connect` or `http` |
| `enforcement` | `str` | `proxy`, `firewall`, or `none` |
| `timeout` | `float` | Positive timeout in seconds |

Methods:

- `available() -> tuple[bool, str]`: return whether the adapter can run and a short reason.
- `assess(target, *, timeout, cancel, context) -> AdapterResult`: run the check. `cancel` is a `threading.Event`; `context` is shared job state.
- `contract() -> dict[str, Any]`: return the declared contract.
- `info() -> dict[str, Any]`: return availability and contract data.
- `net_boundary_state() -> str`: report the active network boundary, if any.

## `AdapterResult`

| Field | Type | Meaning |
| --- | --- | --- |
| `findings` | `list[Finding]` | Normalized findings |
| `notes` | `list[str]` | Short operational notes |
| `partial` | `bool` | True when coverage is incomplete; the job becomes `PARTIAL` |

## Exceptions

| Exception | When to raise |
| --- | --- |
| `AdapterError` | The tool ran but could not produce a trustworthy result |
| `AdapterTimeout` | The tool exceeded its deadline |
| `AdapterCancelled` | The job was cancelled |
| `AdapterNotApplicable` | The target lacks the feature the adapter checks |

## Scope check

`checked_destination(target)` is the single scope-gate choke point. It returns a
pinned `Destination` or raises `AdapterError` when the scope gate refuses the
target. Adapters must call it before every outbound connection.

## `validate_contract`

`validate_contract(adapter)` checks that:

- `id` is a non-empty string
- `enforcement` is one of `proxy`, `firewall`, `none`
- `protocols` contains only `tcp`, `http`, `https`
- `scan_modes` contains only `connect`, `http`
- `timeout` is positive

The built-in registry calls this check when it loads.

## `Finding`

Required fields:

`asset`, `category`, `title`, `severity`, `confidence`, `detector`,
`detector_version`, and `evidence` (a string).

Common optional fields include `location`, `description`, `remediation`, `cwe`,
`verification`, `status`, and `compliance_refs`.

Allowed values:

- `severity`: `critical`, `high`, `medium`, `low`, `info`
- `confidence`: `high`, `medium`, `low`
- `verification`: `observed`, `inferred`, `unverified`

Do not put secrets in evidence. Findings are redacted and normalized before export.

## Registry and profiles

```python
from ishastra.core.adapters import ADAPTERS, PROFILES, select

print(sorted(ADAPTERS))
print(PROFILES["web"])
print([adapter.id for adapter in select("web")])
```

`ADAPTERS` contains built-in adapters and any loaded plugins. `PROFILES` maps a
profile name to ordered adapter IDs. `select(profile)` returns the matching
adapter instances and raises `ValueError` for an unknown profile.

## Plugin loading

- Entry-point group: `ADAPTER_PLUGIN_GROUP = "ishastra.adapters"`
- Entry-point plugins load only when `ISHASTRA_ALLOW_PLUGINS=1`
- Out-of-process plugins use executable `.py` files in the plugin directories
- Built-in IDs cannot be replaced

See [Custom Adapters](custom.md) for a complete example.
