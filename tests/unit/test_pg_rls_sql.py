from __future__ import annotations

from ishastra.core.pg_rls import build_sql


def _policy_lines(sql: str, table: str) -> list[str]:
    return [line for line in sql.splitlines() if line.startswith("CREATE POLICY") and f" ON {table} " in line]


def test_api_keys_is_readable_before_a_tenant_is_known() -> None:
    sql = build_sql({"api_keys", "jobs"})

    api_keys = _policy_lines(sql, "api_keys")
    assert api_keys and "COALESCE(current_app_tenant(), '')" in api_keys[0]

    jobs = _policy_lines(sql, "jobs")
    assert jobs and "COALESCE(current_app_tenant()" not in jobs[0]
