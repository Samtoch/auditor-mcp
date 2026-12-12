"""Read risk evidence and remediation history within an organization."""

from typing import Literal
from uuid import UUID

from psycopg2 import sql

from app.services.policy.confluence_risk import CONTROL_ID
from app.storage.postgres import PostgresClient

RiskRecordType = Literal["checks", "findings"]
RiskState = Literal["open", "resolved"]


def risk_records(
    database: PostgresClient, organization: str, record_type: RiskRecordType,
    space: UUID | None, before: UUID | None, limit: int, state: RiskState | None = None,
    record_id: UUID | None = None,
) -> list[dict]:
    if record_type == "findings":
        table = "risk_findings"
        timestamp = "opened_at"
        columns = (
            "id", "integration_id", "resource_id", "control_id", "control_version", "severity",
            "remediation", "opened_check_id", "last_seen_check_id", "resolved_check_id",
            "opened_at", "resolved_at",
        )
        resolved = None if state is None else state == "resolved"
        state_filter = sql.SQL("AND (%s::boolean IS NULL OR (resolved_at IS NOT NULL) = %s)")
        state_params = (resolved, resolved)
    else:
        table = "risk_checks"
        timestamp = "checked_at"
        columns = (
            "id", "integration_id", "resource_id", "control_id", "control_version", "principal_id",
            "provider_resource_id", "result", "reason", "evidence", "started_at", "checked_at",
        )
        state_filter = sql.SQL("")
        state_params = ()
    space_id = str(space) if space else None
    position = str(before) if before else None
    requested = str(record_id) if record_id else None
    query = sql.SQL("""
        SELECT {columns} FROM public.{table}
        WHERE organization_id = %s AND control_id = %s
          AND (%s::uuid IS NULL OR resource_id = %s::uuid)
          AND (%s::uuid IS NULL OR id = %s::uuid)
          AND (%s::uuid IS NULL OR ({timestamp}, id) < (
              SELECT {timestamp}, id FROM public.{table}
              WHERE id = %s AND organization_id = %s AND control_id = %s
          ))
          {state_filter}
        ORDER BY {timestamp} DESC, id DESC LIMIT %s
    """).format(
        columns=sql.SQL(", ").join(map(sql.Identifier, columns)),
        table=sql.Identifier(table), timestamp=sql.Identifier(timestamp), state_filter=state_filter,
    )
    with database.session() as cursor:
        cursor.execute(
            query,
            (organization, CONTROL_ID, space_id, space_id, requested, requested, position,
             position, organization, CONTROL_ID, *state_params, limit),
        )
        records = [dict(zip(columns, row, strict=True)) for row in cursor.fetchall()]
    for record in records:
        record["space_id"] = record.pop("resource_id")
        if record_type == "checks":
            record["external_space_id"] = record.pop("provider_resource_id")
            record["permission_ids"] = record.pop("evidence")["permission_ids"]
    return records
