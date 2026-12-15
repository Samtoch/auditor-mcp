"""Read tenant-scoped, redacted Confluence compliance evidence."""

from datetime import datetime
from uuid import UUID

from app.storage.postgres import PostgresClient

EvidencePosition = tuple[datetime, UUID, str]


def list_evidence(
    database: PostgresClient, organization: str, space: UUID | None,
    request: UUID | None, before: EvidencePosition | None, limit: int,
) -> list[dict]:
    space_id = str(space) if space is not None else None
    request_id = str(request) if request is not None else None
    at, evidence_id, kind = before if before is not None else (None, None, None)
    with database.session() as cursor:
        cursor.execute(
            """
            SELECT evidence_id, integration_id, resource_id AS space_id, created_at,
                   kind, action, principal_id, agent_id, details
            FROM public.compliance_evidence
            WHERE organization_id = %s
              AND (%s::uuid IS NULL OR resource_id = %s::uuid)
              AND (%s::uuid IS NULL OR evidence_id = %s::uuid)
              AND (%s::timestamptz IS NULL OR (created_at, evidence_id, kind) < (%s, %s::uuid, %s))
            ORDER BY created_at DESC, evidence_id DESC, kind DESC
            LIMIT %s
            """,
            (organization, space_id, space_id, request_id, request_id, at, at,
             str(evidence_id) if evidence_id is not None else None, kind, limit),
        )
        fields = [column.name for column in cursor.description]
        return [dict(zip(fields, row, strict=True)) for row in cursor.fetchall()]
