"""Resolve the active policy and trusted authorization context for a space read."""

from dataclasses import dataclass
from uuid import UUID

from app.models.identity import VerifiedIdentity
from app.storage.postgres import PostgresClient


@dataclass(frozen=True)
class SpaceReadContext:
    cloud_id: str
    external_id: str
    is_critical: bool
    account_id: str | None
    policy_id: str | None
    version: int | None
    effect: str | None


def load_space_read_context(
    database: PostgresClient, identity: VerifiedIdentity, integration_id: UUID, space_id: UUID,
) -> SpaceReadContext | None:
    with database.session() as cursor:
        cursor.execute(
            """
            SELECT i.config->>'cloud_id', s.provider_resource_id, s.is_critical, link.account_id,
                   v.policy_id::text, v.version, v.effect
            FROM public.resources s
            JOIN public.integrations i ON i.id = s.integration_id
            LEFT JOIN public.integration_actor_links link
                ON link.integration_id = i.id AND link.organization_id = i.organization_id
               AND link.issuer = %s AND link.subject = %s
            LEFT JOIN public.active_read_policies a ON a.resource_id = s.id
            LEFT JOIN public.read_policy_revisions v
                ON (v.resource_id, v.policy_id, v.version) = (a.resource_id, a.policy_id, a.version)
            WHERE s.organization_id = %s AND i.id = %s AND s.id = %s
              AND s.resource_type = 'confluence_space' AND i.provider = 'atlassian'
            """,
            (identity.issuer, identity.subject, identity.organization_id,
             str(integration_id), str(space_id)),
        )
        row = cursor.fetchone()
    return SpaceReadContext(*row) if row is not None else None
