"""Tenant-scoped Confluence classification and read policy configuration."""

from uuid import UUID

from psycopg2.extras import Json

from app.models.identity import VerifiedIdentity
from app.storage.postgres import PostgresClient


class PolicyResourceNotFound(Exception):
    """The space or company policy is outside the caller's organization."""


class ImmutableRevisionConflict(Exception):
    """An existing policy version has a different effect."""


class ConfluenceGovernance:
    def __init__(self, database: PostgresClient) -> None:
        self.database = database

    @staticmethod
    def _lock_space(cursor, identity: VerifiedIdentity, integration: UUID, space: UUID) -> tuple:
        cursor.execute(
            """
            SELECT s.is_critical, s.criticality_reason
            FROM public.resources s
            WHERE s.organization_id = %s AND s.integration_id = %s AND s.id = %s
              AND s.resource_type = 'confluence_space'
            FOR UPDATE OF s
            """,
            (identity.organization_id, str(integration), str(space)),
        )
        row = cursor.fetchone()
        if row is None:
            raise PolicyResourceNotFound
        return row

    @staticmethod
    def _record_change(
        cursor, identity: VerifiedIdentity, integration: UUID, space: UUID,
        action: str, previous: dict, current: dict,
    ) -> None:
        cursor.execute(
            """
            INSERT INTO public.policy_change_events
                (organization_id, integration_id, resource_id, principal_id, agent_id,
                 action, previous_state, current_state)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (identity.organization_id, str(integration), str(space), identity.subject,
             identity.client_id, action, Json(previous), Json(current)),
        )

    def classify(
        self, identity: VerifiedIdentity, integration: UUID, space: UUID,
        critical: bool, reason: str | None,
    ) -> None:
        with self.database.session() as cursor:
            old_critical, old_reason = self._lock_space(cursor, identity, integration, space)
            if (old_critical, old_reason) == (critical, reason):
                return
            cursor.execute(
                """
                UPDATE public.resources
                SET is_critical = %s, criticality_reason = %s, updated_at = NOW()
                WHERE id = %s AND integration_id = %s
                """,
                (critical, reason, str(space), str(integration)),
            )
            self._record_change(
                cursor, identity, integration, space, "classification",
                {"is_critical": old_critical}, {"is_critical": critical},
            )

    def activate(
        self, identity: VerifiedIdentity, integration: UUID, space: UUID,
        policy_id: UUID, version: int, effect: str,
    ) -> None:
        with self.database.session() as cursor:
            self._lock_space(cursor, identity, integration, space)
            cursor.execute(
                """
                SELECT id FROM public.company_policies WHERE id = %s AND organization_id = %s
                FOR KEY SHARE
                """,
                (str(policy_id), identity.organization_id),
            )
            if cursor.fetchone() is None:
                raise PolicyResourceNotFound
            cursor.execute(
                """
                INSERT INTO public.policy_assignments
                    (resource_id, policy_id, integration_id, organization_id)
                VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING
                """,
                (str(space), str(policy_id), str(integration), identity.organization_id),
            )
            revision = (str(space), str(policy_id), version)
            cursor.execute(
                """
                INSERT INTO public.read_policy_revisions
                    (resource_id, policy_id, version, effect)
                VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING
                """,
                (*revision, effect),
            )
            cursor.execute(
                """
                SELECT effect FROM public.read_policy_revisions
                WHERE (resource_id, policy_id, version) = (%s, %s, %s)
                """,
                revision,
            )
            if cursor.fetchone() != (effect,):
                raise ImmutableRevisionConflict
            cursor.execute(
                """
                SELECT a.policy_id::text, a.version, r.effect
                FROM public.active_read_policies a
                JOIN public.read_policy_revisions r USING (resource_id, policy_id, version)
                WHERE a.resource_id = %s
                """,
                (str(space),),
            )
            old = cursor.fetchone()
            if old == (str(policy_id), version, effect):
                return
            cursor.execute(
                """
                INSERT INTO public.active_read_policies (resource_id, policy_id, version)
                VALUES (%s, %s, %s)
                ON CONFLICT (resource_id) DO UPDATE
                SET policy_id = EXCLUDED.policy_id, version = EXCLUDED.version
                """,
                revision,
            )
            fields = ("policy_id", "version", "effect")
            self._record_change(
                cursor, identity, integration, space, "read_policy_activation",
                dict(zip(fields, old, strict=True)) if old else {},
                dict(zip(fields, (str(policy_id), version, effect), strict=True)),
            )

    def policy(self, organization: str, integration: UUID, space: UUID) -> dict:
        with self.database.session() as cursor:
            cursor.execute(
                """
                SELECT s.is_critical, r.policy_id::text, r.version, r.effect,
                       COALESCE((r.policy_id, r.version) = (a.policy_id, a.version), false)
                FROM public.resources s
                LEFT JOIN public.read_policy_revisions r ON r.resource_id = s.id
                LEFT JOIN public.active_read_policies a ON a.resource_id = s.id
                WHERE s.organization_id = %s AND s.integration_id = %s AND s.id = %s
                  AND s.resource_type = 'confluence_space'
                ORDER BY r.policy_id, r.version DESC
                """,
                (organization, str(integration), str(space)),
            )
            rows = cursor.fetchall()
        if not rows:
            raise PolicyResourceNotFound
        return {
            "space_id": space, "is_critical": rows[0][0],
            "revisions": [
                {"policy_id": policy_id, "version": version, "effect": effect, "active": active}
                for _, policy_id, version, effect, active in rows if policy_id is not None
            ],
        }

    def spaces(self, organization: str, after: UUID | None, limit: int) -> list[dict]:
        position = str(after) if after else None
        with self.database.session() as cursor:
            cursor.execute(
                """
                SELECT s.id AS space_id, s.integration_id, s.resource_key AS key,
                       s.display_name AS name,
                       s.is_critical, s.last_synced_at, a.policy_id, a.version AS policy_version,
                       r.effect
                FROM public.resources s
                LEFT JOIN public.active_read_policies a ON a.resource_id = s.id
                LEFT JOIN public.read_policy_revisions r
                    ON (r.resource_id, r.policy_id, r.version) =
                       (a.resource_id, a.policy_id, a.version)
                WHERE s.organization_id = %s AND s.resource_type = 'confluence_space'
                  AND (%s::uuid IS NULL OR s.id > %s::uuid)
                ORDER BY s.id LIMIT %s
                """,
                (organization, position, position, limit),
            )
            fields = [column.name for column in cursor.description]
            return [dict(zip(fields, row, strict=True)) for row in cursor.fetchall()]
