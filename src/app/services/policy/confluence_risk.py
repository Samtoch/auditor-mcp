"""Evaluate and retain the anonymous space-view grant control."""

from asyncio import timeout, to_thread
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

import httpx
from cryptography.fernet import InvalidToken
from psycopg2.extras import Json

from app.models.identity import VerifiedIdentity
from app.services.collection.atlassian import AtlassianService
from app.services.collection.integrations import IntegrationService
from app.services.policy.governance import PolicyResourceNotFound
from app.services.policy.opa import OpaClient
from app.storage.postgres import PostgresClient

CONTROL_ID = "confluence-anonymous-space-view"
CONTROL_VERSION = 1
REMEDIATION = "Remove the anonymous space-view grant in Confluence and rerun this check."


class SpaceNotCritical(Exception):
    """The risk control applies only to critical spaces."""


@dataclass(frozen=True)
class RiskTarget:
    critical: bool
    cloud_id: str
    external_id: str
    ciphertext: str


@dataclass(frozen=True)
class RiskCheck:
    id: UUID
    started_at: datetime
    result: str
    reason: str
    permission_ids: list[str]


class ConfluenceRisk:
    def __init__(self, database: PostgresClient, opa: OpaClient) -> None:
        self.database = database
        self.opa = opa

    async def run(
        self, identity: VerifiedIdentity, integration: UUID, space: UUID, encryption_key: str
    ) -> dict:
        scope = (identity.organization_id, str(integration), str(space))
        target, started_at = await to_thread(self._load, scope)
        if not target.critical:
            raise SpaceNotCritical
        result, reason, ids = await self._evaluate(scope, target, encryption_key)
        check = RiskCheck(uuid4(), started_at, result, reason, ids)
        return await to_thread(self._save, scope, target, identity.subject, check)

    def _load(self, scope: tuple[str, str, str]) -> tuple[RiskTarget, datetime]:
        with self.database.session() as cursor:
            return self._target(cursor, scope)

    @staticmethod
    def _target(cursor, scope: tuple[str, str, str]) -> tuple[RiskTarget, datetime]:
        cursor.execute(
            """
            SELECT s.is_critical, i.config->>'cloud_id', s.provider_resource_id,
                   i.credentials_encrypted, clock_timestamp()
            FROM public.resources s JOIN public.integrations i ON i.id = s.integration_id
            WHERE s.organization_id = %s AND i.id = %s AND s.id = %s
              AND s.resource_type = 'confluence_space' AND i.provider = 'atlassian'
            FOR UPDATE OF s, i
            """,
            scope,
        )
        row = cursor.fetchone()
        if row is None:
            raise PolicyResourceNotFound
        return RiskTarget(*row[:4]), row[4]

    async def _evaluate(
        self, scope: tuple[str, str, str], target: RiskTarget, encryption_key: str,
    ) -> tuple[str, str, list[str]]:
        try:
            async with timeout(20), httpx.AsyncClient(trust_env=False) as client:
                credentials = IntegrationService(self.database, encryption_key).decrypt_credentials(
                    target.ciphertext, scope[1]
                )
                collector = AtlassianService(
                    str(UUID(target.cloud_id)), credentials["client_id"],
                    credentials["client_secret"], client,
                )
                ids = await collector.anonymous_view_permissions(int(target.external_id))
        except (httpx.HTTPError, TimeoutError, InvalidToken, ValueError, KeyError, TypeError):
            return "unable_to_verify", "PERMISSION_EVIDENCE_UNAVAILABLE", []

        findings = await self.opa.risk_findings({
            "tenant_id": scope[0],
            "resource": {"type": "confluence_space", "is_critical": True, "id": scope[2]},
            "evidence": {"complete": True, "fresh": True, "anonymous_view_permission_ids": ids},
        })
        if findings is None or bool(findings) != bool(ids):
            return "unable_to_verify", "RISK_DECISION_UNAVAILABLE", ids
        if findings:
            return "finding", "ANONYMOUS_SPACE_VIEW_GRANTED", ids
        return "pass", "ANONYMOUS_SPACE_VIEW_NOT_GRANTED", ids

    def _save(
        self, scope: tuple[str, str, str], target: RiskTarget, actor: str, check: RiskCheck,
    ) -> dict:
        result, reason = check.result, check.reason
        with self.database.session() as cursor:
            current, now = self._target(cursor, scope)
            cursor.execute(
                """
                SELECT 1 FROM public.risk_checks
                WHERE organization_id = %s AND integration_id = %s AND resource_id = %s
                  AND control_id = %s AND control_version = %s AND started_at >= %s
                LIMIT 1
                """,
                (*scope, CONTROL_ID, CONTROL_VERSION, check.started_at),
            )
            if cursor.fetchone() is not None:
                result, reason = "unable_to_verify", "CHECK_SUPERSEDED"
            elif current != target or (now - check.started_at).total_seconds() > 60:
                result, reason = "unable_to_verify", "PERMISSION_EVIDENCE_STALE"
            cursor.execute(
                """
                INSERT INTO public.risk_checks
                    (id, organization_id, integration_id, resource_id, control_id, control_version,
                     principal_id, provider_resource_id, result, reason, evidence, started_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING checked_at
                """,
                (str(check.id), *scope, CONTROL_ID, CONTROL_VERSION, actor, target.external_id,
                 result, reason, Json({"permission_ids": check.permission_ids}), check.started_at),
            )
            checked_at = cursor.fetchone()[0]
            finding_id = self._apply_result(cursor, scope, check.id, result)
        return {
            "check_id": check.id, "control_id": CONTROL_ID, "control_version": CONTROL_VERSION,
            "result": result, "reason": reason, "checked_at": checked_at, "finding_id": finding_id,
        }

    @staticmethod
    def _apply_result(
        cursor, scope: tuple[str, str, str], check_id: UUID, result: str,
    ) -> str | None:
        if result == "unable_to_verify":
            return None
        if result == "finding":
            cursor.execute(
                """
                INSERT INTO public.risk_findings
                    (organization_id, integration_id, resource_id, control_id, control_version,
                     severity, remediation, opened_check_id, last_seen_check_id)
                VALUES (%s, %s, %s, %s, %s, 'medium', %s, %s, %s)
                ON CONFLICT (resource_id, control_id, control_version)
                WHERE resolved_check_id IS NULL
                DO UPDATE SET last_seen_check_id = EXCLUDED.last_seen_check_id
                RETURNING id
                """,
                (*scope, CONTROL_ID, CONTROL_VERSION, REMEDIATION, str(check_id), str(check_id)),
            )
        else:
            cursor.execute(
                """
                UPDATE public.risk_findings
                SET resolved_check_id = %s, resolved_at = clock_timestamp()
                WHERE organization_id = %s AND integration_id = %s AND resource_id = %s
                  AND control_id = %s AND control_version = %s AND resolved_check_id IS NULL
                RETURNING id
                """,
                (str(check_id), *scope, CONTROL_ID, CONTROL_VERSION),
            )
        row = cursor.fetchone()
        return row[0] if row else None
