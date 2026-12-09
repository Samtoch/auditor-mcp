"""Request, approve, and execute a single-use Confluence space rename."""

import hashlib
import json
from asyncio import to_thread
from dataclasses import dataclass
from uuid import UUID, uuid4

import httpx
from psycopg2.extras import Json

from app.models.identity import VerifiedIdentity
from app.services.collection.delegated_confluence import DelegatedConfluence
from app.services.policy.confluence import load_space_read_context
from app.services.policy.opa import OpaClient
from app.storage.postgres import PostgresClient

POLICY_ID = "critical-confluence-rename"
POLICY_VERSION = 1


class RenameBlocked(Exception):
    """The resource, delegated authorization, or policy could not be verified."""


class ApprovalUnavailable(Exception):
    """The approval is unavailable, expired, changed, or already used."""


@dataclass(frozen=True)
class RenameTarget:
    cloud_id: UUID
    external_id: int
    key: str
    account_id: str


class RenameGateway:
    def __init__(self, database: PostgresClient, opa: OpaClient) -> None:
        self.database = database
        self.opa = opa

    async def _authorize(
        self, identity: VerifiedIdentity, integration: UUID, space: UUID,
        confluence: DelegatedConfluence, *, approved: bool,
    ) -> RenameTarget:
        context = await to_thread(
            load_space_read_context, self.database, identity, integration, space
        )
        if (
            context is None or not context.is_critical or not context.account_id
            or identity.authorization_mode != "delegated"
        ):
            raise RenameBlocked
        try:
            cloud, external = UUID(context.cloud_id), int(context.external_id)
            if not await confluence.can_rename(cloud, external, context.account_id):
                raise RenameBlocked
            resource = await confluence.read(cloud, external)
        except (httpx.HTTPError, ValueError, TypeError):
            raise RenameBlocked from None
        decision = await self.opa.decide({
            "tenant_id": identity.organization_id,
            "principal_id": identity.subject,
            "agent_id": identity.client_id,
            "authorization_mode": identity.authorization_mode,
            "action": "rename",
            "tool_id": "confluence.rename_space",
            "resource": {
                "type": "confluence_space", "id": str(space),
                "integration_id": str(integration), "is_critical": True,
            },
            "underlying_authorized": True,
            "approval_verified": approved,
        })
        if (
            decision.effect != ("ALLOW" if approved else "REQUIRE_APPROVAL")
            or decision.matched_policy_ids != [POLICY_ID]
            or decision.policy_version != POLICY_VERSION
        ):
            raise RenameBlocked
        return RenameTarget(cloud, external, resource["key"], context.account_id)

    @staticmethod
    def _digest(target: RenameTarget, name: str) -> str:
        binding = json.dumps(
            [str(target.cloud_id), target.external_id, target.key, target.account_id, name],
            ensure_ascii=False, separators=(",", ":"),
        )
        return hashlib.sha256(binding.encode()).hexdigest()

    async def request(
        self, identity: VerifiedIdentity, integration: UUID, space: UUID,
        name: str, confluence: DelegatedConfluence,
    ) -> UUID:
        target = await self._authorize(identity, integration, space, confluence, approved=False)
        request_id = uuid4()
        await to_thread(
            self._create, request_id, self._scope(identity, integration, space), identity,
            name, self._digest(target, name),
        )
        return request_id

    @staticmethod
    def _scope(identity: VerifiedIdentity, integration: UUID, space: UUID) -> tuple[str, ...]:
        return identity.organization_id, str(integration), str(space)

    def _create(
        self, request_id: UUID, scope: tuple[str, ...], identity: VerifiedIdentity,
        name: str, digest: str,
    ) -> None:
        with self.database.session() as cursor:
            cursor.execute(
                """
                INSERT INTO public.approval_requests
                    (request_id, organization_id, integration_id, resource_id, issuer, principal_id,
                     agent_id, action, arguments, context_hash, policy_id, policy_version)
                VALUES (%s, %s, %s, %s, %s, %s, %s, 'rename', %s, %s, %s, %s)
                """,
                (str(request_id), *scope, identity.issuer, identity.subject, identity.client_id,
                 Json({"name": name}), digest, POLICY_ID, POLICY_VERSION),
            )

    def approve(
        self, identity: VerifiedIdentity, integration: UUID, space: UUID, request_id: UUID,
        reviewed_name: str,
    ) -> None:
        with self.database.session() as cursor:
            cursor.execute(
                """
                UPDATE public.approval_requests
                SET state = 'approved', approver_id = %s, approved_at = clock_timestamp()
                WHERE request_id = %s AND organization_id = %s AND integration_id = %s
                  AND resource_id = %s AND issuer = %s AND principal_id <> %s
                  AND action = 'rename' AND arguments = %s
                  AND state = 'pending' AND expires_at > clock_timestamp()
                RETURNING request_id
                """,
                (identity.subject, str(request_id), *self._scope(identity, integration, space),
                 identity.issuer, identity.subject, Json({"name": reviewed_name})),
            )
            if cursor.fetchone() is None:
                raise ApprovalUnavailable

    def _approved_name(self, binding: tuple) -> str:
        with self.database.session() as cursor:
            cursor.execute(
                """
                SELECT arguments->>'name' FROM public.approval_requests
                WHERE request_id = %s AND organization_id = %s AND integration_id = %s
                  AND resource_id = %s AND issuer = %s AND principal_id = %s AND agent_id = %s
                  AND action = 'rename' AND policy_id = %s AND policy_version = %s
                  AND state = 'approved' AND expires_at > clock_timestamp()
                """,
                binding,
            )
            row = cursor.fetchone()
            if row is None:
                raise ApprovalUnavailable
            return row[0]

    def _claim(self, binding: tuple, target: RenameTarget, name: str) -> None:
        with self.database.session() as cursor:
            cursor.execute(
                """
                UPDATE public.approval_requests a
                SET state = 'executing', claimed_at = clock_timestamp()
                WHERE a.request_id = %s AND a.organization_id = %s AND a.integration_id = %s
                  AND a.resource_id = %s AND a.issuer = %s
                  AND a.principal_id = %s AND a.agent_id = %s
                  AND a.action = 'rename' AND a.policy_id = %s AND a.policy_version = %s
                  AND a.state = 'approved' AND a.expires_at > clock_timestamp()
                  AND a.context_hash = %s AND a.arguments = %s
                  AND EXISTS (
                      SELECT 1 FROM public.resources s
                      JOIN public.integrations i ON i.id = s.integration_id
                      JOIN public.integration_actor_links l
                        ON l.integration_id = i.id AND l.organization_id = i.organization_id
                      WHERE s.id = a.resource_id AND i.id = a.integration_id
                        AND s.organization_id = a.organization_id AND s.is_critical
                        AND s.resource_type = 'confluence_space' AND i.provider = 'atlassian'
                        AND i.config->>'cloud_id' = %s
                        AND s.provider_resource_id = %s AND l.issuer = a.issuer
                        AND l.subject = a.principal_id AND l.account_id = %s
                  )
                RETURNING a.request_id
                """,
                (*binding, self._digest(target, name), Json({"name": name}), str(target.cloud_id),
                 str(target.external_id), target.account_id),
            )
            if cursor.fetchone() is None:
                raise ApprovalUnavailable

    async def execute(
        self, identity: VerifiedIdentity, integration: UUID, space: UUID, request_id: UUID,
        confluence: DelegatedConfluence,
    ) -> bool:
        binding = (
            str(request_id), *self._scope(identity, integration, space),
            identity.issuer, identity.subject, identity.client_id, POLICY_ID, POLICY_VERSION,
        )
        name = await to_thread(self._approved_name, binding)
        target = await self._authorize(identity, integration, space, confluence, approved=True)
        await to_thread(self._claim, binding, target, name)
        succeeded = False
        try:
            await confluence.rename(target.cloud_id, target.key, name)
            succeeded = True
        except (httpx.HTTPError, ValueError):
            # The update may have applied before an error or unexpected response.
            pass
        await to_thread(self._finish, request_id, "succeeded" if succeeded else "unknown")
        return succeeded

    def _finish(self, request_id: UUID, state: str) -> None:
        with self.database.session() as cursor:
            cursor.execute(
                """
                UPDATE public.approval_requests
                SET state = %s, completed_at = clock_timestamp()
                WHERE request_id = %s AND action = 'rename' AND state = 'executing'
                """,
                (state, str(request_id)),
            )
