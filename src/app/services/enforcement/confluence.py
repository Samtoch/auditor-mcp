"""Runtime gateway for agent requests against Confluence spaces."""

from asyncio import to_thread
from uuid import UUID, uuid4

import httpx

from app.models.identity import VerifiedIdentity
from app.services.collection.delegated_confluence import DelegatedConfluence
from app.services.policy.confluence import SpaceReadContext, load_space_read_context
from app.services.policy.opa import EnforcementDecision, OpaClient
from app.storage.postgres import PostgresClient


class ConfluenceGateway:
    def __init__(self, database: PostgresClient, opa: OpaClient) -> None:
        self._database = database
        self._opa = opa

    async def request_space_delete(
        self, identity: VerifiedIdentity, integration_id: UUID, space_id: UUID
    ) -> tuple[UUID, EnforcementDecision]:
        """Evaluate and record a delete request from a previously verified caller."""
        request_id = uuid4()
        critical = await to_thread(
            self._space_criticality, identity.organization_id, integration_id, space_id
        )
        if critical is None:
            decision = self._block("RESOURCE_NOT_FOUND")
        else:
            decision = await self._opa.decide({
                "tenant_id": identity.organization_id,
                "principal_id": identity.subject,
                "agent_id": identity.client_id,
                "authorization_mode": identity.authorization_mode,
                "action": "delete",
                "tool_id": "confluence.delete_space",
                "underlying_authorized": False,
                "resource": {
                    "id": str(space_id),
                    "integration_id": str(integration_id),
                    "type": "confluence_space",
                    "is_critical": critical,
                },
            })
            # Deletion has no supported authorization or execution path.
            if decision.effect != "BLOCK":
                decision = self._block("DELETE_NOT_ENABLED")
        await to_thread(
            self._record, request_id, identity, integration_id, space_id, decision
        )
        return request_id, decision

    async def request_space_read(
        self, identity: VerifiedIdentity, integration_id: UUID, space_id: UUID,
        confluence: DelegatedConfluence,
    ) -> tuple[UUID, EnforcementDecision, dict | None]:
        request_id = uuid4()
        context = await to_thread(
            load_space_read_context, self._database, identity, integration_id, space_id
        )
        decision = await self._decide_read(identity, integration_id, space_id, context, confluence)
        allowed = decision.effect == "ALLOW"
        await to_thread(
            self._record, request_id, identity, integration_id, space_id, decision,
            "read", "pending" if allowed else "not_executed",
        )
        if not allowed:
            return request_id, decision, None

        assert context is not None
        try:
            space = await confluence.read(UUID(context.cloud_id), int(context.external_id))
        except (httpx.HTTPError, ValueError):
            await to_thread(self._record_read_outcome, request_id, "failed")
            return request_id, decision, None
        await to_thread(self._record_read_outcome, request_id, "succeeded")
        return request_id, decision, space

    async def _decide_read(
        self, identity: VerifiedIdentity, integration_id: UUID, space_id: UUID,
        context: SpaceReadContext | None, confluence: DelegatedConfluence,
    ) -> EnforcementDecision:
        if context is None:
            return self._block("RESOURCE_NOT_FOUND")
        if identity.authorization_mode != "delegated" or not context.account_id:
            return self._block("ATLASSIAN_IDENTITY_UNVERIFIED")
        if context.policy_id is None:
            return self._block("NO_ACTIVE_READ_POLICY")
        try:
            authorized = await confluence.can_read(
                UUID(context.cloud_id), int(context.external_id), context.account_id
            )
        except (httpx.HTTPError, ValueError, TypeError):
            return self._block("ATLASSIAN_PERMISSION_UNVERIFIED")
        if not authorized:
            return self._block("ATLASSIAN_PERMISSION_UNVERIFIED")

        decision = await self._opa.decide({
            "tenant_id": identity.organization_id,
            "principal_id": identity.subject,
            "agent_id": identity.client_id,
            "authorization_mode": identity.authorization_mode,
            "action": "read",
            "tool_id": "confluence.read_space",
            "underlying_authorized": True,
            "resource": {
                "id": str(space_id), "integration_id": str(integration_id),
                "type": "confluence_space", "is_critical": context.is_critical,
            },
            "policy": {
                "id": context.policy_id, "version": context.version, "effect": context.effect,
            },
        })
        if decision.effect == "ALLOW" and (
            context.effect == "ALLOW" and decision.policy_version == context.version
            and decision.matched_policy_ids == [context.policy_id]
        ):
            return decision
        if decision.effect == "BLOCK":
            return decision
        return self._block("UNEXPECTED_READ_DECISION")

    def _record_read_outcome(self, request_id: UUID, status: str) -> None:
        with self._database.session() as cursor:
            cursor.execute(
                """
                UPDATE public.enforcement_events
                SET execution_status = %s, completed_at = NOW()
                WHERE request_id = %s AND execution_status = 'pending'
                """,
                (status, str(request_id)),
            )
            if cursor.rowcount != 1:
                raise RuntimeError("Pending read audit record was not found")

    @staticmethod
    def _block(reason: str) -> EnforcementDecision:
        return EnforcementDecision(
            effect="BLOCK", matched_policy_ids=[], reason_codes=[reason], policy_version=None
        )

    def _space_criticality(
        self, organization_id: str, integration_id: UUID, space_id: UUID
    ) -> bool | None:
        with self._database.session() as cursor:
            cursor.execute(
                """
                SELECT s.is_critical
                FROM public.resources s
                WHERE s.organization_id = %s AND s.integration_id = %s AND s.id = %s
                  AND s.resource_type = 'confluence_space'
                """,
                (organization_id, str(integration_id), str(space_id)),
            )
            row = cursor.fetchone()
        return row[0] if row is not None else None

    def _record(
        self,
        request_id: UUID,
        identity: VerifiedIdentity,
        integration_id: UUID,
        space_id: UUID,
        decision: EnforcementDecision,
        action: str = "delete",
        status: str = "not_executed",
    ) -> None:
        target = None if "RESOURCE_NOT_FOUND" in decision.reason_codes else str(space_id)
        with self._database.session() as cursor:
            cursor.execute(
                """
                INSERT INTO public.enforcement_events
                    (request_id, organization_id, principal_id, agent_id, authorization_mode,
                     requested_integration_id, requested_resource_id, action, decision,
                     execution_status, reason_codes, matched_policy_ids, policy_version,
                     integration_id, resource_id)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                        (SELECT integration_id FROM public.resources
                         WHERE organization_id = %s AND integration_id = %s AND id = %s),
                        (SELECT id FROM public.resources
                         WHERE organization_id = %s AND integration_id = %s AND id = %s))
                """,
                (
                    str(request_id), identity.organization_id, identity.subject,
                    identity.client_id, identity.authorization_mode, str(integration_id),
                    str(space_id), action, decision.effect, status, decision.reason_codes,
                    decision.matched_policy_ids, decision.policy_version,
                    identity.organization_id, str(integration_id), target,
                    identity.organization_id, str(integration_id), target,
                ),
            )
