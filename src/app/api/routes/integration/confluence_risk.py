"""Cyber risk check and read-only evidence routes."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from psycopg2 import Error as DatabaseError
from pydantic import BaseModel

from app.api.routes.integration.confluence_gateway import (
    authenticate_gateway_caller,
    gateway_resources,
    gateway_settings,
)
from app.api.routes.integration.confluence_governance import COMPLIANCE_READ, governance_database
from app.models.identity import VerifiedIdentity
from app.services.audit.confluence_risk import RiskState, risk_records
from app.services.policy.confluence_risk import ConfluenceRisk, SpaceNotCritical
from app.services.policy.governance import PolicyResourceNotFound
from app.services.policy.opa import OpaClient
from app.storage.postgres import PostgresClient

router = APIRouter(prefix="/atlassian/risk", tags=["Confluence risk"])
RISK_MANAGE = "Confluence.Risk.Manage"
CheckResult = Literal["finding", "pass", "unable_to_verify"]


class CheckResponse(BaseModel):
    check_id: UUID
    control_id: str
    control_version: int
    result: CheckResult
    reason: str
    checked_at: datetime
    finding_id: UUID | None


class RiskRecord(BaseModel):
    id: UUID
    integration_id: UUID
    space_id: UUID
    control_id: str
    control_version: int


class CheckRecord(RiskRecord):
    principal_id: str
    external_space_id: str
    result: CheckResult
    reason: str
    permission_ids: list[str]
    started_at: datetime
    checked_at: datetime


class FindingRecord(RiskRecord):
    severity: str
    remediation: str
    opened_check_id: UUID
    last_seen_check_id: UUID
    resolved_check_id: UUID | None
    opened_at: datetime
    resolved_at: datetime | None


class RiskPage[Record](BaseModel):
    records: list[Record]
    next_before: UUID | None


def risk_manager(
    identity: Annotated[VerifiedIdentity, Depends(authenticate_gateway_caller)],
) -> VerifiedIdentity:
    if identity.authorization_mode != "delegated" or RISK_MANAGE not in identity.roles:
        raise HTTPException(403, "Cyber risk manager role required")
    return identity


def risk_reader(
    identity: Annotated[VerifiedIdentity, Depends(authenticate_gateway_caller)],
) -> VerifiedIdentity:
    if identity.authorization_mode != "delegated" or {RISK_MANAGE, COMPLIANCE_READ}.isdisjoint(
        identity.roles
    ):
        raise HTTPException(403, "Risk reader role required")
    return identity


@router.post(
    "/integrations/{integration_id}/spaces/{space_id}/checks",
    status_code=201, response_model=CheckResponse,
)
async def run_check(
    integration_id: UUID,
    space_id: UUID,
    identity: Annotated[VerifiedIdentity, Depends(risk_manager)],
    config: Annotated[dict, Depends(gateway_settings)],
    resources: Annotated[tuple[PostgresClient, OpaClient], Depends(gateway_resources)],
) -> dict:
    key = config.get("INTEGRATION_ENCRYPTION_KEY")
    if not key:
        raise HTTPException(503, "Integration encryption is not configured")
    try:
        return await ConfluenceRisk(*resources).run(identity, integration_id, space_id, key)
    except PolicyResourceNotFound:
        raise HTTPException(404, "Space not found") from None
    except SpaceNotCritical:
        raise HTTPException(409, "This check requires a critical space") from None
    except DatabaseError:
        raise HTTPException(503, "Risk evidence storage is unavailable") from None


@router.get("/findings", response_model=RiskPage[FindingRecord])
def findings_page(
    response: Response,
    identity: Annotated[VerifiedIdentity, Depends(risk_reader)],
    database: Annotated[PostgresClient, Depends(governance_database)],
    space_id: UUID | None = None,
    before: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    state: RiskState | None = None,
) -> dict:
    response.headers["Cache-Control"] = "no-store"
    try:
        rows = risk_records(
            database, identity.organization_id, "findings", space_id, before, limit + 1, state,
        )
    except DatabaseError:
        raise HTTPException(503, "Risk evidence storage is unavailable") from None
    return {"records": rows[:limit], "next_before": rows[limit - 1]["id"]
            if len(rows) > limit else None}


@router.get("/checks", response_model=RiskPage[CheckRecord])
def checks_page(
    response: Response,
    identity: Annotated[VerifiedIdentity, Depends(risk_reader)],
    database: Annotated[PostgresClient, Depends(governance_database)],
    space_id: UUID | None = None,
    check_id: UUID | None = None,
    before: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> dict:
    response.headers["Cache-Control"] = "no-store"
    try:
        rows = risk_records(
            database, identity.organization_id, "checks", space_id, before, limit + 1,
            record_id=check_id,
        )
    except DatabaseError:
        raise HTTPException(503, "Risk evidence storage is unavailable") from None
    return {"records": rows[:limit], "next_before": rows[limit - 1]["id"]
            if len(rows) > limit else None}
