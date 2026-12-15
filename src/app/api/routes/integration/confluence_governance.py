"""Confluence policy administration and read-only Compliance routes."""

from base64 import urlsafe_b64decode, urlsafe_b64encode
from binascii import Error as Base64Error
from collections.abc import Iterator
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response
from psycopg2 import Error as DatabaseError
from pydantic import BaseModel, ConfigDict, StringConstraints

from app.api.routes.integration.confluence_gateway import authenticate_gateway_caller
from app.models.identity import VerifiedIdentity
from app.services.audit.confluence import EvidencePosition, list_evidence
from app.services.policy.governance import (
    ConfluenceGovernance,
    ImmutableRevisionConflict,
    PolicyResourceNotFound,
)
from app.storage.postgres import PostgresClient

router = APIRouter(prefix="/atlassian/governance", tags=["Confluence governance"])
space_path = "/integrations/{integration_id}/spaces/{space_id}"
POLICY_ADMIN = "Confluence.Policy.Admin"
COMPLIANCE_READ = "Confluence.Compliance.Read"
Effect = Literal["ALLOW", "BLOCK"]
EvidenceKind = Literal["decision", "approval", "configuration"]


class Classification(BaseModel):
    model_config = ConfigDict(extra="forbid")
    is_critical: bool
    reason: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)
    ] | None = None


class Activation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    effect: Effect


class PolicyRevision(Activation):
    policy_id: UUID
    version: int
    active: bool


class SpacePolicy(BaseModel):
    space_id: UUID
    is_critical: bool
    revisions: list[PolicyRevision]


class InventorySpace(BaseModel):
    space_id: UUID
    integration_id: UUID
    key: str
    name: str
    is_critical: bool
    last_synced_at: datetime | None
    policy_id: UUID | None
    policy_version: int | None
    effect: Effect | None


class InventoryPage(BaseModel):
    spaces: list[InventorySpace]
    next_after: UUID | None


class EvidenceRecord(BaseModel):
    evidence_id: UUID
    integration_id: UUID
    space_id: UUID
    created_at: datetime
    kind: EvidenceKind
    action: str
    principal_id: str
    agent_id: str
    details: dict


class EvidencePage(BaseModel):
    records: list[EvidenceRecord]
    next_cursor: str | None


def policy_admin(
    identity: Annotated[VerifiedIdentity, Depends(authenticate_gateway_caller)],
) -> VerifiedIdentity:
    if identity.authorization_mode != "delegated" or POLICY_ADMIN not in identity.roles:
        raise HTTPException(403, "Policy administrator role required")
    return identity


def compliance_reader(
    identity: Annotated[VerifiedIdentity, Depends(authenticate_gateway_caller)],
) -> VerifiedIdentity:
    can_read = not {COMPLIANCE_READ, POLICY_ADMIN}.isdisjoint(identity.roles)
    if identity.authorization_mode != "delegated" or not can_read:
        raise HTTPException(403, "Compliance reader role required")
    return identity


def governance_database() -> Iterator[PostgresClient]:
    try:
        database = PostgresClient()
    except ValueError:
        raise HTTPException(503, "Governance storage is not configured") from None
    try:
        yield database
    finally:
        database.close()


@router.put(f"{space_path}/classification", status_code=204)
def classify_space(
    integration_id: UUID,
    space_id: UUID,
    body: Classification,
    identity: Annotated[VerifiedIdentity, Depends(policy_admin)],
    database: Annotated[PostgresClient, Depends(governance_database)],
) -> None:
    if body.is_critical and body.reason is None:
        raise HTTPException(422, "A reason is required when marking a space critical")
    try:
        ConfluenceGovernance(database).classify(
            identity, integration_id, space_id, body.is_critical, body.reason
        )
    except PolicyResourceNotFound:
        raise HTTPException(404, "Space not found") from None
    except DatabaseError:
        raise HTTPException(503, "Governance storage is unavailable") from None


@router.put(f"{space_path}/read-policies/{{policy_id}}/revisions/{{version}}", status_code=204)
def activate_read_policy(
    integration_id: UUID,
    space_id: UUID,
    policy_id: UUID,
    version: Annotated[int, Path(ge=1, le=2147483647)],
    body: Activation,
    identity: Annotated[VerifiedIdentity, Depends(policy_admin)],
    database: Annotated[PostgresClient, Depends(governance_database)],
) -> None:
    try:
        ConfluenceGovernance(database).activate(
            identity, integration_id, space_id, policy_id, version, body.effect
        )
    except PolicyResourceNotFound:
        raise HTTPException(404, "Space or company policy not found") from None
    except ImmutableRevisionConflict:
        raise HTTPException(409, "The policy version has a different effect") from None
    except DatabaseError:
        raise HTTPException(503, "Governance storage is unavailable") from None


@router.get(f"{space_path}/policy", response_model=SpacePolicy)
def get_space_policy(
    integration_id: UUID,
    space_id: UUID,
    response: Response,
    identity: Annotated[VerifiedIdentity, Depends(compliance_reader)],
    database: Annotated[PostgresClient, Depends(governance_database)],
) -> dict:
    response.headers["Cache-Control"] = "no-store"
    try:
        return ConfluenceGovernance(database).policy(
            identity.organization_id, integration_id, space_id
        )
    except PolicyResourceNotFound:
        raise HTTPException(404, "Space not found") from None
    except DatabaseError:
        raise HTTPException(503, "Governance storage is unavailable") from None


@router.get("/spaces", response_model=InventoryPage)
def inventory_page(
    response: Response,
    identity: Annotated[VerifiedIdentity, Depends(compliance_reader)],
    database: Annotated[PostgresClient, Depends(governance_database)],
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> InventoryPage:
    response.headers["Cache-Control"] = "no-store"
    try:
        records = ConfluenceGovernance(database).spaces(identity.organization_id, after, limit + 1)
    except DatabaseError:
        raise HTTPException(503, "Governance storage is unavailable") from None
    page = [InventorySpace.model_validate(record) for record in records[:limit]]
    return InventoryPage(
        spaces=page, next_after=page[-1].space_id if len(records) > limit else None
    )


def decode_cursor(value: str) -> EvidencePosition:
    try:
        timestamp, evidence, kind = urlsafe_b64decode(value).decode().split("|")
        at = datetime.fromisoformat(timestamp)
        if at.utcoffset() is None or kind not in {"decision", "approval", "configuration"}:
            raise ValueError
        return at, UUID(evidence), kind
    except (ValueError, Base64Error):
        raise HTTPException(422, "Invalid evidence cursor") from None


@router.get("/evidence", response_model=EvidencePage)
def evidence_page(
    response: Response,
    identity: Annotated[VerifiedIdentity, Depends(compliance_reader)],
    database: Annotated[PostgresClient, Depends(governance_database)],
    space_id: UUID | None = None,
    request_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
) -> EvidencePage:
    response.headers["Cache-Control"] = "no-store"
    try:
        records = list_evidence(
            database, identity.organization_id, space_id, request_id,
            decode_cursor(cursor) if cursor is not None else None, limit + 1,
        )
    except DatabaseError:
        raise HTTPException(503, "Governance storage is unavailable") from None
    page = [EvidenceRecord.model_validate(record) for record in records[:limit]]
    next_cursor = None
    if len(records) > limit:
        last = page[-1]
        value = f"{last.created_at.isoformat()}|{last.evidence_id}|{last.kind}"
        next_cursor = urlsafe_b64encode(value.encode()).decode()
    return EvidencePage(records=page, next_cursor=next_cursor)
