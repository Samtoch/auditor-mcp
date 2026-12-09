"""Authenticated requests to the Confluence policy gateway."""

import os
from asyncio import to_thread
from collections.abc import AsyncIterator
from dataclasses import replace
from functools import lru_cache
from typing import Annotated
from uuid import UUID

import httpx
from dotenv import dotenv_values
from fastapi import APIRouter, Depends, Header, HTTPException, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import InvalidTokenError, PyJWKClientConnectionError, PyJWKClientError
from psycopg2 import Error as DatabaseError
from pydantic import BaseModel, ConfigDict, StringConstraints

from app.models.identity import IdentitySettings, VerifiedIdentity
from app.services.collection.delegated_confluence import DelegatedConfluence
from app.services.enforcement.confluence import ConfluenceGateway
from app.services.enforcement.rename import ApprovalUnavailable, RenameBlocked, RenameGateway
from app.services.identity.verification import IdentityService
from app.services.policy.opa import EnforcementDecision, OpaClient
from app.storage.postgres import PostgresClient

router = APIRouter(prefix="/atlassian", tags=["Confluence gateway"])
bearer = HTTPBearer(auto_error=False)
DELETE_PERMISSION = "Confluence.Delete.Request"
READ_PERMISSION = "Confluence.Read.Request"
RENAME_PERMISSION = "Confluence.Rename.Request"
APPROVE_RENAME_ROLE = "Confluence.Rename.Approve"


class DeleteRequestDecision(BaseModel):
    request_id: UUID
    decision: EnforcementDecision


class SpaceMetadata(BaseModel):
    id: str
    key: str
    name: str


class ReadRequestDecision(DeleteRequestDecision):
    space: SpaceMetadata | None = None


class RenameArguments(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]


class RenameResult(BaseModel):
    request_id: UUID
    state: str


def gateway_settings() -> dict:
    return {**dotenv_values(".env.local"), **os.environ}


@lru_cache(maxsize=8)
def identity_service(tenant_id: str, audience: str) -> IdentityService:
    return IdentityService(IdentitySettings(
        issuer=f"https://login.microsoftonline.com/{tenant_id}/v2.0",
        audience=audience,
        allowed_organization_ids=(tenant_id,),
        jwks_uri=f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys",
    ))


def authenticate_gateway_caller(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    config: Annotated[dict, Depends(gateway_settings)],
) -> VerifiedIdentity:
    if credentials is None:
        raise HTTPException(401, "Bearer token required", headers={"WWW-Authenticate": "Bearer"})
    try:
        tenant_id = str(UUID(config["MOKO_ENTRA_TENANT_ID"]))
        organization_id = str(UUID(config["MOKO_ORGANIZATION_ID"]))
        verifier = identity_service(tenant_id, config["MOKO_ENTRA_AUDIENCE"])
    except (KeyError, ValueError, RuntimeError, TypeError, AttributeError):
        raise HTTPException(503, "Gateway identity is not configured") from None
    try:
        identity = verifier.validate_token(credentials.credentials)
    except PyJWKClientConnectionError:
        raise HTTPException(503, "Identity verification is unavailable") from None
    except (InvalidTokenError, PyJWKClientError, ValueError):
        raise HTTPException(
            401, "Invalid bearer token", headers={"WWW-Authenticate": "Bearer"}
        ) from None
    return replace(identity, organization_id=organization_id)


def authorize_delete(
    identity: Annotated[VerifiedIdentity, Depends(authenticate_gateway_caller)],
) -> VerifiedIdentity:
    permissions = identity.scopes if identity.authorization_mode == "delegated" else identity.roles
    if DELETE_PERMISSION not in permissions:
        raise HTTPException(403, "Gateway permission required")
    return identity


def authorize_read(
    identity: Annotated[VerifiedIdentity, Depends(authenticate_gateway_caller)],
) -> VerifiedIdentity:
    if identity.authorization_mode != "delegated" or READ_PERMISSION not in identity.scopes:
        raise HTTPException(403, "Delegated gateway permission required")
    return identity


async def gateway_resources(
    config: Annotated[dict, Depends(gateway_settings)],
) -> AsyncIterator[tuple[PostgresClient, OpaClient]]:
    try:
        endpoint = httpx.URL(config["MOKO_OPA_URL"])
        if endpoint.scheme not in ("http", "https") or not endpoint.host:
            raise ValueError("An HTTP origin is required")
        if endpoint.userinfo or endpoint.path != "/" or endpoint.query or endpoint.fragment:
            raise ValueError("OPA URL must be an origin")
        database = PostgresClient()
    except (KeyError, ValueError, TypeError, httpx.InvalidURL):
        raise HTTPException(503, "OPA or gateway database is not configured") from None
    try:
        async with httpx.AsyncClient(base_url=endpoint, trust_env=False) as client:
            yield database, OpaClient(client)
    finally:
        await to_thread(database.close)


def get_gateway(
    resources: Annotated[tuple[PostgresClient, OpaClient], Depends(gateway_resources)],
) -> ConfluenceGateway:
    return ConfluenceGateway(*resources)


def rename_gateway(
    resources: Annotated[tuple[PostgresClient, OpaClient], Depends(gateway_resources)],
) -> RenameGateway:
    return RenameGateway(*resources)


def authorize_rename(
    identity: Annotated[VerifiedIdentity, Depends(authenticate_gateway_caller)],
) -> VerifiedIdentity:
    if identity.authorization_mode != "delegated" or RENAME_PERMISSION not in identity.scopes:
        raise HTTPException(403, "Delegated rename permission required")
    return identity


def authorize_rename_approval(
    identity: Annotated[VerifiedIdentity, Depends(authenticate_gateway_caller)],
) -> VerifiedIdentity:
    if identity.authorization_mode != "delegated" or APPROVE_RENAME_ROLE not in identity.roles:
        raise HTTPException(403, "Delegated rename approval role required")
    return identity


async def delegated_confluence(
    token: Annotated[str | None, Header(alias="X-Atlassian-Access-Token")] = None,
) -> AsyncIterator[DelegatedConfluence]:
    if not token or not token.strip():
        raise HTTPException(400, "Atlassian access token required")
    async with httpx.AsyncClient(trust_env=False) as client:
        yield DelegatedConfluence(client, token)


@router.post(
    "/integrations/{integration_id}/spaces/{space_id}/delete-requests",
    status_code=403,
    response_model=DeleteRequestDecision,
)
async def request_space_delete(
    integration_id: UUID,
    space_id: UUID,
    identity: Annotated[VerifiedIdentity, Depends(authorize_delete)],
    gateway: Annotated[ConfluenceGateway, Depends(get_gateway)],
) -> DeleteRequestDecision:
    """Record a blocked Confluence delete request."""
    try:
        request_id, decision = await gateway.request_space_delete(
            identity, integration_id, space_id
        )
    except DatabaseError:
        raise HTTPException(503, "Gateway audit or resource storage is unavailable") from None
    return DeleteRequestDecision(request_id=request_id, decision=decision)


@router.post(
    "/integrations/{integration_id}/spaces/{space_id}/read-requests",
    response_model=ReadRequestDecision,
    responses={403: {"model": ReadRequestDecision}, 502: {"model": ReadRequestDecision}},
)
async def request_space_read(
    integration_id: UUID,
    space_id: UUID,
    response: Response,
    identity: Annotated[VerifiedIdentity, Depends(authorize_read)],
    gateway: Annotated[ConfluenceGateway, Depends(get_gateway)],
    confluence: Annotated[DelegatedConfluence, Depends(delegated_confluence)],
) -> ReadRequestDecision:
    """Read space metadata using the linked user's Atlassian access."""
    response.headers["Cache-Control"] = "no-store"
    try:
        request_id, decision, space = await gateway.request_space_read(
            identity, integration_id, space_id, confluence
        )
    except DatabaseError:
        raise HTTPException(503, "Gateway audit or resource storage is unavailable") from None
    if decision.effect != "ALLOW":
        response.status_code = 403
    elif space is None:
        response.status_code = 502
    return ReadRequestDecision(
        request_id=request_id, decision=decision,
        space=SpaceMetadata.model_validate(space) if space is not None else None,
    )


rename_path = "/integrations/{integration_id}/spaces/{space_id}/rename-requests"


@router.post(rename_path, status_code=202, response_model=RenameResult)
async def request_rename(
    integration_id: UUID,
    space_id: UUID,
    body: RenameArguments,
    identity: Annotated[VerifiedIdentity, Depends(authorize_rename)],
    gateway: Annotated[RenameGateway, Depends(rename_gateway)],
    confluence: Annotated[DelegatedConfluence, Depends(delegated_confluence)],
) -> RenameResult:
    try:
        request_id = await gateway.request(
            identity, integration_id, space_id, body.name, confluence
        )
    except RenameBlocked:
        raise HTTPException(403, "Rename authorization could not be verified") from None
    except DatabaseError:
        raise HTTPException(503, "Rename approval storage is unavailable") from None
    return RenameResult(request_id=request_id, state="pending")


@router.post(f"{rename_path}/{{request_id}}/approve", status_code=204)
def approve_rename(
    integration_id: UUID,
    space_id: UUID,
    request_id: UUID,
    body: RenameArguments,
    identity: Annotated[VerifiedIdentity, Depends(authorize_rename_approval)],
    gateway: Annotated[RenameGateway, Depends(rename_gateway)],
) -> None:
    try:
        gateway.approve(identity, integration_id, space_id, request_id, body.name)
    except ApprovalUnavailable:
        raise HTTPException(409, "Rename request is unavailable for approval") from None
    except DatabaseError:
        raise HTTPException(503, "Rename approval storage is unavailable") from None


@router.post(
    f"{rename_path}/{{request_id}}/execute", response_model=RenameResult,
    responses={502: {"model": RenameResult}},
)
async def execute_rename(
    integration_id: UUID,
    space_id: UUID,
    request_id: UUID,
    response: Response,
    identity: Annotated[VerifiedIdentity, Depends(authorize_rename)],
    gateway: Annotated[RenameGateway, Depends(rename_gateway)],
    confluence: Annotated[DelegatedConfluence, Depends(delegated_confluence)],
) -> RenameResult:
    try:
        succeeded = await gateway.execute(
            identity, integration_id, space_id, request_id, confluence
        )
    except RenameBlocked:
        raise HTTPException(403, "Rename authorization could not be verified") from None
    except ApprovalUnavailable:
        raise HTTPException(409, "Rename approval is unavailable for execution") from None
    except DatabaseError:
        raise HTTPException(503, "Rename approval storage is unavailable") from None
    if not succeeded:
        response.status_code = 502
    return RenameResult(request_id=request_id, state="succeeded" if succeeded else "unknown")
