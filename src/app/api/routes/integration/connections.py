"""Create a demo integration and trigger its initial sync."""

import os
from asyncio import to_thread
from collections.abc import AsyncIterator
from typing import Annotated, Literal
from uuid import UUID

from dotenv import dotenv_values
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from httpx import HTTPStatusError, RequestError, TimeoutException
from psycopg2 import Error as DatabaseError
from psycopg2.errors import ForeignKeyViolation
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from app.services.collection.integrations import IntegrationService
from app.storage.postgres import PostgresClient


class CredentialSafeRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def safe_handler(request: Request):
            try:
                return await handler(request)
            except RequestValidationError as exc:
                # FastAPI's default validation errors include submitted input.
                return JSONResponse(
                    status_code=422,
                    content={
                        "detail": [
                            {
                                "loc": list(error["loc"]),
                                "type": error["type"],
                                "msg": "Invalid request field",
                            }
                            for error in exc.errors()
                        ]
                    },
                )

        return safe_handler


class ConnectionConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cloud_id: UUID


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client_id: SecretStr
    client_secret: SecretStr

    @field_validator("client_id", "client_secret")
    @classmethod
    def nonempty(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().strip():
            raise ValueError("Credential is required")
        return value


class CreateIntegration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["atlassian"]
    organization_id: UUID
    name: str = Field(default="Atlassian Confluence", min_length=1, max_length=255, pattern=r"\S")
    config: ConnectionConfig
    credentials: Credentials


class IntegrationResponse(BaseModel):
    id: UUID
    organization_id: UUID
    provider: Literal["atlassian"]
    name: str
    config: ConnectionConfig
    sync_status: Literal["completed", "failed"]
    owners_synced: int | None


async def get_integration_service() -> AsyncIterator[IntegrationService]:
    config = {**dotenv_values(".env.local"), **os.environ}
    try:
        key = config["INTEGRATION_ENCRYPTION_KEY"]
        if not key:
            raise ValueError("Missing key")
        database = PostgresClient()
        service = IntegrationService(database, key)
    except (KeyError, ValueError):
        raise HTTPException(503, "Database or integration encryption is not configured") from None
    try:
        yield service
    finally:
        await to_thread(database.close)


def demo_organization() -> UUID:
    config = {**dotenv_values(".env.local"), **os.environ}
    try:
        return UUID(config["MOKO_ORGANIZATION_ID"])
    except (KeyError, ValueError, TypeError):
        raise HTTPException(503, "Demo organization is not configured") from None


integrations_router = APIRouter(
    prefix="/integrations", tags=["Integrations"], route_class=CredentialSafeRoute
)


@integrations_router.post("", status_code=201, response_model=IntegrationResponse)
async def create_integration(
    body: CreateIntegration,
    organization_id: Annotated[UUID, Depends(demo_organization)],
    service: Annotated[IntegrationService, Depends(get_integration_service)],
) -> dict:
    """Save encrypted credentials and sync spaces/owners for the local demo organization."""
    if body.organization_id != organization_id:
        raise HTTPException(403, "Organization does not match the configured demo organization")
    try:
        return await service.create(
            str(body.organization_id),
            body.name,
            body.config.model_dump(mode="json"),
            {
                "client_id": body.credentials.client_id.get_secret_value(),
                "client_secret": body.credentials.client_secret.get_secret_value(),
            },
        )
    except TimeoutException:
        raise HTTPException(504, "Atlassian request timed out") from None
    except HTTPStatusError as exc:
        if exc.response.status_code in (400, 401, 403):
            raise HTTPException(400, "Atlassian credentials were rejected") from None
        raise HTTPException(502, "Atlassian rejected the connection request") from None
    except RequestError:
        raise HTTPException(502, "Could not reach Atlassian") from None
    except ForeignKeyViolation:
        raise HTTPException(404, "Organization does not exist") from None
    except DatabaseError:
        raise HTTPException(503, "Could not save integration") from None
    except (ValueError, KeyError, TypeError):
        raise HTTPException(502, "Invalid response from Atlassian") from None
