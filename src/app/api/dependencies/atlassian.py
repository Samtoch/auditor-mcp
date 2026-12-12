"""Local service-account connection; replace with per-customer loading for deployment."""

import os
from collections.abc import AsyncIterator

from dotenv import dotenv_values
from fastapi import HTTPException
from httpx import AsyncClient

from app.services.collection.atlassian import AtlassianService


async def get_atlassian_service() -> AsyncIterator[AtlassianService]:
    config = {**dotenv_values(".env.local"), **os.environ}
    names = ("ATLASSIAN_CLOUD_ID", "ATLASSIAN_CLIENT_ID", "ATLASSIAN_CLIENT_SECRET")
    if any(not config.get(name) or not config[name].strip() for name in names):
        raise HTTPException(status_code=503, detail="Atlassian connection is not configured")

    # A request owns its client and token cache; the client closes after the response.
    async with AsyncClient() as client:
        yield AtlassianService(
            cloud_id=config["ATLASSIAN_CLOUD_ID"],
            client_id=config["ATLASSIAN_CLIENT_ID"],
            client_secret=config["ATLASSIAN_CLIENT_SECRET"],
            http_client=client,
        )
