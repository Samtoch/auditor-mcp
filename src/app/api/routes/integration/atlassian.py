"""HTTP endpoints for the configured Atlassian service account."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from httpx import HTTPStatusError, RequestError, TimeoutException

from app.api.dependencies.atlassian import get_atlassian_service
from app.services.collection.atlassian import AtlassianService

atlassian_router = APIRouter(prefix="/atlassian", tags=["Atlassian"])


@atlassian_router.get("/user", response_model=dict)
async def get_user(
    service: Annotated[AtlassianService, Depends(get_atlassian_service)],
    accountId: Annotated[
        str, Query(min_length=1, pattern=r"\S", description="User account ID or spaceOwnerId")
    ],
) -> dict:
    """Get a Confluence user by account ID, including a space owner's ID."""
    try:
        return await service.get_user(accountId)
    except TimeoutException:
        raise HTTPException(status_code=504, detail="Atlassian request timed out") from None
    except HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(status_code=404, detail="Confluence user not found") from None
        if exc.response.status_code == 429:
            raise HTTPException(status_code=503, detail="Atlassian rate limit reached") from None
        raise HTTPException(status_code=502, detail="Atlassian rejected the request") from None
    except RequestError:
        raise HTTPException(status_code=502, detail="Could not reach Atlassian") from None
    except (ValueError, KeyError, TypeError):
        raise HTTPException(status_code=502, detail="Invalid response from Atlassian") from None


@atlassian_router.get("/spaces", response_model=list[dict])
async def list_confluence_spaces(
    service: Annotated[AtlassianService, Depends(get_atlassian_service)],
) -> list[dict]:
    """List Confluence spaces visible to the configured service account."""
    try:
        return await service.list_confluence_spaces()
    except TimeoutException:
        raise HTTPException(status_code=504, detail="Atlassian request timed out") from None
    except HTTPStatusError as exc:
        if exc.response.status_code == 429:
            raise HTTPException(status_code=503, detail="Atlassian rate limit reached") from None
        raise HTTPException(status_code=502, detail="Atlassian rejected the request") from None
    except RequestError:
        raise HTTPException(status_code=502, detail="Could not reach Atlassian") from None
    except (ValueError, KeyError, TypeError):
        raise HTTPException(status_code=502, detail="Invalid response from Atlassian") from None
    
