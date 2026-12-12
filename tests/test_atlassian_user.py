"""Local checks for single-user lookup; no live Atlassian calls."""

import asyncio
from unittest.mock import AsyncMock

import httpx
import pytest

from app.services.collection.atlassian import AtlassianService


def lookup(handler, account_id="owner:123+456&x=1", cloud_id="site-id"):
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            service = AtlassianService(cloud_id, "client", "secret", client)
            service.get_access_token = AsyncMock(return_value="test-token")
            return await service.get_user(account_id)

    return asyncio.run(run())


def test_returns_one_user_and_encodes_account_id():
    requests = []
    user = {"accountId": "owner:123+456&x=1", "displayName": "Space Owner"}

    def handler(request):
        requests.append(request)
        assert request.url.path == "/ex/confluence/site-id/wiki/rest/api/user"
        assert list(request.url.params.multi_items()) == [("accountId", user["accountId"])]
        assert request.headers["Authorization"] == "Bearer test-token"
        return httpx.Response(200, json=user)

    assert lookup(handler) == user
    assert len(requests) == 1


@pytest.mark.parametrize("status", [401, 403, 404, 429, 500])
def test_propagates_http_errors(status):
    with pytest.raises(httpx.HTTPStatusError):
        lookup(lambda request: httpx.Response(status))


@pytest.mark.parametrize("account_id,cloud_id", [("", "site"), ("  ", "site"), ("owner", "")])
def test_rejects_missing_ids_before_request(account_id, cloud_id):
    def unexpected_request(request):
        pytest.fail("No request should be sent for missing IDs")

    with pytest.raises(ValueError):
        lookup(unexpected_request, account_id, cloud_id)


def test_rejects_non_object_response():
    with pytest.raises(ValueError, match="expected an object"):
        lookup(lambda request: httpx.Response(200, json=[]))
