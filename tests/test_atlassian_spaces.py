"""Local checks of space pagination and HTTP error propagation."""

import asyncio
from unittest.mock import AsyncMock

import httpx
import pytest

from app.services.collection.atlassian import AtlassianService


def run_listing(handler):
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            service = AtlassianService("site-id", "client", "secret", client)
            service.get_access_token = AsyncMock(return_value="test-token")
            return await service.list_confluence_spaces()

    return asyncio.run(run())


@pytest.mark.parametrize("use_header", [True, False])
def test_collects_pages_without_following_external_urls(use_header):
    requests = []

    def handler(request):
        requests.append(request)
        assert request.url.host == "api.atlassian.com"
        assert request.url.path == "/ex/confluence/site-id/wiki/api/v2/spaces"
        assert request.headers["Authorization"] == "Bearer test-token"
        if len(requests) == 1:
            next_url = "https://other.example/wiki/api/v2/spaces?cursor=next%2Bpage"
            headers = {"Link": f'<{next_url}>; rel="next"'} if use_header else {}
            links = {} if use_header else {"next": next_url}
            return httpx.Response(200, json={"results": [{"id": "1"}], "_links": links},
                                  headers=headers)
        assert request.url.params["cursor"] == "next+page"
        return httpx.Response(200, json={"results": [{"id": "2"}]})

    assert run_listing(handler) == [{"id": "1"}, {"id": "2"}]
    assert len(requests) == 2


def test_empty_spaces():
    assert run_listing(lambda request: httpx.Response(200, json={"results": []})) == []


@pytest.mark.parametrize("status", [401, 403, 429, 500])
def test_http_errors_propagate(status):
    with pytest.raises(httpx.HTTPStatusError):
        run_listing(lambda request: httpx.Response(status))


def test_repeated_cursor_is_rejected():
    with pytest.raises(ValueError, match="pagination cursor"):
        run_listing(lambda request: httpx.Response(
            200, json={"results": [], "_links": {"next": "?cursor=repeated"}}
        ))
