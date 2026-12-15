"""Route wiring and sanitized errors, using a fake service without network calls."""

from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.dependencies.atlassian import get_atlassian_service
from app.api.main import create_app


@pytest.mark.parametrize("status", [None, 403, 429])
def test_spaces_route(status):
    app = create_app()
    service = AsyncMock()
    service.list_confluence_spaces.return_value = [{"id": "1", "name": "Engineering"}]
    if status:
        response = httpx.Response(status, request=httpx.Request("GET", "https://example.test"))
        service.list_confluence_spaces.side_effect = httpx.HTTPStatusError(
            "secret upstream details", request=response.request, response=response
        )
    app.dependency_overrides[get_atlassian_service] = lambda: service
    with TestClient(app) as client:
        response = client.get("/api/v1/atlassian/spaces")
        assert "/api/v1/atlassian/spaces" in client.get("/openapi.json").json()["paths"]
    assert response.status_code == ({403: 502, 429: 503}.get(status, 200))
    if status:
        assert "secret" not in response.text
    else:
        assert response.json() == [{"id": "1", "name": "Engineering"}]
    service.list_confluence_spaces.assert_awaited_once()


def test_missing_connection(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for name in ("ATLASSIAN_CLOUD_ID", "ATLASSIAN_CLIENT_ID", "ATLASSIAN_CLIENT_SECRET"):
        monkeypatch.delenv(name, raising=False)
    with TestClient(create_app()) as client:
        response = client.get("/api/v1/atlassian/spaces")
    assert response.status_code == 503
    assert response.json() == {"detail": "Atlassian connection is not configured"}


@pytest.mark.parametrize("status", [None, 404, 403, 429])
def test_user_route(status):
    app = create_app()
    service = AsyncMock()
    user = {"accountId": "owner:123+abc", "displayName": "Space Owner"}
    service.get_user.return_value = user
    if status:
        upstream = httpx.Response(status, request=httpx.Request("GET", "https://example.test"))
        service.get_user.side_effect = httpx.HTTPStatusError(
            "secret upstream details", request=upstream.request, response=upstream
        )
    app.dependency_overrides[get_atlassian_service] = lambda: service
    with TestClient(app) as client:
        response = client.get("/api/v1/atlassian/user", params={"accountId": user["accountId"]})
        assert "/api/v1/atlassian/user" in client.get("/openapi.json").json()["paths"]
    assert response.status_code == {None: 200, 404: 404, 403: 502, 429: 503}[status]
    assert "secret" not in response.text
    if status is None:
        assert response.json() == user
    service.get_user.assert_awaited_once_with(user["accountId"])


@pytest.mark.parametrize("params", [{}, {"accountId": ""}, {"accountId": "   "}])
def test_user_route_requires_account_id(params):
    app = create_app()
    service = AsyncMock()
    app.dependency_overrides[get_atlassian_service] = lambda: service
    with TestClient(app) as client:
        assert client.get("/api/v1/atlassian/user", params=params).status_code == 422
    service.get_user.assert_not_awaited()
