"""Integration creation contract and encryption checks without live services."""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography.fernet import Fernet, InvalidToken
from fastapi.testclient import TestClient
from httpx import HTTPStatusError, Request, Response

from app.api.main import create_app
from app.api.routes.integration.connections import get_integration_service
from app.services.collection.integrations import IntegrationService

ORG = "11111111-1111-4111-8111-111111111111"
CLOUD = "22222222-2222-4222-8222-222222222222"


@pytest.fixture
def body():
    return {
        "provider": "atlassian",
        "organization_id": ORG,
        "name": "Company Wiki",
        "config": {"cloud_id": CLOUD},
        "credentials": {"client_id": "test-client", "client_secret": "test-secret"},
    }


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setenv("MOKO_ORGANIZATION_ID", ORG)
    app = create_app()
    service = MagicMock()
    service.create = AsyncMock(
        return_value={
            "id": CLOUD,
            "organization_id": ORG,
            "name": "Company Wiki",
            "provider": "atlassian",
            "config": {"cloud_id": CLOUD},
            "sync_status": "completed",
            "owners_synced": 2,
            "credentials_encrypted": "should-not-leak",
        }
    )
    app.dependency_overrides[get_integration_service] = lambda: service
    with TestClient(app) as client:
        yield client, service


def test_create_route(api, body):
    client, service = api
    response = client.post("/api/v1/integrations", json=body)
    assert response.status_code == 201
    assert response.json()["owners_synced"] == 2
    assert "credentials" not in response.text
    assert "test-secret" not in response.text
    service.create.assert_awaited_once_with(
        ORG, "Company Wiki", body["config"], body["credentials"]
    )


def test_wrong_organization_is_rejected(api, body):
    client, service = api
    body["organization_id"] = CLOUD
    assert client.post("/api/v1/integrations", json=body).status_code == 403
    service.create.assert_not_awaited()


@pytest.mark.parametrize("field", ["provider", "config", "credentials"])
def test_invalid_input_does_not_echo_credentials(api, body, field):
    client, service = api
    body[field] = "test-secret"
    response = client.post("/api/v1/integrations", json=body)
    assert response.status_code == 422
    assert "test-secret" not in response.text
    service.create.assert_not_awaited()


def test_invalid_credentials_are_sanitized(api, body):
    client, service = api
    request = Request("POST", "https://example.test")
    service.create.side_effect = HTTPStatusError(
        "test-secret", request=request, response=Response(401, request=request)
    )
    response = client.post("/api/v1/integrations", json=body)
    assert response.status_code == 400
    assert "test-secret" not in response.text


def test_encryption_round_trip_and_wrong_key():
    service = IntegrationService(MagicMock(), Fernet.generate_key().decode())
    credentials = {"client_id": "test-client", "client_secret": "test-secret"}
    ciphertext = service.encrypt_credentials(credentials, CLOUD)
    assert "test-secret" not in ciphertext
    assert service.decrypt_credentials(ciphertext, CLOUD) == credentials
    with pytest.raises(ValueError):
        service.decrypt_credentials(ciphertext, ORG)
    other = IntegrationService(MagicMock(), Fernet.generate_key().decode())
    with pytest.raises(InvalidToken):
        other.decrypt_credentials(ciphertext, CLOUD)


@pytest.mark.parametrize("sync_fails", [False, True])
def test_creation_saves_ciphertext_and_syncs_new_integration(body, monkeypatch, sync_fails):
    monkeypatch.setenv("MOKO_INTEGRATION_ID", ORG)  # Must not be used for this new integration.
    database = MagicMock()
    service = IntegrationService(database, Fernet.generate_key().decode())
    with patch("app.services.collection.integrations.AtlassianService") as cls:
        atlassian = cls.return_value
        atlassian.get_access_token = AsyncMock(return_value="token")
        atlassian.sync_space_owners = AsyncMock(return_value=["owner-row"])
        if sync_fails:
            atlassian.sync_space_owners.side_effect = ValueError("secret upstream response")
        result = asyncio.run(
            service.create(ORG, "Company Wiki", body["config"], body["credentials"])
        )
    cursor = database.session.return_value.__enter__.return_value
    sql, values = cursor.execute.call_args.args
    assert "INSERT INTO public.integrations" in sql
    assert values[:4] == (result["id"], ORG, "atlassian", "Company Wiki")
    assert service.decrypt_credentials(values[5], result["id"]) == body["credentials"]
    repository = atlassian.sync_space_owners.await_args.args[0]
    assert repository.integration_id == result["id"]
    assert result["sync_status"] == ("failed" if sync_fails else "completed")
    assert "secret" not in str(result)


def test_token_failure_does_not_insert(body):
    database = MagicMock()
    service = IntegrationService(database, Fernet.generate_key().decode())
    with patch("app.services.collection.integrations.AtlassianService") as cls:
        cls.return_value.get_access_token = AsyncMock(side_effect=ValueError("bad token response"))
        with pytest.raises(ValueError):
            asyncio.run(service.create(ORG, "Company Wiki", body["config"], body["credentials"]))
    database.session.assert_not_called()
