import asyncio
from dataclasses import replace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import httpx
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.api.routes.integration import confluence_risk as route
from app.models.identity import VerifiedIdentity
from app.services.collection.atlassian import AtlassianService


def test_anonymous_check_reads_all_pages_without_following_provider_link_host():
    calls = []

    def handler(request):
        calls.append(request)
        assert request.url.host == "api.atlassian.com"
        assert request.url.path.endswith("/spaces/42/permissions")
        if "cursor" not in request.url.params:
            return httpx.Response(200, json={
                "results": [{
                    "id": "user-read", "principal": {"type": "user", "id": "someone"},
                    "operation": {"key": "read", "targetType": "space"},
                }],
                "_links": {"next": "https://elsewhere.example/path?cursor=next"},
            })
        return httpx.Response(200, json={
            "results": [{
                "id": "public-read", "principal": {"type": "role", "id": "ANONYMOUS"},
                "operation": {"key": "read", "targetType": "space"},
            }]
        })

    async def invoke():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            atlassian = AtlassianService("cloud", "client", "secret", client)
            atlassian.get_access_token = AsyncMock(return_value="access")
            return await atlassian.anonymous_view_permissions(42)

    assert asyncio.run(invoke()) == ["public-read"]
    assert len(calls) == 2


def test_risk_routes_separate_check_runs_and_reading(monkeypatch):
    from datetime import UTC, datetime

    identity = VerifiedIdentity(
        "entra", "issuer", "principal", str(uuid4()), "agent", "user", "delegated",
        (route.COMPLIANCE_READ,), (),
    )
    resource = (Mock(), Mock())
    service = Mock(run=AsyncMock(return_value={
        "check_id": uuid4(), "control_id": "confluence-anonymous-space-view",
        "control_version": 1, "result": "unable_to_verify", "reason": "RISK_DECISION_UNAVAILABLE",
        "checked_at": datetime.now(UTC), "finding_id": None,
    }))
    monkeypatch.setattr(route, "ConfluenceRisk", Mock(return_value=service))
    reader = Mock(return_value=[])
    monkeypatch.setattr(route, "risk_records", reader)
    app = create_app()
    app.dependency_overrides[route.authenticate_gateway_caller] = lambda: identity
    app.dependency_overrides[route.governance_database] = lambda: resource[0]
    app.dependency_overrides[route.gateway_resources] = lambda: resource
    app.dependency_overrides[route.gateway_settings] = lambda: {"INTEGRATION_ENCRYPTION_KEY": "key"}
    base = "/api/v1/atlassian/risk"
    run = f"{base}/integrations/{uuid4()}/spaces/{uuid4()}/checks"
    with TestClient(app) as client:
        assert client.post(run).status_code == 403
        listing = client.get(f"{base}/findings?state=open")
        assert listing.json() == {"records": [], "next_before": None}
        assert listing.headers["cache-control"] == "no-store"
        assert reader.call_args.args[1] == identity.organization_id
        identity = replace(identity, roles=(route.RISK_MANAGE,))
        checked = client.post(run)
        assert checked.status_code == 201
        assert checked.json()["result"] == "unable_to_verify"
    service.run.assert_awaited_once()
