from dataclasses import replace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from jwt import InvalidTokenError
from psycopg2 import OperationalError

from app.api.main import create_app
from app.api.routes.integration import confluence_gateway as route
from app.models.identity import VerifiedIdentity
from app.services.policy.opa import EnforcementDecision


@pytest.mark.parametrize(
    ("case", "expected_status"),
    [("missing", 401), ("invalid", 401), ("unscoped", 403), ("blocked", 403), ("db_down", 503)],
)
def test_delete_request_route_authentication_and_audit_contract(monkeypatch, case, expected_status):
    tenant_id, org_id, integration_id, space_id, request_id = [uuid4() for _ in range(5)]
    config = {
        "MOKO_ENTRA_TENANT_ID": str(tenant_id),
        "MOKO_ORGANIZATION_ID": str(org_id),
        "MOKO_ENTRA_AUDIENCE": "gateway",
    }
    identity = VerifiedIdentity(
        "entra", "issuer", "principal", str(tenant_id), "agent", "user", "delegated", (),
        () if case == "unscoped" else (route.DELETE_PERMISSION,),
    )
    verifier = Mock()
    verifier.validate_token.return_value = identity
    if case == "invalid":
        verifier.validate_token.side_effect = InvalidTokenError()
    service_factory = Mock(return_value=verifier)
    monkeypatch.setattr(route, "identity_service", service_factory)
    gateway = Mock()
    decision = EnforcementDecision(
        effect="BLOCK",
        reason_codes=["CRITICAL_RESOURCE_DELETE"],
        matched_policy_ids=["critical-confluence-delete"],
        policy_version=1,
    )
    gateway.request_space_delete = AsyncMock(return_value=(request_id, decision))
    if case == "db_down":
        gateway.request_space_delete.side_effect = OperationalError()

    app = create_app()
    app.dependency_overrides[route.gateway_settings] = lambda: config
    app.dependency_overrides[route.get_gateway] = lambda: gateway
    path = f"/api/v1/atlassian/integrations/{integration_id}/spaces/{space_id}/delete-requests"
    headers = {} if case == "missing" else {"Authorization": "Bearer sample"}
    with TestClient(app) as client:
        response = client.post(path, headers=headers)

    assert response.status_code == expected_status
    if case in {"blocked", "db_down"}:
        gateway.request_space_delete.assert_awaited_once_with(
            replace(identity, organization_id=str(org_id)), integration_id, space_id
        )
    else:
        gateway.request_space_delete.assert_not_awaited()
    if case == "blocked":
        assert response.json() == {"request_id": str(request_id), "decision": decision.model_dump()}
    if expected_status == 401:
        assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize(
    ("effect", "metadata", "status"),
    [
        ("ALLOW", {"id": "42", "key": "FIN", "name": "Finance"}, 200),
        ("BLOCK", None, 403),
        ("ALLOW", None, 502),
    ],
)
def test_read_request_distinguishes_policy_and_execution(effect, metadata, status):
    request_id = uuid4()
    identity = VerifiedIdentity(
        "entra", "issuer", "principal", str(uuid4()), "agent", "user", "delegated",
        (), (route.READ_PERMISSION,),
    )
    decision = EnforcementDecision(
        effect=effect, reason_codes=["SPACE_READ_POLICY"], matched_policy_ids=["read"],
        policy_version=2,
    )
    gateway = Mock(request_space_read=AsyncMock(return_value=(request_id, decision, metadata)))
    app = create_app()
    app.dependency_overrides[route.authenticate_gateway_caller] = lambda: identity
    app.dependency_overrides[route.get_gateway] = lambda: gateway
    path = f"/api/v1/atlassian/integrations/{uuid4()}/spaces/{uuid4()}/read-requests"
    with TestClient(app) as client:
        response = client.post(path, headers={"X-Atlassian-Access-Token": "sample"})
    assert response.status_code == status
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "request_id": str(request_id), "decision": decision.model_dump(), "space": metadata,
    }
