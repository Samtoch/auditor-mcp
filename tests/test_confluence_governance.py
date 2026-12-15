from dataclasses import replace
from datetime import UTC, datetime
from unittest.mock import Mock
from uuid import uuid4

from fastapi.testclient import TestClient

from app.api.main import create_app
from app.api.routes.integration import confluence_governance as route
from app.models.identity import VerifiedIdentity
from app.services.policy.governance import ImmutableRevisionConflict


def test_governance_separates_read_and_write_roles_and_scopes_evidence(monkeypatch):
    organization, integration, space, policy = (uuid4() for _ in range(4))
    identity = VerifiedIdentity(
        "entra", "issuer", "principal", str(organization), "agent", "user", "delegated",
        (route.COMPLIANCE_READ,), (),
    )
    database = Mock()
    governance = Mock()
    governance.activate.side_effect = ImmutableRevisionConflict
    monkeypatch.setattr(route, "ConfluenceGovernance", Mock(return_value=governance))
    records = [
        dict(
            evidence_id=uuid4(), integration_id=integration, space_id=space,
            created_at=datetime.now(UTC), kind="decision", action="read",
            principal_id="principal", agent_id="agent", details={"decision": "ALLOW"},
        )
        for _ in range(2)
    ]
    evidence = Mock(side_effect=[records, records[1:]])
    monkeypatch.setattr(route, "list_evidence", evidence)
    app = create_app()
    app.dependency_overrides[route.authenticate_gateway_caller] = lambda: identity
    app.dependency_overrides[route.governance_database] = lambda: database
    base = "/api/v1/atlassian/governance"
    target = f"{base}/integrations/{integration}/spaces/{space}"

    with TestClient(app) as client:
        assert client.put(f"{target}/classification", json={"is_critical": True}).status_code == 403
        governance.classify.assert_not_called()
        first = client.get(f"{base}/evidence", params={"space_id": str(space), "limit": 1})
        assert first.status_code == 200
        assert first.headers["cache-control"] == "no-store"
        payload = first.json()
        assert len(payload["records"]) == 1
        assert payload["next_cursor"]
        second = client.get(f"{base}/evidence", params={
            "space_id": str(space), "limit": 1, "cursor": payload["next_cursor"],
        })
        assert second.status_code == 200
        assert second.json()["next_cursor"] is None
        assert evidence.call_args.args == (
            database, str(organization), space, None,
            (records[0]["created_at"], records[0]["evidence_id"], "decision"), 2,
        )
        assert client.get(f"{base}/evidence?cursor=bad").status_code == 422

        identity = replace(identity, roles=(route.POLICY_ADMIN,))
        assert client.put(f"{target}/classification", json={"is_critical": True}).status_code == 422
        classified = client.put(f"{target}/classification", json={
            "is_critical": True, "reason": "Financial data",
        })
        assert classified.status_code == 204
        governance.classify.assert_called_once_with(
            identity, integration, space, True, "Financial data"
        )
        activation = client.put(f"{target}/read-policies/{policy}/revisions/1", json={
            "effect": "BLOCK",
        })
        assert activation.status_code == 409
