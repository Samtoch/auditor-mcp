import asyncio
from dataclasses import replace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.api.routes.integration import confluence_gateway as route
from app.models.identity import VerifiedIdentity
from app.services.enforcement.rename import (
    POLICY_ID,
    POLICY_VERSION,
    ApprovalUnavailable,
    RenameBlocked,
    RenameGateway,
)
from app.services.policy.confluence import SpaceReadContext
from app.services.policy.opa import EnforcementDecision


def requester() -> VerifiedIdentity:
    return VerifiedIdentity(
        "entra", "issuer", "requester", str(uuid4()), "agent", "user", "delegated", (),
        (route.RENAME_PERMISSION,),
    )


@pytest.mark.parametrize("case", ["permitted", "revoked", "stale_policy", "claimed", "uncertain"])
def test_rename_uses_only_the_approved_target_and_name(monkeypatch, case):
    cloud, integration, space, request_id = (uuid4() for _ in range(4))
    context = SpaceReadContext(str(cloud), "42", True, "account", None, None, None)
    monkeypatch.setattr(
        "app.services.enforcement.rename.load_space_read_context", Mock(return_value=context)
    )
    opa = Mock(decide=AsyncMock(return_value=EnforcementDecision(
        effect="ALLOW", reason_codes=["CRITICAL_SPACE_RENAME_APPROVAL"],
        matched_policy_ids=[POLICY_ID], policy_version=2 if case == "stale_policy" else 1,
    )))
    gateway = RenameGateway(Mock(), opa)
    gateway._approved_name = Mock(return_value="Approved name")
    gateway._claim = Mock(side_effect=ApprovalUnavailable if case == "claimed" else None)
    gateway._finish = Mock()
    confluence = Mock(
        can_rename=AsyncMock(return_value=case != "revoked"),
        read=AsyncMock(return_value={"key": "FIN"}),
        rename=AsyncMock(side_effect=httpx.ReadTimeout("timeout") if case == "uncertain" else None),
    )
    identity = requester()
    operation = gateway.execute(identity, integration, space, request_id, confluence)
    if case in {"revoked", "stale_policy", "claimed"}:
        with pytest.raises(ApprovalUnavailable if case == "claimed" else RenameBlocked):
            asyncio.run(operation)
        confluence.rename.assert_not_awaited()
        gateway._finish.assert_not_called()
    else:
        assert asyncio.run(operation) == (case == "permitted")
        confluence.rename.assert_awaited_once_with(cloud, "FIN", "Approved name")
        gateway._finish.assert_called_once_with(
            request_id, "succeeded" if case == "permitted" else "unknown"
        )
    binding = gateway._approved_name.call_args.args[0]
    assert binding[4:] == (identity.issuer, identity.subject, identity.client_id, POLICY_ID, 1)
    assert POLICY_VERSION == 1


def test_rename_routes_separate_requester_and_approver_permissions():
    identity = requester()
    request_id = uuid4()
    gateway = Mock(request=AsyncMock(return_value=request_id), execute=AsyncMock(return_value=True))
    app = create_app()
    app.dependency_overrides[route.authenticate_gateway_caller] = lambda: identity
    app.dependency_overrides[route.rename_gateway] = lambda: gateway
    # Use a no-argument dependency so FastAPI does not inspect a Mock signature.
    app.dependency_overrides[route.delegated_confluence] = lambda: Mock()
    path = f"/api/v1/atlassian/integrations/{uuid4()}/spaces/{uuid4()}/rename-requests"
    body = {"name": "New name"}
    with TestClient(app) as client:
        assert client.post(path, json=body).status_code == 202
        assert client.post(f"{path}/{request_id}/approve", json=body).status_code == 403
        identity = replace(
            identity, subject="approver", roles=(route.APPROVE_RENAME_ROLE,), scopes=()
        )
        assert client.post(f"{path}/{request_id}/approve", json=body).status_code == 204
        assert client.post(f"{path}/{request_id}/execute").status_code == 403
    gateway.approve.assert_called_once()
    gateway.execute.assert_not_awaited()
