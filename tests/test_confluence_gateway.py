import asyncio
from contextlib import contextmanager
from unittest.mock import Mock
from uuid import UUID, uuid4

import httpx
import pytest

from app.models.identity import VerifiedIdentity
from app.services.collection.delegated_confluence import DelegatedConfluence
from app.services.enforcement.confluence import ConfluenceGateway
from app.services.policy.opa import OpaClient


@pytest.mark.parametrize(
    ("resource", "opa_result", "expected_reason"),
    [
        (True, "critical", "CRITICAL_RESOURCE_DELETE"),
        (True, "timeout", "OPA_DECISION_UNAVAILABLE"),
        (True, "missing", "OPA_DECISION_UNAVAILABLE"),
        (True, "allow", "DELETE_NOT_ENABLED"),
        (None, None, "RESOURCE_NOT_FOUND"),
    ],
)
def test_delete_records_block_without_any_confluence_request(resource, opa_result, expected_reason):
    tenant, integration, space = uuid4(), uuid4(), uuid4()
    identity = VerifiedIdentity(
        "entra", "issuer", "principal", str(tenant), "agent", "user", "delegated", (), ()
    )
    cursor = Mock()
    cursor.fetchone.return_value = (resource,) if resource is not None else None
    requests = []

    @contextmanager
    def session():
        yield cursor

    def respond(request):
        requests.append(request)
        assert request.url == "http://opa/v1/data/moko/enforcement/decision"
        assert b'"is_critical":true' in request.content
        if opa_result == "timeout":
            raise httpx.ReadTimeout("timeout", request=request)
        if opa_result == "missing":
            return httpx.Response(200, json={})
        return httpx.Response(200, json={"result": {
            "effect": "ALLOW" if opa_result == "allow" else "BLOCK",
            "reason_codes": ["CRITICAL_RESOURCE_DELETE"],
            "matched_policy_ids": ["critical-confluence-delete"],
            "policy_version": 1,
        }})

    async def invoke():
        async with httpx.AsyncClient(
            base_url="http://opa", transport=httpx.MockTransport(respond)
        ) as client:
            gateway = ConfluenceGateway(Mock(session=session), OpaClient(client))
            return await gateway.request_space_delete(identity, integration, space)

    request_id, decision = asyncio.run(invoke())
    assert decision.effect == "BLOCK"
    assert decision.reason_codes == [expected_reason]
    lookup, audit = cursor.execute.call_args_list
    assert lookup.args[1] == (str(tenant), str(integration), str(space))
    assert audit.args[1][0] == str(request_id)
    assert audit.args[1][7:11] == ("delete", "BLOCK", "not_executed", [expected_reason])
    assert len(requests) == (0 if resource is None else 1)


@pytest.mark.parametrize(
    ("case", "calls", "status"),
    [
        ("allow", ["profile", "permissions", "opa", "read"], "succeeded"),
        ("read_error", ["profile", "permissions", "opa", "read"], "failed"),
        ("wrong_account", ["profile"], "not_executed"),
        ("permissions_denied", ["profile", "permissions"], "not_executed"),
        ("policy_block", ["profile", "permissions", "opa"], "not_executed"),
        ("incorrect_version", ["profile", "permissions", "opa"], "not_executed"),
        ("no_policy", [], "not_executed"),
        ("unknown_space", [], "not_executed"),
    ],
)
def test_read_checks_atlassian_and_policy_before_reading(case, calls, status):
    tenant, cloud, integration, space, policy = (str(uuid4()) for _ in range(5))
    identity = VerifiedIdentity(
        "entra", "issuer", "principal", tenant, "agent", "user", "delegated", (), ()
    )
    cursor = Mock(rowcount=1)
    cursor.fetchone.return_value = (
        cloud, "42", True, "linked-account", None if case == "no_policy" else policy, 2,
        "BLOCK" if case == "policy_block" else "ALLOW",
    ) if case != "unknown_space" else None
    observed = []

    @contextmanager
    def session():
        yield cursor

    def respond(request):
        if request.url.host == "opa":
            observed.append("opa")
            assert b'"underlying_authorized":true' in request.content
            assert "Authorization" not in request.headers
            return httpx.Response(200, json={"result": {
                "effect": "BLOCK" if case == "policy_block" else "ALLOW",
                "reason_codes": ["SPACE_READ_POLICY"],
                "matched_policy_ids": [policy],
                "policy_version": 1 if case == "incorrect_version" else 2,
            }})
        assert request.url.host == "api.atlassian.com"
        assert request.headers["Authorization"] == "Bearer delegated"
        if request.url.path == "/me":
            observed.append("profile")
            return httpx.Response(200, json={
                "account_id": "other" if case == "wrong_account" else "linked-account"
            })
        if request.url.path.endswith("/operations"):
            observed.append("permissions")
            if case == "permissions_denied":
                return httpx.Response(403)
            return httpx.Response(200, json={"operations": []})
        observed.append("read")
        assert cursor.execute.call_args.args[1][7:10] == ("read", "ALLOW", "pending")
        if case == "read_error":
            return httpx.Response(503)
        return httpx.Response(200, json={"id": "42", "key": "FIN", "name": "Finance"})

    async def invoke():
        async with httpx.AsyncClient(
            base_url="http://opa", transport=httpx.MockTransport(respond)
        ) as client:
            gateway = ConfluenceGateway(Mock(session=session), OpaClient(client))
            return await gateway.request_space_read(
                identity, UUID(integration), UUID(space), DelegatedConfluence(client, "delegated")
            )

    request_id, decision, metadata = asyncio.run(invoke())
    assert observed == calls
    assert cursor.execute.call_args_list[0].args[1] == (
        identity.issuer, identity.subject, tenant, integration, space,
    )
    if status == "not_executed":
        assert decision.effect == "BLOCK"
        assert cursor.execute.call_args.args[1][7:10] == ("read", "BLOCK", "not_executed")
    else:
        assert decision.effect == "ALLOW"
        assert cursor.execute.call_args.args[1] == (status, str(request_id))
    assert (metadata is not None) == (status == "succeeded")
