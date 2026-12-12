"""Opt-in checkpoint using an empty PostgreSQL database and a real OPA server."""

import os
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from psycopg2.extensions import parse_dsn

from app.api.main import create_app
from app.api.routes.integration import confluence_gateway as gateway_routes
from app.api.routes.integration import confluence_governance as governance_routes
from app.api.routes.integration import confluence_risk as risk_routes
from app.models.identity import VerifiedIdentity
from app.services.collection import integrations
from app.services.collection.atlassian import AtlassianService
from app.services.collection.delegated_confluence import DelegatedConfluence
from app.storage.postgres import PostgresClient


def verify_generic_resource(cursor, organization, policy):
    jira = str(uuid4())
    cursor.execute(
        "INSERT INTO integrations (id,organization_id,provider,name,credentials_encrypted) "
        "VALUES (%s,%s,'jira','Jira fixture','fixture')",
        (jira, str(organization)),
    )
    cursor.execute(
        "INSERT INTO resources (organization_id,integration_id,resource_type,provider_resource_id,"
        "display_name) VALUES (%s,%s,'jira_project','42','Project fixture') RETURNING id",
        (str(organization), jira),
    )
    jira_resource = cursor.fetchone()[0]
    cursor.execute(
        "INSERT INTO policy_assignments (resource_id,policy_id,integration_id,organization_id) "
        "VALUES (%s,%s,%s,%s)",
        (jira_resource, str(policy), jira, str(organization)),
    )


@pytest.mark.skipif(
    not (os.getenv("MOKO_TEST_DATABASE_URL") and os.getenv("MOKO_TEST_OPA_URL")),
    reason="requires an empty test database and local OPA",
)
def test_confluence_workflow(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", os.environ["MOKO_TEST_DATABASE_URL"])
    monkeypatch.setenv("MOKO_OPA_URL", os.environ["MOKO_TEST_OPA_URL"])
    for key in ("PGUSER", "PGPASSWORD"):
        monkeypatch.setenv(key, "")
    monkeypatch.setenv("PGSSLMODE", parse_dsn(os.environ["MOKO_TEST_DATABASE_URL"]).get(
        "sslmode", "prefer",
    ))
    organization, cloud, policy = (uuid4() for _ in range(3))
    monkeypatch.setenv("MOKO_ORGANIZATION_ID", str(organization))
    monkeypatch.setenv("INTEGRATION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    sql_dir = Path(__file__).resolve().parents[1] / "src" / "sql"
    database = PostgresClient()
    try:
        with database.session() as cursor:
            cursor.execute("SELECT 1 FROM pg_tables WHERE schemaname = 'public' LIMIT 1")
            assert cursor.fetchone() is None, "The workflow requires an empty test database"
            cursor.execute((sql_dir / "create_table.sql").read_text())
            for name in (
                "create_resources", "create_company_policies", "create_enforcement",
                "create_governance", "create_risk",
            ):
                cursor.execute((sql_dir / f"{name}.sql").read_text())
            cursor.execute(
                "SELECT tablename FROM pg_tables "
                "WHERE schemaname = 'public' AND starts_with(tablename, 'confluence_')"
            )
            assert cursor.fetchall() == []
            cursor.execute("INSERT INTO organizations (id,name) VALUES (%s,'Fixture')",
                           (str(organization),))
            cursor.execute(
                "INSERT INTO company_policies (id,organization_id,name,content) "
                "VALUES (%s,%s,'Space access','Explicitly authorize reads')",
                (str(policy), str(organization)),
            )
            verify_generic_resource(cursor, organization, policy)

        def simulated_atlassian(request):
            if request.url.host == "auth.atlassian.com":
                return httpx.Response(200, json={
                    "access_token": "fixture-token", "expires_in": 3600, "scope": "fixture",
                    "token_type": "Bearer",
                })
            assert request.url.host == "api.atlassian.com"
            if request.url.path.endswith("/spaces"):
                return httpx.Response(200, json={"results": [
                    {"id": "42", "key": "FIN", "name": "Finance"},
                ]})
            raise AssertionError(f"Unexpected discovery request: {request.url.path}")

        monkeypatch.setattr(integrations, "AsyncClient", lambda: httpx.AsyncClient(
            transport=httpx.MockTransport(simulated_atlassian),
        ))
        grant_present = True

        async def simulated_permissions(_service, external_id):
            assert external_id == 42
            return ["fixture-anonymous-permission"] if grant_present else []

        monkeypatch.setattr(AtlassianService, "anonymous_view_permissions", simulated_permissions)
        renamed = []

        async def delegated_response(request):
            if request.url.path == "/me":
                return httpx.Response(200, json={"account_id": "linked"})
            if request.url.path.endswith("/operations"):
                return httpx.Response(200, json={"operations": [
                    {"operation": "administer", "targetType": "space"},
                ]})
            if request.method == "PUT":
                assert request.url.path.endswith("/space/FIN")
                renamed.append(request.content)
                return httpx.Response(200, json={"key": "FIN", "name": "Approved name"})
            assert request.method == "GET" and request.url.path.endswith("/spaces/42")
            return httpx.Response(200, json={"id": "42", "key": "FIN", "name": "Finance"})

        async def delegated_dependency():
            async with httpx.AsyncClient(transport=httpx.MockTransport(delegated_response)) as http:
                yield DelegatedConfluence(http, "test-delegation")
        actor = VerifiedIdentity(
            "entra", "issuer", "cyber", str(organization), "fixture-agent", "user", "delegated",
            (governance_routes.POLICY_ADMIN, risk_routes.RISK_MANAGE),
            (gateway_routes.READ_PERMISSION, gateway_routes.DELETE_PERMISSION,
             gateway_routes.RENAME_PERMISSION),
        )
        identity = actor
        app = create_app()
        app.dependency_overrides[gateway_routes.authenticate_gateway_caller] = lambda: identity
        app.dependency_overrides[gateway_routes.delegated_confluence] = delegated_dependency

        with TestClient(app) as client:
            created = client.post("/api/v1/integrations", json={
                "provider": "atlassian", "organization_id": str(organization),
                "config": {"cloud_id": str(cloud)},
                "credentials": {"client_id": "fixture-client", "client_secret": "fixture-secret"},
            })
            assert created.status_code == 201 and created.json()["sync_status"] == "completed"
            integration = created.json()["id"]
            atlassian = "/api/v1/atlassian"
            governance = f"{atlassian}/governance"
            inventory = client.get(f"{governance}/spaces").json()["spaces"]
            space = inventory[0]["space_id"]
            resource = f"/integrations/{integration}/spaces/{space}"
            with database.session() as cursor:
                cursor.execute(
                    "INSERT INTO integration_actor_links VALUES (%s,%s,'issuer','cyber','linked')",
                    (integration, str(organization)),
                )
            assert client.put(f"{governance}{resource}/classification", json={
                "is_critical": True, "reason": "Fixture classification",
            }).status_code == 204
            assert client.put(f"{governance}{resource}/read-policies/{policy}/revisions/1", json={
                "effect": "ALLOW",
            }).status_code == 204
            check = f"{atlassian}/risk{resource}/checks"
            opened = client.post(check).json()
            assert opened["result"] == "finding"
            assert client.post(f"{atlassian}{resource}/delete-requests").json()[
                "decision"
            ]["effect"] == "BLOCK"
            read = client.post(f"{atlassian}{resource}/read-requests", headers={
                "X-Atlassian-Access-Token": "test-delegation",
            })
            assert read.status_code == 200 and read.json()["space"]["name"] == "Finance"
            rename = f"{atlassian}{resource}/rename-requests"
            arguments = {"name": "Approved name"}
            pending = client.post(rename, json=arguments)
            assert pending.status_code == 202
            request_id = pending.json()["request_id"]
            assert not renamed
            identity = replace(
                actor, subject="reviewer", roles=(gateway_routes.APPROVE_RENAME_ROLE,),
            )
            assert client.post(f"{rename}/{request_id}/approve", json=arguments).status_code == 204
            identity = actor
            assert client.post(f"{rename}/{request_id}/execute").status_code == 200
            assert client.post(f"{rename}/{request_id}/execute").status_code == 409
            assert renamed == [b'{"name":"Approved name"}']
            grant_present = False
            resolved = client.post(check).json()
            assert resolved["result"] == "pass"
            identity = replace(actor, roles=(governance_routes.COMPLIANCE_READ,), scopes=())
            evidence = client.get(f"{governance}/evidence", params={"space_id": space}).json()
            assert {row["kind"] for row in evidence["records"]} == {
                "configuration", "decision", "approval",
            }
            findings = client.get(f"{atlassian}/risk/findings?state=resolved").json()["records"]
            assert findings[0]["opened_check_id"] == opened["check_id"]
            assert findings[0]["resolved_check_id"] == resolved["check_id"]
    finally:
        database.close()
