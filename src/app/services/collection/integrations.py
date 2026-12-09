"""Integration creation and authenticated credential encryption."""

import json
from asyncio import to_thread
from uuid import uuid4

from cryptography.fernet import Fernet
from httpx import AsyncClient, HTTPStatusError, RequestError
from psycopg2 import Error as DatabaseError
from psycopg2.extras import Json

from app.services.collection.atlassian import AtlassianService
from app.services.collection.external_identities import ExternalIdentityRepository
from app.storage.postgres import PostgresClient


class IntegrationService:
    def __init__(self, database: PostgresClient, encryption_key: str) -> None:
        self.database = database
        self.cipher = Fernet(encryption_key.encode())

    def encrypt_credentials(self, credentials: dict, integration_id: str) -> str:
        # Bind the ciphertext to its integration so copied ciphertext is rejected.
        payload = {"integration_id": integration_id, "credentials": credentials}
        return self.cipher.encrypt(json.dumps(payload).encode()).decode()

    def decrypt_credentials(self, ciphertext: str, integration_id: str) -> dict:
        payload = json.loads(self.cipher.decrypt(ciphertext.encode()))
        if payload["integration_id"] != integration_id:
            raise ValueError("Credentials belong to a different integration")
        return payload["credentials"]

    def _save(self, integration_id, organization_id, name, config, ciphertext):
        with self.database.session() as cursor:
            cursor.execute(
                """
                INSERT INTO public.integrations
                    (id, organization_id, provider, name, config, credentials_encrypted)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (integration_id, organization_id, "atlassian", name, Json(config), ciphertext),
            )

    async def create(
        self, organization_id: str, name: str, config: dict, credentials: dict
    ) -> dict:
        integration_id = str(uuid4())
        ciphertext = self.encrypt_credentials(credentials, integration_id)
        async with AsyncClient() as client:
            atlassian = AtlassianService(
                config["cloud_id"], credentials["client_id"], credentials["client_secret"], client
            )
            # Check credentials before creating a saved integration.
            await atlassian.get_access_token()
            await to_thread(self._save, integration_id, organization_id, name, config, ciphertext)
            repository = ExternalIdentityRepository(self.database, integration_id=integration_id)
            result = {
                "id": integration_id,
                "organization_id": organization_id,
                "provider": "atlassian",
                "name": name,
                "config": config,
                "sync_status": "completed",
                "owners_synced": 0,
            }
            try:
                identities = await atlassian.sync_space_owners(repository)
                result["owners_synced"] = len(identities)
            except (HTTPStatusError, RequestError, DatabaseError, ValueError, KeyError, TypeError):
                # The integration is already committed. Report partial sync without
                # exposing credentials, SQL errors or upstream response bodies.
                result["sync_status"] = "failed"
                result["owners_synced"] = None
            return result
