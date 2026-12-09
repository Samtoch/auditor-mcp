"""Save Atlassian owners and spaces for the locally configured demo integration."""

import os
from pathlib import Path
from uuid import UUID

from dotenv import dotenv_values

from app.storage.postgres import PostgresClient


class ExternalIdentityRepository:
    def __init__(
        self, database: PostgresClient, env_file: str | Path = ".env.local",
        *, integration_id: str | None = None,
    ) -> None:
        self.database = database
        config = {**dotenv_values(env_file), **os.environ}
        if integration_id is None:
            integration_id = config.get("MOKO_INTEGRATION_ID")
        if not integration_id or not integration_id.strip():
            raise ValueError("MOKO_INTEGRATION_ID must be configured in .env.local or the environment")
        try:
            self.integration_id = str(UUID(integration_id.strip()))
        except ValueError:
            raise ValueError("MOKO_INTEGRATION_ID must be a valid UUID") from None

    def save_user(self, user: dict) -> str:
        """Insert a user, or update them if already saved."""
        with self.database.session() as cursor:
            cursor.execute(
                """
                INSERT INTO external_identities (
                    integration_id,
                    external_id,
                    display_name,
                    email,
                    account_type,
                    last_synced_at
                )
                VALUES (%s, %s, %s, %s, %s, NOW())
                ON CONFLICT (integration_id, external_id)
                DO UPDATE SET
                    display_name = EXCLUDED.display_name,
                    email = EXCLUDED.email,
                    account_type = EXCLUDED.account_type,
                    updated_at = NOW(),
                    last_synced_at = NOW()
                RETURNING id
                """,    
                (
                    self.integration_id,
                    user["accountId"],
                    user.get("displayName"),
                    user.get("email"),
                    user.get("accountType"),
                ),
            )
            return str(cursor.fetchone()[0])

    def save_space(self, space: dict) -> str:
        """Upsert Atlassian metadata while preserving Moko criticality settings."""
        if not isinstance(space["key"], str) or not space["key"].strip():
            raise ValueError("Confluence space key is required")
        with self.database.session() as cursor:
            cursor.execute(
                """
                INSERT INTO public.resources (
                    organization_id, integration_id, resource_type, provider_resource_id,
                    resource_key, display_name, provider_metadata, last_synced_at
                )
                SELECT i.organization_id, i.id, 'confluence_space', %s, %s, %s,
                       jsonb_strip_nulls(jsonb_build_object('owner_account_id', %s::text)), NOW()
                FROM public.integrations i WHERE i.id = %s AND i.provider = 'atlassian'
                ON CONFLICT (integration_id, resource_type, provider_resource_id)
                DO UPDATE SET
                    resource_key = EXCLUDED.resource_key,
                    display_name = EXCLUDED.display_name,
                    provider_metadata = EXCLUDED.provider_metadata,
                    updated_at = NOW(),
                    last_synced_at = NOW()
                RETURNING id
                """,
                (
                    space["id"],
                    space["key"],
                    space["name"],
                    space.get("spaceOwnerId"),
                    self.integration_id,
                ),
            )
            row = cursor.fetchone()
            if row is None:
                raise ValueError("Atlassian integration not found")
            return str(row[0])
