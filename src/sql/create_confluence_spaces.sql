-- Run after create_table.sql, which creates public.integrations.
BEGIN;

CREATE TABLE public.confluence_spaces (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    integration_id UUID NOT NULL REFERENCES public.integrations(id),

    -- Atlassian fields, updated by the space sync.
    external_id VARCHAR(255) NOT NULL,
    key VARCHAR(255) NOT NULL,
    name TEXT NOT NULL,
    owner_account_id VARCHAR(255),

    -- Moko user input: do not overwrite these fields during Atlassian syncs.
    is_critical BOOLEAN NOT NULL DEFAULT FALSE,
    criticality_reason TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_synced_at TIMESTAMPTZ,

    CONSTRAINT confluence_spaces_integration_external_unique
        UNIQUE (integration_id, external_id)
);

-- owner_account_id stores the Atlassian account ID, not external_identities.id.
-- It is nullable and has no foreign key so a space can be saved before its owner
-- is fetched, or when that user's profile cannot be retrieved.
-- The unique constraint also indexes lookups by integration_id.
-- Application UPDATE queries must set updated_at = NOW().
-- Space-sync upserts must only update Atlassian fields and sync timestamps,
-- preserving is_critical and criticality_reason for existing rows.

COMMIT;
