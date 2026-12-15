-- Initial schema for a new, empty PostgreSQL database (PostgreSQL 13+).
-- Run this entire script while connected to the database you want to use.
-- This is a bootstrap script, not a migration for existing tables.
BEGIN;

CREATE TABLE public.organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE public.integrations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    organization_id UUID NOT NULL
        REFERENCES public.organizations(id),

    provider VARCHAR(50) NOT NULL,
    name VARCHAR(255) NOT NULL,

    config JSONB NOT NULL DEFAULT '{}'::jsonb,
    credentials_encrypted TEXT NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT integrations_config_is_object
        CHECK (jsonb_typeof(config) = 'object')
);

CREATE INDEX integrations_organization_provider_idx
    ON public.integrations (organization_id, provider);


CREATE TABLE public.external_identities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    integration_id UUID NOT NULL
        REFERENCES public.integrations(id),

    external_id VARCHAR(255) NOT NULL,
    display_name VARCHAR(255),
    email VARCHAR(255),
    account_type VARCHAR(50),
    account_status VARCHAR(30),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_synced_at TIMESTAMPTZ,

    UNIQUE (integration_id, external_id),
    UNIQUE (id, integration_id)
);

-- The unique (integration_id, external_id) constraint above supports the
-- repository's INSERT ... ON CONFLICT upsert and lookups by integration_id.
-- updated_at is maintained by application UPDATE queries, not automatically.
--
-- Before syncing owners:
-- 1. Insert your organization and keep its returned id.
-- 2. Insert an Atlassian integration referencing that organization.
--    config can hold {"cloud_id": "your-atlassian-cloud-id"}.
--    credentials_encrypted must contain credentials encrypted by your application;
--    do not store a plaintext client secret in that column or in this script.
-- 3. Supply that integration's returned id to sync_space_owners().
--    The current .env.local dependency does not create integration rows.

COMMIT;
