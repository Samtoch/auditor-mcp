-- Run after create_table.sql.
BEGIN;

CREATE UNIQUE INDEX IF NOT EXISTS integrations_id_organization_unique
    ON public.integrations (id, organization_id);

CREATE TABLE public.resources (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL,
    integration_id UUID NOT NULL,
    resource_type TEXT NOT NULL CHECK (btrim(resource_type) <> ''),
    provider_resource_id TEXT NOT NULL CHECK (btrim(provider_resource_id) <> ''),
    resource_key TEXT,
    display_name TEXT NOT NULL,
    provider_metadata JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(provider_metadata) = 'object'),
    is_critical BOOLEAN NOT NULL DEFAULT false,
    criticality_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_synced_at TIMESTAMPTZ,
    UNIQUE (id, integration_id, organization_id),
    UNIQUE (integration_id, resource_type, provider_resource_id),
    FOREIGN KEY (integration_id, organization_id)
        REFERENCES public.integrations (id, organization_id)
);

CREATE INDEX resources_organization_type_idx
    ON public.resources (organization_id, resource_type, id);

CREATE TABLE public.integration_actor_links (
    integration_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    account_id TEXT NOT NULL CHECK (btrim(account_id) <> ''),
    PRIMARY KEY (integration_id, issuer, subject),
    UNIQUE (integration_id, account_id),
    FOREIGN KEY (integration_id, organization_id)
        REFERENCES public.integrations (id, organization_id)
);

COMMIT;
