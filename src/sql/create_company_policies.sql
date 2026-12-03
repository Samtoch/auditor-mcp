-- Run after create_table.sql and create_confluence_spaces.sql.
-- Policies are explicitly assigned to spaces; they are not automatically
-- assigned to every critical space. This script creates storage, not enforcement.
BEGIN;

CREATE TABLE public.company_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id),
    name TEXT NOT NULL CHECK (length(btrim(name)) > 0),
    content TEXT NOT NULL CHECK (length(btrim(content)) > 0),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (id, organization_id)
);

CREATE INDEX company_policies_organization_idx
    ON public.company_policies (organization_id);

-- Composite keys let the assignment table enforce that the space and policy
-- belong to the same organization, including when either reference is updated.
ALTER TABLE public.integrations
    ADD CONSTRAINT integrations_id_organization_unique UNIQUE (id, organization_id);

ALTER TABLE public.confluence_spaces
    ADD CONSTRAINT confluence_spaces_id_integration_unique UNIQUE (id, integration_id);

CREATE TABLE public.space_policies (
    space_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    integration_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (space_id, policy_id),
    FOREIGN KEY (space_id, integration_id)
        REFERENCES public.confluence_spaces (id, integration_id) ON DELETE CASCADE,
    FOREIGN KEY (policy_id, organization_id)
        REFERENCES public.company_policies (id, organization_id) ON DELETE CASCADE,
    FOREIGN KEY (integration_id, organization_id)
        REFERENCES public.integrations (id, organization_id)
);

CREATE INDEX space_policies_policy_organization_idx
    ON public.space_policies (policy_id, organization_id);

CREATE INDEX space_policies_integration_organization_idx
    ON public.space_policies (integration_id, organization_id);

-- Application queries must update company_policies.updated_at when editing.
-- version records the current version only; this schema does not retain history.
-- Apply assigned policies only where confluence_spaces.is_critical = TRUE.
-- Keep assignments when a space becomes noncritical so they can be reused if
-- it becomes critical again. Assignment alone does not mark a space critical.

COMMIT;
