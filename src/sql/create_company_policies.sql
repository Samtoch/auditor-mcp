-- Run after create_resources.sql. Policies are explicitly assigned to resources.
BEGIN;

CREATE TABLE IF NOT EXISTS public.company_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id),
    name TEXT NOT NULL CHECK (length(btrim(name)) > 0),
    content TEXT NOT NULL CHECK (length(btrim(content)) > 0),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (id, organization_id)
);

CREATE INDEX IF NOT EXISTS company_policies_organization_idx
    ON public.company_policies (organization_id);

CREATE TABLE public.policy_assignments (
    resource_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    integration_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (resource_id, policy_id),
    FOREIGN KEY (resource_id, integration_id, organization_id)
        REFERENCES public.resources (id, integration_id, organization_id) ON DELETE CASCADE,
    FOREIGN KEY (policy_id, organization_id)
        REFERENCES public.company_policies (id, organization_id) ON DELETE CASCADE,
    FOREIGN KEY (integration_id, organization_id)
        REFERENCES public.integrations (id, organization_id)
);

CREATE INDEX policy_assignments_policy_organization_idx
    ON public.policy_assignments (policy_id, organization_id);

CREATE INDEX policy_assignments_integration_organization_idx
    ON public.policy_assignments (integration_id, organization_id);

CREATE TABLE public.read_policy_revisions (
    resource_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    effect TEXT NOT NULL CHECK (effect IN ('ALLOW', 'BLOCK')),
    PRIMARY KEY (resource_id, policy_id, version),
    FOREIGN KEY (resource_id, policy_id) REFERENCES public.policy_assignments (resource_id, policy_id)
);

CREATE FUNCTION public.reject_policy_revision_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'Create a new read policy revision';
END;
$$;

CREATE TRIGGER read_policy_revisions_are_immutable
BEFORE UPDATE OR DELETE ON public.read_policy_revisions
FOR EACH ROW EXECUTE FUNCTION public.reject_policy_revision_change();

CREATE TABLE public.active_read_policies (
    resource_id UUID PRIMARY KEY,
    policy_id UUID NOT NULL,
    version INTEGER NOT NULL,
    FOREIGN KEY (resource_id, policy_id, version)
        REFERENCES public.read_policy_revisions (resource_id, policy_id, version)
);

COMMIT;
