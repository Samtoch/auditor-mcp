-- Run after create_resources.sql.
BEGIN;

CREATE TABLE public.enforcement_events (
    request_id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES public.organizations(id),
    principal_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    authorization_mode TEXT NOT NULL CHECK (authorization_mode IN ('delegated', 'app_only')),
    requested_integration_id UUID NOT NULL,
    requested_resource_id UUID NOT NULL,
    integration_id UUID,
    resource_id UUID,
    action TEXT NOT NULL,
    decision TEXT NOT NULL,
    execution_status TEXT NOT NULL,
    reason_codes TEXT[] NOT NULL,
    matched_policy_ids TEXT[] NOT NULL,
    policy_version INTEGER CHECK (policy_version > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    CHECK ((resource_id IS NULL) = (integration_id IS NULL)),
    CONSTRAINT enforcement_event_outcome_check CHECK (
        (decision IN ('BLOCK', 'REQUIRE_APPROVAL') AND execution_status = 'not_executed')
        OR (decision = 'ALLOW' AND execution_status IN ('pending', 'succeeded', 'failed', 'unknown'))
    ),
    FOREIGN KEY (resource_id, integration_id, organization_id)
        REFERENCES public.resources (id, integration_id, organization_id)
);

CREATE INDEX enforcement_events_org_time_idx
    ON public.enforcement_events (organization_id, created_at DESC);

CREATE TABLE public.approval_requests (
    request_id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    integration_id UUID NOT NULL,
    resource_id UUID NOT NULL,
    issuer TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    arguments JSONB NOT NULL CHECK (jsonb_typeof(arguments) = 'object'),
    context_hash TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    policy_version INTEGER NOT NULL CHECK (policy_version > 0),
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'approved', 'executing', 'succeeded', 'unknown')),
    approver_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (clock_timestamp() + INTERVAL '15 minutes'),
    approved_at TIMESTAMPTZ,
    claimed_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    FOREIGN KEY (integration_id, organization_id)
        REFERENCES public.integrations (id, organization_id),
    FOREIGN KEY (resource_id, integration_id, organization_id)
        REFERENCES public.resources (id, integration_id, organization_id)
);

CREATE INDEX approval_requests_org_time_idx
    ON public.approval_requests (organization_id, created_at DESC);

COMMIT;
