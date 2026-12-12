-- Run after create_resources.sql.
BEGIN;

CREATE TABLE public.risk_checks (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    integration_id UUID NOT NULL,
    resource_id UUID NOT NULL,
    control_id TEXT NOT NULL,
    control_version INTEGER NOT NULL CHECK (control_version > 0),
    principal_id TEXT NOT NULL,
    provider_resource_id TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('finding', 'pass', 'unable_to_verify')),
    reason TEXT NOT NULL,
    evidence JSONB NOT NULL CHECK (jsonb_typeof(evidence) = 'object'),
    started_at TIMESTAMPTZ NOT NULL,
    checked_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (id, resource_id, integration_id, organization_id, control_id, control_version),
    FOREIGN KEY (integration_id, organization_id)
        REFERENCES public.integrations (id, organization_id),
    FOREIGN KEY (resource_id, integration_id, organization_id)
        REFERENCES public.resources (id, integration_id, organization_id)
);

CREATE INDEX risk_checks_scope_time_idx
    ON public.risk_checks (organization_id, resource_id, started_at DESC);

CREATE TABLE public.risk_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL,
    integration_id UUID NOT NULL,
    resource_id UUID NOT NULL,
    control_id TEXT NOT NULL,
    control_version INTEGER NOT NULL CHECK (control_version > 0),
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    remediation TEXT NOT NULL,
    opened_check_id UUID NOT NULL,
    last_seen_check_id UUID NOT NULL,
    resolved_check_id UUID,
    opened_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    resolved_at TIMESTAMPTZ,
    FOREIGN KEY (opened_check_id, resource_id, integration_id, organization_id, control_id, control_version)
        REFERENCES public.risk_checks
            (id, resource_id, integration_id, organization_id, control_id, control_version),
    FOREIGN KEY (last_seen_check_id, resource_id, integration_id, organization_id, control_id, control_version)
        REFERENCES public.risk_checks
            (id, resource_id, integration_id, organization_id, control_id, control_version),
    FOREIGN KEY (resolved_check_id, resource_id, integration_id, organization_id, control_id, control_version)
        REFERENCES public.risk_checks
            (id, resource_id, integration_id, organization_id, control_id, control_version),
    CHECK ((resolved_check_id IS NULL) = (resolved_at IS NULL)),
    FOREIGN KEY (integration_id, organization_id)
        REFERENCES public.integrations (id, organization_id),
    FOREIGN KEY (resource_id, integration_id, organization_id)
        REFERENCES public.resources (id, integration_id, organization_id)
);

CREATE UNIQUE INDEX risk_one_open_finding_idx
    ON public.risk_findings (resource_id, control_id, control_version)
    WHERE resolved_check_id IS NULL;

CREATE INDEX risk_findings_org_time_idx
    ON public.risk_findings (organization_id, opened_at DESC, id DESC);

COMMIT;
