-- Run after create_company_policies.sql and create_enforcement.sql.
BEGIN;

CREATE TABLE public.policy_change_events (
    event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL,
    integration_id UUID NOT NULL,
    resource_id UUID NOT NULL,
    principal_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    previous_state JSONB NOT NULL,
    current_state JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (integration_id, organization_id)
        REFERENCES public.integrations (id, organization_id),
    FOREIGN KEY (resource_id, integration_id, organization_id)
        REFERENCES public.resources (id, integration_id, organization_id)
);

CREATE INDEX policy_change_events_org_time_idx
    ON public.policy_change_events (organization_id, created_at DESC, event_id DESC);

CREATE VIEW public.compliance_evidence WITH (security_barrier = true) AS
SELECT organization_id, requested_integration_id AS integration_id,
       requested_resource_id AS resource_id, request_id AS evidence_id,
       created_at, 'decision'::text AS kind, action, principal_id, agent_id,
       jsonb_build_object(
           'decision', decision, 'reason_codes', reason_codes, 'policy_ids', matched_policy_ids,
           'policy_version', policy_version, 'execution_status', execution_status,
           'completed_at', completed_at
       ) AS details
FROM public.enforcement_events
UNION ALL
SELECT organization_id, integration_id, resource_id, request_id,
       created_at, 'approval', action, principal_id, agent_id,
       jsonb_build_object(
           'policy_ids', ARRAY[policy_id], 'policy_version', policy_version, 'state',
           CASE WHEN state IN ('pending', 'approved') AND expires_at <= statement_timestamp()
                THEN 'expired' ELSE state END,
           'execution_status',
           CASE WHEN state IN ('executing', 'succeeded', 'unknown') THEN state
                ELSE 'not_executed' END,
           'approver_id', approver_id, 'expires_at', expires_at, 'approved_at', approved_at,
           'claimed_at', claimed_at, 'completed_at', completed_at
       )
FROM public.approval_requests
UNION ALL
SELECT organization_id, integration_id, resource_id, event_id,
       created_at, 'configuration', action, principal_id, agent_id,
       jsonb_build_object('previous', previous_state, 'current', current_state)
FROM public.policy_change_events;

REVOKE ALL ON public.compliance_evidence FROM PUBLIC;

COMMIT;
