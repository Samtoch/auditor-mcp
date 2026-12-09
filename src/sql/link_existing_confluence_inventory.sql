-- Optional. Run after create_resources.sql and create_company_policies.sql
-- when public.confluence_spaces and public.space_policies already exist.
BEGIN;

LOCK TABLE public.confluence_spaces, public.space_policies IN SHARE MODE;

-- Reuse space UUIDs so saved API targets and existing assignments still match.
INSERT INTO public.resources (
    id, organization_id, integration_id, resource_type, provider_resource_id,
    resource_key, display_name, provider_metadata, is_critical, criticality_reason,
    created_at, updated_at, last_synced_at
)
SELECT s.id, i.organization_id, s.integration_id, 'confluence_space', s.external_id,
       s.key, s.name, jsonb_strip_nulls(jsonb_build_object('owner_account_id', s.owner_account_id)),
       s.is_critical, s.criticality_reason, s.created_at, s.updated_at, s.last_synced_at
FROM public.confluence_spaces s
JOIN public.integrations i ON i.id = s.integration_id
ON CONFLICT (id) DO NOTHING;

-- Never reuse a UUID that belongs to a different target.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM public.confluence_spaces s
        JOIN public.integrations i ON i.id = s.integration_id
        LEFT JOIN public.resources r
            ON (r.id, r.integration_id, r.organization_id) = (s.id, s.integration_id, i.organization_id)
           AND r.resource_type = 'confluence_space'
           AND r.provider_resource_id = s.external_id
        WHERE r.id IS NULL OR i.provider <> 'atlassian'
    ) THEN
        RAISE EXCEPTION 'An existing Confluence space does not match its resource and integration';
    END IF;
END;
$$;

INSERT INTO public.policy_assignments (
    resource_id, policy_id, integration_id, organization_id, created_at
)
SELECT space_id, policy_id, integration_id, organization_id, created_at
FROM public.space_policies
ON CONFLICT (resource_id, policy_id) DO NOTHING;

COMMIT;
