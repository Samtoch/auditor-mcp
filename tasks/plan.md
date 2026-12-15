# Confluence OPA implementation plan

Source spec is [.claude/skills/SKILL.md](../.claude/skills/SKILL.md).

Deliver a Confluence gateway that enforces a tenant's company policy before executing agent actions and records evidence Cyber and Compliance can review. Build and verify runtime enforcement first, then add proactive findings.

## Architecture

Group application services by responsibility under `src/app/services/`:

```text
src/app/services/
├── collection/    Atlassian connections, discovery, and inventory
├── policy/        Active policy configuration and OPA client
├── enforcement/   Gateway, approvals, and execution outcomes
├── identity/      Caller identity verification
└── audit/         Conversation logging and audit services
```

Keep HTTP routes in `src/app/api/`, shared persistence in `src/app/storage/`, and Rego in `policies/`. Schedule the package move before implementing approval-gated updates so new code uses the planned layout.

- Reuse the Entra verifier and Confluence inventory. Bind verified identities to the tenant and integration per request. Resolve actions, criticality, and underlying authorization from trusted server-side sources. A service-account permission alone cannot establish the requesting actor's authorization.
- Keep validated predefined policies, immutable versions, and their activation state in PostgreSQL. Pass relevant active policy data to a pinned, private OPA service. Use Rego v1 and a typed response from `moko.enforcement`. Default to block, including whenever the response is missing, invalid, or unavailable.
- Enforce policy in the gateway. Bind an approval to the tenant, principal, agent, action, tool, canonical arguments, resource, version, and expiration. Recheck context and consume approvals atomically before execution.
- Persist a correlated audit trail for decisions, approvals, and downstream outcomes. Provide tenant-scoped read access for Compliance and keep sensitive arguments out of the audit trail.
- Evaluate proactive findings separately through `moko.risk`. Store evidence provenance and freshness. Record remediation and re-evaluate before marking a finding resolved.

## Risks and verification

- Prove that blocked calls never reach Confluence and that backend credentials cannot bypass gateway policy within the documented enforcement scope.
- Prove the permission check for the represented actor before enabling a live action. Deny when identity mapping or permission evidence is missing. Label simulated identities, data, and actions in the demo.
- Verify Rego with `opa check` and `opa test`, run focused backend tests for each slice, and run the full suite at checkpoints. The previous baseline had three PostgreSQL configuration failures. Recheck that baseline before attributing failures to this feature.
- Keep existing inventory routes compatible. Document gateway configuration, audit access, and how to disable execution during rollback.

The ordered acceptance criteria and verification checkpoints are in [todo.md](todo.md).
