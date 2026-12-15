---
name: moko-opa
description: Design, implement, review, and test Moko's OPA-backed risk controls and runtime authorization for enterprise AI agents and MCP tools. Use when working on policy management, critical resources, risk findings, gateway enforcement, approvals, or audit logging.
---

# Moko OPA integration

## Objective
Use Open Policy Agent (OPA) for deterministic policy evaluation rather than building an evaluator from scratch. Moko owns asset discovery, security context, risk intelligence, policy management, enforcement, approvals, and remediation.

## Workflow
1. Inspect the existing repository, database migrations, gateway, identity models, policy service, tests, and deployment configuration. Report implemented, partial, and missing capabilities with file references. Do not assume suggested components already exist.
2. Preserve existing interfaces where practical. Propose the smallest compatible change before introducing new dependencies or migrations.
3. Implement and test runtime authorization first; then add proactive risk evaluation. Keep changes incremental and report test results and unresolved gaps.

## Architecture
- Data collection: enterprise systems (Confluence, Jira, Azure), agents, MCP servers, tools, identities, assets and relationships. Normalize and preserve evidence provenance.
- Security intelligence: Moko assembles asset context; OPA evaluates predefined risk conditions; Moko persists findings, assigns severity using defined criteria, explains relationships, recommends remediation and verifies fixes.
- Enforcement: Moko manages policy configuration; OPA returns decisions; gateway enforces them; Moko manages approvals and audit records.
- PostgreSQL is the source of truth for customer policy configuration. OPA is not the asset database, approval service, or enforcement point.

## Implementation conventions
Use Python/FastAPI, PostgreSQL, and an internal OPA service where compatible with the repository. Use Rego v1 and separate packages `moko.risk` and `moko.enforcement`. For the demo, one OPA instance is acceptable; isolate runtime workloads later if needed. Pin a supported OPA version, restrict network access, and never expose its management API publicly.

Suggested modules (adapt to existing layout): `services/opa.py`, `services/policy.py`, `services/risk.py`, `services/audit.py`, `policies/enforcement/`, `policies/risk/`, `policies/tests/`.

Call POST `/v1/data/moko/enforcement/decision` or `/v1/data/moko/risk/findings` with `{"input": context}`. Validate the result against typed models. Treat missing, malformed, timed-out, or unavailable runtime decisions as BLOCK; distinguish risk evaluation failures from passing controls.

## Runtime decision contract
Trusted server-side context includes tenant ID, verified principal and agent IDs, authorization mode, normalized action, tool/server identity, resource ID and classification, underlying authorization, relevant risk signals, policy version and approval state. Never trust agent-supplied claims of authorization or criticality. Avoid sending secrets or unnecessary content to OPA.

Return a structured decision with effect (`ALLOW`, `BLOCK`, `REQUIRE_APPROVAL`), matched policy IDs, reason codes, and applicable version. Default deny; BLOCK overrides approval and allow; approval overrides allow. An approval cannot grant permissions absent from the underlying identity. Resolve conflicts explicitly using candidate rules and one final decision, not overlapping complete Rego rules.

Gateway flow: authenticate -> resolve action/resource -> check underlying authorization and policy -> enforce decision -> execute only when allowed -> record outcome. Bind approval to tenant, identity, tool, exact canonical arguments, resource, policy version and expiry; revalidate before execution and prevent replay. Ensure direct access cannot bypass the gateway where enforcement is claimed. Never claim gateway coverage for unmediated calls.

## Policy management
Start with predefined templates and configurable scopes rather than arbitrary customer Rego. Store tenant-scoped, validated JSON configurations in PostgreSQL and pass the relevant active configuration to OPA as trusted input for the demo. Later consider versioned bundles and distribution. Use immutable policy versions, activation state, change audit and rollback. Suggested fields: policy ID, tenant ID, template ID, name, scope, conditions, effect, enabled, version, timestamps. Validate operators and reject unsupported configurations.

## Demo controls
- Block deletion of critical resources.
- Require approval for authorized modifications of critical resources.
- Allow authorized reads where explicitly permitted.
- Block unapproved MCP servers or tools flagged as compromised by trusted scanning.
- Detect agents with write access to multiple critical systems without effective approval controls (illustrative high severity; calibrate with customer evidence).
- Detect risky MCP tool exposure using actual scanner evidence, not invented signals.

Risk findings should include control ID/version, tenant, affected assets, evidence references, severity, status, timestamps and remediation recommendation. Unknown or stale evidence must not be treated as a pass. Re-evaluate after remediation and retain history.

## Audit and testing
Record request/decision correlation ID, tenant, actor, agent, action, target, matched policies/version, approval reference, execution status and timestamps. Redact sensitive arguments; distinguish allowed from executed and successful from failed. Use OPA decision logs as supplemental evidence, not a replacement for application audit.

Run `opa check` and `opa test` on policy files and backend integration tests. Cover authorized read, unauthorized read/write, critical delete, approval-required update, valid/expired/replayed approval, conflicting policies, missing context, OPA outage/undefined response, tenant isolation, compromised tools, and stale risk evidence. Verify blocked requests never invoke downstream tools. Test actual behavior rather than claiming success from static inspection.

## Delivery priorities
P0: OPA service, Confluence inventory/classification, predefined policies, gateway enforcement, approvals, audit, tests.
P1: two or three risk controls, findings UI, basic agent-resource graph, remediation verification.
P2: custom policy builder, Azure integration, distributed bundles and operational scaling.

For the December demo, favor a complete Confluence workflow over broad integration coverage. Demonstrate discovery -> risk finding -> policy configuration -> blocked or approval-gated action -> audit -> remediation verification. Label mock data and unfinished features explicitly.

## References
- https://www.openpolicyagent.org/docs/integration
- https://www.openpolicyagent.org/docs/policy-language
- https://www.openpolicyagent.org/docs/policy-testing
- https://www.openpolicyagent.org/docs/management-decision-logs
