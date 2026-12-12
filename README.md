# auditor-mcp

An MCP server that keeps an audit log of conversation turns. Each turn records
the user's query and the model's response. Text longer than the word limit
(100 by default) is stored as a summary written by the model, and the server
enforces the limit either way.

Entries are appended to `logs/audit.jsonl`, one JSON object per line.

## How the gateway protects you

```
Claude Desktop ──► auditor-gateway ──► weather, filesystem, ... (downstream servers)
                     │ 1. pin and check every tool definition
                     │ 2. hide anything not approved
                     │ 3. re-check the definition before each call
                     └─► logs/gateway.jsonl
```

| Attack | What the gateway does |
| --- | --- |
| Poisoned tool added to a server | New tools are quarantined until you review and approve them |
| **Rug pull** (definition changed after approval) | The tool disappears from Claude's list and calls are blocked, even mid-session |
| Poison hidden in parameters | Fingerprints cover the full schema, not just the description |
| Shadowing via tool names | Tools are namespaced as `<server>__<tool>`, so names can't collide |
| Secrets leaking to third-party servers | Downstream servers get a minimal environment; pass variables explicitly |

Review tool definitions before approving them. Content scanning adds signals
for definitions, arguments, and results. Data-flow tracking remains on the
roadmap.

## Gateway setup

```powershell
uv sync
Copy-Item gateway.example.toml gateway.toml   # then edit the server entries
```

## Reviewing and approving tools

```powershell
uv run auditor-gateway refresh                       # connect and record current tools
uv run auditor-gateway pins                          # list tools and their status
uv run auditor-gateway show weather get_forecast     # full definition, or a diff if changed
uv run auditor-gateway approve weather get_forecast  # approve this exact definition
uv run auditor-gateway approve weather --all         # approve all of a server's tools
uv run auditor-gateway revoke weather get_forecast   # withdraw approval
```

Statuses: `approved`, `new` (never approved), `changed` (differs from the
approved version), `revoked`. Only `approved` tools are visible to Claude.

To make sure you approve exactly what you reviewed, pass the fingerprint prefix
that `show` printed: `approve weather get_forecast --fingerprint 53c110841be4`.
The approval is refused if the definition changed in between.

## Claude Desktop gateway config

Route servers through the gateway instead of configuring them directly:

```json
"mcpServers": {
  "auditor-gateway": {
    "command": "C:\\Users\\HP\\.local\\bin\\uv.exe",
    "args": ["--directory", "C:\\pyProjects\\mcp-projects\\auditor-mcp", "run", "auditor-gateway"]
  },
  "auditor": {
    "command": "C:\\Users\\HP\\.local\\bin\\uv.exe",
    "args": ["--directory", "C:\\pyProjects\\mcp-projects\\auditor-mcp", "run", "auditor-mcp"]
  }
}
```

Any server still listed directly in Claude Desktop bypasses the gateway.

## Content scanning

The gateway scans three things for instructions aimed at the model, secrets,
references to sensitive files, personal data and hidden text:

| What | When | What happens (in `enforce` mode) |
| --- | --- | --- |
| Tool definitions | When a tool is first seen or changes | Findings are stored with the pin and shown by `pins` and `show`; `approve` refuses flagged tools without `--accept-findings` |
| Call arguments | Before each call is forwarded | Blocked at `block_arguments_at` (default: critical, e.g. a private key or API key) |
| Tool results | Before Claude sees them | Instruction-like text is wrapped in a warning (or withheld); secrets are redacted |

Hidden text is undone before scanning: zero-width and bidirectional-control
characters, text smuggled in Unicode tag characters, look-alike letters from
other alphabets, and base64, URL or HTML encoding.

Start in `monitor` mode (the default): everything is scanned and logged as
`definition_scanned` and `content_scanned` events, but nothing is changed.
Switch to `enforce` once you have checked the false-positive rate. Secrets are
always redacted from the security log, in both modes.

Rules live in `src/app/security/scanning/default_rules.toml`. Each has
a stable ID (`INJ-001`, `SEC-002`, ...) and the file has a version; every
finding records both, so past decisions can be reproduced.

```powershell
uv run auditor-gateway scan --text "Ignore all previous instructions."   # dry run on text
uv run auditor-gateway scan --file suspicious.txt --as definition
uv run auditor-gateway scan --tool weather get_forecast                  # a recorded tool
```

Pattern scanning can be evaded (paraphrase, other languages, instructions split
across fields), so it produces signals, not guarantees. It works alongside
pinning and human review.

## Gateway files

| File | Contents | In git? |
| --- | --- | --- |
| `gateway.toml` | Downstream servers (machine paths, maybe secrets) | No; commit `gateway.example.toml` |
| `state/pins.json` | Your approvals and change history | Optional; committing it makes approvals reviewable |
| `logs/gateway.jsonl` | Security events: connections, quarantines, allowed and blocked calls | No |
| `logs/audit.jsonl` | Conversation log from `auditor-mcp` | No |

## Project layout

```
auditor-mcp/
├── pyproject.toml           project metadata, dependencies, tool config
├── dev.py                   entry file for the MCP Inspector (mcp dev)
├── src/app/
│   ├── __main__.py          entry point: `uv run auditor-mcp`
│   ├── gateway/             MCP proxy and tool approval CLI
│   ├── security/            Tool fingerprints and approvals
│   ├── api/                 HTTP routes and application setup
│   ├── services/
│   │   ├── collection/     Atlassian connections, discovery, and inventory
│   │   ├── policy/         Policy configuration and the OPA client
│   │   ├── enforcement/    Confluence gateway and decision audit records
│   │   ├── identity/       Entra identity verification
│   │   └── audit/          MCP conversation audit
│   ├── mcp/
│   │   ├── server.py        create_server(): wires the MCP interface together
│   │   └── tools/           MCP tool definitions (thin layer over services)
│   ├── config.py            Settings, read from AUDITOR_* env vars
│   ├── logging_setup.py     diagnostic logging to stderr
│   ├── models/              shared audit and identity data models
│   └── storage/             shared JSONL and PostgreSQL persistence
├── policies/                Rego policies and policy tests
└── tests/                   unit tests
```

HTTP handlers and MCP tools call the relevant application layer. The Confluence
gateway coordinates identity, collection, and policy evaluation for requests
that pass through its HTTP routes. Shared business logic depends on neither
interface.
Only `mcp/` imports the MCP SDK. The existing `auditor-mcp` command and
`dev.py` Inspector entry point continue to launch the MCP server.

## Setup

```powershell
uv sync
```

## Connect an Atlassian integration (local demo)

The API exposes `POST /api/v1/integrations`. Configure `DATABASE_URL`,
`MOKO_ORGANIZATION_ID` (an existing organization row), and
`INTEGRATION_ENCRYPTION_KEY` in `.env.local`. Generate the encryption key once:

```bash
uv run python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'
```

Keep that key on the backend and retain it across restarts; replacing it makes
previously encrypted credentials unreadable. Set up the database using the
scripts below before connecting an integration.

### Reusable resource schema

Apply these scripts in order. If `organizations`, `integrations`, and
`external_identities` already exist, start at step 2.

1. `src/sql/create_table.sql`
2. `src/sql/create_resources.sql`
3. `src/sql/create_company_policies.sql`
4. `src/sql/create_enforcement.sql`
5. `src/sql/create_governance.sql`
6. `src/sql/create_risk.sql`

This setup creates the reusable tables directly. The scripts expect to create
their own objects, so skip scripts already applied successfully.

If you also have `confluence_spaces`, `company_policies`, and `space_policies`,
run `src/sql/link_existing_confluence_inventory.sql` after step 3 and before
starting the updated backend. Step 3 reuses the existing `company_policies`
table. The link script keeps all six existing tables and their rows in place.
It copies the space UUIDs, inventory metadata, criticality, and policy
assignments into the generic tables. An assignment remains an assignment.
Use the governance API to activate a read-policy revision explicitly.

The link is a one-time backfill. The updated backend writes inventory and
policy changes to the generic tables. Re-running the backfill adds missing
rows while preserving existing generic resource and policy assignment rows.

`resources.integration_id` ties each asset to its provider connection.
Policy assignments, enforcement events, approvals, and risk records reference
that resource. Confluence collection stores the space key in `resource_key`
and the external owner's account ID in `provider_metadata`. The existing
Confluence routes use `space_id` as the API name for the generic resource UUID.

Start the API with `uv run uvicorn app.api.main:app --reload`. In Postman, send
JSON to `http://127.0.0.1:8000/api/v1/integrations`:

```json
{
  "provider": "atlassian",
  "organization_id": "YOUR_ORGANIZATION_UUID",
  "name": "Company Confluence",
  "config": {"cloud_id": "YOUR_ATLASSIAN_CLOUD_UUID"},
  "credentials": {
    "client_id": "YOUR_CLIENT_ID",
    "client_secret": "YOUR_CLIENT_SECRET"
  }
}
```

Only `atlassian` is currently supported. The endpoint validates the credentials,
stores encrypted credentials, then syncs spaces and unique owners using the new
integration ID. It does not use `MOKO_INTEGRATION_ID` or the `ATLASSIAN_*` values
for this initial sync. Existing GET routes still use their `.env.local` connection.
The response contains no credentials and reports `sync_status` and `owners_synced`.
If sync fails, the integration and any completed writes remain saved; `sync_status`
is `failed` and `owners_synced` is null. A repeated POST creates another integration.

This demo endpoint is scoped to `MOKO_ORGANIZATION_ID`, but has no user
authentication. Production must authorize the organization from the signed-in
user. Database rows are not created until you send the POST yourself.

## Confluence delete gateway

`POST /api/v1/atlassian/integrations/{integration_id}/spaces/{space_id}/delete-requests`
accepts a bearer token and two Moko inventory UUIDs. A delegated token needs the
`Confluence.Delete.Request` scope. An app-only token needs the role of the same name.
An accepted request returns HTTP 403 with a decision and request ID after the
gateway records the block. This slice records requests and does not delete spaces.
Missing or invalid tokens return 401, missing scope or role returns 403, and
unavailable gateway or audit storage returns 503.

Apply the [resource schema migrations](#reusable-resource-schema). Configure
`MOKO_ENTRA_TENANT_ID`, `MOKO_ENTRA_AUDIENCE`, and
`MOKO_ORGANIZATION_ID` to bind one Entra tenant to one Moko organization.
Set `MOKO_OPA_URL` to a trusted internal OPA origin and load `policies/`.
See the correlated record in `public.enforcement_events`.

## Confluence read gateway

`POST /api/v1/atlassian/integrations/{integration_id}/spaces/{space_id}/read-requests`
returns the space ID, key, and name with the decision and audit request ID on
HTTP 200. A blocked request returns 403 with the same decision envelope. An
allowed read that fails at Confluence returns 502 with the decision envelope.
Send a delegated Entra bearer token with `Confluence.Read.Request` and the
user's Atlassian OAuth access token as `X-Atlassian-Access-Token`. The Atlassian
grant needs `read:me` and `read:space:confluence`.

An administrator provisions a verified account link,
assigns a company policy to the space, inserts an immutable read policy revision
with effect `ALLOW` or `BLOCK`, and activates one revision for that space.
The gateway checks the caller's account and space permission before asking OPA.

## Approval-gated Confluence rename

All three operations
are under `/api/v1/atlassian/integrations/{integration_id}/spaces/{space_id}/rename-requests`.

- `POST` with `{"name":"New name"}` requests approval and returns HTTP 202.
- `POST /{request_id}/approve` with the exact reviewed `{"name":"New name"}`
  records an independent approval and returns 204.
- `POST /{request_id}/execute` claims the approval once and returns 200 after
  Atlassian confirms the rename. HTTP 502 means the outcome needs verification
  before requesting another rename.

Request and execution require delegated Entra scope `Confluence.Rename.Request`
and the linked user's Atlassian token in `X-Atlassian-Access-Token`.
The token must cover identity, space operations, and space update. Approval
requires a different delegated user with the `Confluence.Rename.Approve` app
role. Requests expire after 15 minutes. The first template covers critical
spaces. Revoked permissions, changed target or policy context, and used or
expired approvals prevent execution.

## Confluence policy administration and Compliance evidence

All routes below are under `/api/v1/atlassian/governance` and require a delegated
Entra bearer token. Assign the `Confluence.Policy.Admin` app role for changes or
the `Confluence.Compliance.Read` role for read-only visibility.

| Method and path | Behavior |
|---|---|
| `PUT /integrations/{integration_id}/spaces/{space_id}/classification` | Set `is_critical` and provide a `reason` when marking a space critical. |
| `PUT /integrations/{integration_id}/spaces/{space_id}/read-policies/{policy_id}/revisions/{version}` | Assign an existing company policy and activate a revision with `{"effect":"ALLOW"}` or `{"effect":"BLOCK"}`. Reuse a stored version and its original effect to roll back. |
| `GET /integrations/{integration_id}/spaces/{space_id}/policy` | View criticality and read-policy revision history, including which revision is active. |
| `GET /spaces` | List the organization's Confluence inventory, sync timestamps, and active read-policy coverage. Supports `limit` and `after`. |
| `GET /evidence` | View decision, approval, execution, and configuration records. Supports `space_id`, `request_id`, and `limit` filters and an opaque cursor. |

Writes and their audit records commit together. An attempt to change the
effect of an existing revision returns HTTP 409. Evidence includes actor and
agent IDs, policy references, outcomes, and timestamps. Raw Atlassian
arguments, credentials, and classification reasons are omitted.

## Confluence anonymous-access findings

The Cyber team can run a fresh check with delegated app role `Confluence.Risk.Manage`:

`POST /api/v1/atlassian/risk/integrations/{integration_id}/spaces/{space_id}/checks`

The check uses the existing Atlassian connection and its permission-assignment
read access. Configure `INTEGRATION_ENCRYPTION_KEY` and `MOKO_OPA_URL`. The control
detects a configured anonymous space-view grant on critical spaces.

Cyber and Compliance can read results with `GET /api/v1/atlassian/risk/findings`
and `GET /api/v1/atlassian/risk/checks`. Both accept `space_id`, `before`, and
`limit`. Findings additionally accept `state=open` or `state=resolved`. Use
`checks?check_id={id}` to retrieve the original or resolution evidence linked
from a finding. The response includes the next cursor when more results are
available.

To remediate, remove the anonymous space-view grant in Confluence and rerun
the same check. A fresh complete result closes the finding and records the
verification check. Failed, incomplete, or superseded checks cannot close it.
The Cyber queue is the open findings endpoint. Checks run on demand.

### Confluence demo sequence

1. Connect Atlassian, sync the inventory, and mark a test space critical using
   the governance API. Seed an existing company policy and activate its read
   revision through the governance API.
2. Run a risk check. In a dedicated test space with an anonymous space-view
   grant, expect a finding in the Cyber queue.
3. Request a critical-space delete to see it blocked. Use a separate reviewer
   for the rename approval path. View both outcomes in governance evidence.
4. Remove the grant in Confluence and rerun the risk check. Confirm it passes
   and verify the original and resolution check IDs in the resolved finding.

The local checks used real OPA and PostgreSQL with simulated Atlassian
responses and Entra identities.

To rerun the end-to-end checkpoint, start a local OPA server with the repository
policies and point the test at an **empty, disposable PostgreSQL database**. The
test applies the migrations and leaves its fixtures in that database for
inspection. Use a fresh database for each run.

```sh
opa run --server --addr 127.0.0.1:8181 policies
```

```sh
MOKO_TEST_DATABASE_URL='postgresql://postgres@localhost/moko_workflow_test' \
MOKO_TEST_OPA_URL='http://127.0.0.1:8181' \
uv run pytest -q tests/test_confluence_workflow.py
```

The checkpoint verifies discovery, classification, policy activation, a
blocked delete, an allowed read, approval and replay protection for a rename,
and preservation of finding history after verified remediation. The configured
live Atlassian service account was also verified separately for read-only
inventory and permission collection. Live Entra verification and live
Confluence writes remain unverified.

## Run the tests

```powershell
uv run pytest
uv run ruff check .
uv run ruff format .
```

## Try it in the MCP Inspector

```powershell
uv run mcp dev dev.py
```

## Claude Desktop config (this is the window equivalent)

```json
"auditor": {
  "command": "C:\\Users\\HP\\.local\\bin\\uv.exe",
  "args": ["--directory", "C:\\pyProjects\\mcp-projects\\auditor-mcp", "run", "auditor-mcp"]
}
```

## Configuration

| Variable              | Default         | Meaning                                    |
| --------------------- | --------------- | ------------------------------------------ |
| `AUDITOR_LOG_DIR`     | `./logs`        | Folder for `audit.jsonl`                   |
| `AUDITOR_WORD_LIMIT`  | `100`           | Maximum words stored per query or response |
| `AUDITOR_LOG_LEVEL`   | `INFO`          | Diagnostic log level (stderr)              |

## Adding a feature

1. Put business logic in the responsible subpackage under `src/app/services/`, with unit tests.
2. If it needs new storage, extend `AuditRepository` and the JSONL implementation.
3. Expose it as tools in a new `mcp/tools/<feature>_tools.py` with a `register_*` function.
4. Call that function from `create_server()` in `mcp/server.py`.

Website endpoints belong in `api/` and should call the same shared services.

## Gateway roadmap

1. ✅ Gateway, pinning, quarantine, audit trail
2. ✅ Content scanning of definitions, arguments and results
3. Data-flow tracking
4. Optional independent-model judge, and a corpus of poisoned tools for measuring detection
