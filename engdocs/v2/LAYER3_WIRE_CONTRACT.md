# Plug v2 — Layer 3 Wire, Auth, Surface Bridge, and BuildBetter Ontology Contract

This document is the shared contract implemented by:
- **Lane 1 (`crates/plug-net` + `plugd`)**: HTTP/JSON-RPC/SSE/Blob/Auth server & static UI host.
- **Lane 2 (`crates/plug-cli` + `plug`)**: CLI client for humans and agents.
- **Lane 3 (`crates/plug-ontology-bb` + `ontologies/buildbetter-v2.json` + `plug-std-work-lease`/`plug-std-surfaces` updates)**: BuildBetter v2 ontology & plugin generalizations.
- **Lane 4 (`web/plug-shell` + `web/surfaces/linear-board`)**: Interactive Web UI shell, native declarative surface renderers, sandboxed bundle host, and Linear-style board bundle.
- **Lane 5 (`plugins/paseo-plug-auth`)**: Paseo plugin that provisions/revokes per-agent Plug principals and scoped API keys.
- **Lane 6 (`crates/plug-migrate-v1`)**: Read-only v1 → v2 data migrator & parity verifier.

---

## 1. HTTP Surface (`plug-net` / `plugd`)

Default bind: `127.0.0.1:7789` (configurable via `--listen` / `PLUG_LISTEN`; NEVER default to `:7788` while v1 is live).

### 1.1 Health & Discovery (Unauthenticated / Read-Only)
- `GET /healthz` → `200 OK`
  ```json
  { "ok": true, "version": "2.0.0", "driver": "sqlite|postgres", "spaces": ["buildbetter-eng"] }
  ```
- `GET /v1/spaces` → `200 OK` (requires valid auth or loopback)
  ```json
  { "spaces": [{ "space_id": "buildbetter-eng", "head_rev": 42, "ontology_rev": 1 }] }
  ```

### 1.2 Space JSON-RPC 2.0 Endpoint
- `POST /v1/spaces/{space_id}/rpc`
  - **Required header (CSRF protection):** `Plug-RPC: 1` (reject requests missing it with `403` JSON-RPC error).
  - **Auth:** `Authorization: Bearer <token>` OR `Cookie: plug_session=<session_token>` OR `X-Plug-WebAuthn: <base64url/json PresenceAssertion>` OR loopback anonymous (when enabled via `--allow-anonymous-loopback`).
  - **Idempotency:** optional `Idempotency-Key: <key>` HTTP header OR `idempotency_key` field inside `params` (if both are present and differ, return `InvalidRequest`).
  - **Standard JSON-RPC 2.0 envelope:**
    - Request: `{ "jsonrpc": "2.0", "id": 1, "method": "<method>", "params": { ... } }`
    - Success: `{ "jsonrpc": "2.0", "id": 1, "result": <value> }`
    - Error: `{ "jsonrpc": "2.0", "id": 1, "error": { "code": -32000..-32099, "message": "...", "data": <ApiError> } }`

#### Required JSON-RPC Methods
| Method | Params | Result |
|---|---|---|
| `space.create` | `{ "space_id"?: string, "ontology": OntologyDocument, "bootstrap"?: BootstrapBatch }` | `SpaceMeta` |
| `space.meta` | `{}` | `SpaceMeta` |
| `space.ontology` | `{ "version"?: u64 }` | `OntologyDocument` |
| `auth.whoami` | `{}` | `{ "actor": ActorContext, "principal_node"?: Node }` |
| `node.get` | `{ "node_id": NodeId }` | `Node` |
| `node.query` | `{ "node_type"?: TypeKey, "index_name"?: string, "index_prefix"?: number[], "cursor"?: QueryCursor, "limit"?: usize, "count_only"?: bool }` | `QueryResponse` |
| `node.actions` | `{ "node_id": NodeId }` | `{ "actions": ActionAvailability[] }` |
| `edge.list` | `{ "node_id": NodeId, "direction": "out"\|"in", "kind"?: EdgeKindKey }` | `{ "edges": Edge[] }` |
| `tx.apply` | `{ "changeset": ChangeSet, "idempotency_key"?: string, "dry_run"?: bool }` | `Commit` |
| `plugin.command` | `{ "plugin_id": PluginId, "name": string, "params": Value, "idempotency_key"?: string, "dry_run"?: bool }` | `Commit` |
| `history.list` | `{ "after_rev"?: u64, "limit"?: usize }` | `{ "entries": CommittedEntry[] }` |
| `rail.plan` | `{ "candidate_ontology": OntologyDocument }` | `RailPlanResult` |
| `rail.apply` | `{ "plan": RailPlanResult, "idempotency_key"?: string }` | `Commit` |
| `crdt.snapshot` | `{ "node_id": NodeId, "field": string }` | `{ "snapshot": number[] }` |
| `lease.get` | `{ "node_id": NodeId }` | `{ "lease": WorkLease \| null }` |
| `lease.list` | `{}` | `{ "leases": WorkLease[] }` |
| `lease.for_commit` | `{ "commit": Commit }` | `{ "lease": WorkLease \| null }` |
| `auth.api_key.mint` | `{ "actor_id": ActorId, "caveats"?: TokenCaveats, "principal_node_id"?: NodeId }` | `{ "token": string, "prefix": string }` |
| `auth.api_key.revoke` | `{ "prefix": string }` | `{ "revoked": true }` |

### 1.3 Blob Endpoints
- `POST /v1/spaces/{space_id}/blobs` (`Content-Type: application/octet-stream`, raw body) → `200 OK` `{ "digest": "<64-hex>", "size_bytes": <u64> }`
- `GET /v1/spaces/{space_id}/blobs/{digest}` → `200 OK` raw bytes (`Content-Type: application/octet-stream`, `Cache-Control: immutable`)

### 1.4 Real-Time Events (SSE)
- `GET /v1/spaces/{space_id}/events?after_rev=<u64>`
  - `Content-Type: text/event-stream`
  - Streams each committed entry (filtered through the caller's `ReadNode`/`ReadEdge` authorization chain via `kernel.history`):
    ```
    id: <rev>
    event: commit
    data: <JSON CommittedEntry>
    ```
  - Emits `: keepalive\n\n` every 15 seconds.

### 1.5 Human Auth & Session Endpoints
- `POST /v1/spaces/{space_id}/auth/login/token`
  - Body: `{ "token": "<api_key_or_oidc_jwt>" }`
  - Verifies via `Kernel::authenticate`, issues a signed `HttpOnly; SameSite=Strict; Path=/` cookie `plug_session` (plus returns `{ "actor": ActorContext, "principal_node"?: Node }`).
- `POST /v1/spaces/{space_id}/auth/webauthn/challenge`
  - Body: `{ "credential_id": string, "target_digest": "<64-hex>" }` (for login or `rail.apply` / obligation step-up)
  - Returns `{ "challenge": PresenceChallenge, "challenge_bytes_b64u": string }`.
- `POST /v1/spaces/{space_id}/auth/webauthn/verify`
  - Body: `{ "assertion": PresenceAssertion, "create_session"?: bool }`
  - Verifies via `WebAuthnPresenceService` + `PrincipalAuthenticationDecorator`; if `create_session: true`, sets `plug_session` cookie and returns `{ "actor": ActorContext, "principal_node"?: Node, "verified": true }`.
- `POST /v1/spaces/{space_id}/auth/logout` → clears `plug_session` cookie (`200 OK { "ok": true }`).
- `GET /v1/spaces/{space_id}/auth/me` → returns `{ "authenticated": bool, "actor"?: ActorContext, "principal_node"?: Node }`.

### 1.6 Web Shell & Sandboxed Surface Bundle Hosting

The space ontology can declare shell layout and graph addressing in JSON. See [Shell manifest](SHELL_MANIFEST.md).

- `GET /` and `GET /assets/*` → serves the host web shell from `--web-dir` (e.g. `web/plug-shell/dist`) when configured.
- `GET /v1/spaces/{space_id}/surfaces/{surface_node_id}/bundle`
  - Fetches the `_surface` node, verifies `surface_kind == "bundle"`, loads its `blob_digest`, and returns the HTML/bundle with:
    - `Content-Security-Policy: <BUNDLE_CSP from plug_std_surfaces>`
    - `X-Content-Type-Options: nosniff`
    - `Referrer-Policy: no-referrer`

---

## 2. Sandboxed Surface Bridge Protocol (`postMessage`)

Custom `bundle` `_surface`s run inside `<iframe sandbox="allow-scripts">` (opaque origin, no `allow-same-origin`). They talk to the host shell solely via `window.parent.postMessage`:

- **Bundle → Host request:**
  ```json
  { "plugBridge": 1, "id": "req-1", "method": "node.query", "params": { "node_type": "task" } }
  ```
- **Host checks:** `method` MUST be in the `_surface` node's `fields.bridge_methods` allowlist. Otherwise reject immediately without calling `plug-net`.
- **Host → Bundle response:**
  ```json
  { "plugBridge": 1, "id": "req-1", "result": { ... } }
  ```
  or
  ```json
  { "plugBridge": 1, "id": "req-1", "error": { "code": "forbidden", "message": "..." } }
  ```
- **Host → Bundle init event (pushed on iframe load):**
  ```json
  { "plugBridge": 1, "event": "init", "space_id": "...", "surface_id": "...", "target_id": "...", "actor": { ... }, "theme": "dark"|"light" }
  ```

---

## 3. BuildBetter v2 Ontology Summary (`buildbetter-v2`)

Zero `std.scopes` / zero `lane`. Pure graph primitives:
- **Node types (6 domain + plugin defaults):**
  1. `human` — composes `std.principal` (`authenticatable: true`, `human_presence_capable: true`, `active_when: "node.fields.active == true"`). Fields: `name`, `email?`, `handle` (unique), `role` (`admin|member`), `active` (bool).
  2. `agent` — composes `std.principal` (`authenticatable: true`, `human_presence_capable: false`, `active_when: "node.fields.active == true"`). Fields: `name`, `role` (`coordinator|worker|reviewer|observer`), `paseo_agent_id?` (unique sparse), `provider?`, `model?`, `active` (bool).
  3. `project` — composes `std.commentable`, `std.attachable`, `std.rich_text` (`["description"]`). Fields: `key` (unique, e.g. `"proj-ops"`), `name`, `description?`, `archived` (bool).
  4. `milestone` — composes `std.stateful` (`planned -> active -> completed`, plus `cancelled`), `std.commentable`, `std.attachable`. Fields: `key?` (unique sparse), `name`, `description?`, `due_at_ms?`, `state`.
  5. `task` — composes `std.stateful` (`open -> in_progress -> in_review -> done`, plus `blocked`, `deferred`, `cancelled`), `std.claimable`, `std.commentable`, `std.attachable`, `std.rich_text` (`["description"]`). Fields: `legacy_id?` (unique sparse), `title`, `kind` (`task|issue|bug|decision|epic|spike|chore`), `priority` (`0..=4`), `labels` (`string[]`), `description?`, `state`, `close_reason?`.
  6. `release` — composes `std.stateful` (`draft -> deploying -> live -> rolled_back`, plus `aborted`), `std.attachable`, `std.commentable`, `std.rich_text` (`["notes"]`). Fields: `version`, `environment` (`staging|production`), `git_sha`, `notes?`, `state`. Unique index on `(environment, version)`.
  - Plus plugin defaults: `artifact`, `thread`, `comment`, `_obligation`, `_surface`.
- **Edges:**
  - `delegated_by`: `agent -> human | agent` (`max_out: 1`, `acyclic: true`)
  - `parent_project`: `project -> project` (`max_out: 1`, `acyclic: true`)
  - `human_manager`: `project -> human` (`max_out: 1`, `on_delete_to: Detach`)
  - `agent_manager`: `project -> agent` (`max_out: 1`, `on_delete_to: Detach`)
  - `assigned_to`: `agent -> project` (optional props: `{ "role": "lead"|"worker"|"reviewer" }`)
  - `in_project`: `task | milestone -> project` (`max_out: 1`, `on_delete_to: Restrict`)
  - `in_milestone`: `task -> milestone` (`max_out: 1`, `on_delete_to: Detach`)
  - `owned_by`: `task | release -> human | agent` (`max_out: 1`, `on_delete_to: Detach`)
  - `blocks`: `task -> task` (`acyclic: true`)
  - `shipped_in`: `task | milestone -> release` (`on_delete_to: Detach`)
  - `promoted_from`: `release -> release` (`max_out: 1`, `acyclic: true`)
- **Obligation Policies (`std.obligations`):**
  - `code_review`: `eligible_node_types: ["human", "agent"]`, `min_approvals: 1`, `dedupe_root_edge: "delegated_by"`, `exclude_creator: true`, `veto_on_any_reject: true`
  - `prod_release_go`: `eligible_node_types: ["human"]`, `min_approvals: 1`, `require_human_presence: true`, `veto_on_any_reject: true`
  - `security_signoff`: `eligible_node_types: ["human"]`, `min_approvals: 1`, `require_human_presence: true`, `veto_on_any_reject: true`
  - `human_decision`: `eligible_node_types: ["human"]`, `min_approvals: 1`, `veto_on_any_reject: true`
