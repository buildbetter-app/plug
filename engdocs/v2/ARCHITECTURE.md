# Plug v2 — Rust Architecture Specification

> **Status:** Draft Specification (`v2/rust-architecture`)  
> **Scope:** Clean-room Rust rewrite of Plug, developed on a dedicated branch while the existing Go production server (`:7788`, `:7790`, `plug-ledger-pg17`) continues running undisturbed.

---

## 1. Vision & Core Pillars

Plug v2 is a **domain-agnostic, programmable graph ontology engine** built for humans and AI agents. It enforces hard, introspectable runtime rails—schemas, state machines, edge invariants, authorization rules, obligations, and hooks—inside the server's write path instead of relying on prompt conventions.

Five non-negotiable pillars define the architecture:

1. **Unopinionated Graph Ontology Framework:** Two core primitives (`Node` + `Edge`) with zero hardcoded domain concepts. Software engineering, ops orchestration, wedding planning, CRM, or compliance workflows all run on the exact same kernel.
2. **Plugin-Based Extensibility:** **Authentication**, **Authorization**, **Storage**, and **Event Hooks** are all first-class plugin surfaces behind narrow, stable interfaces designed for rapid third-party integration.
3. **First-Class `Principal` and `Scope` Node Categories:** Scopes and principals are symmetric, first-class node categories in the graph—subject to schemas, state machines, edges, and queries just like domain entities.
4. **Multi-Ontology Hosting:** A single Plug deployment hosts multiple isolated **Spaces** (each with its own independent ontology, revision stream, and plugins) as well as **Scope Overlays** within a Space.
5. **First-Class Templates:** Parameterized subgraph blueprints expand deterministically into a single atomic transaction (`ChangeSet`), passing full schema, guard, edge, and authorization validation all-or-nothing.

---

## 2. System Architecture

```text
  Agents / CLI / Git Worktrees (Stateless)         Web Browsers (Optional `--features web`)
  POST /v1/rpc | POST /mcp | stdio | .sock         /v1/ws (Delta, Crdt, Presence)
                      │                                              │
                      ▼                                              ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                `plug` (Rust Workspace)                                 │
│                                                                                        │
│  1. plug-net          Axum HTTP JSON-RPC + OpenRPC, Ontology-Reflective MCP,           │
│                       clap CLI, Git-worktree local auto-daemon (.sock)                 │
│                       #[cfg(feature = "web")] -> /v1/ws + sandboxed UI surfaces        │
│                                              │                                         │
│                                  1 unified Command enum                                │
│                                              ▼                                         │
│  2. plug-engine       • Multi-Space router (isolated per-space commit sequencers)      │
│                       • Lock-free snapshot reads & bounded graph queries               │
│                       • Template expander -> atomic ChangeSet                          │
│                       • rail.plan (speculative overlay + non-lockout proof)            │
│                       • rail.apply (human-ratified atomic ontology cutover)            │
│                       • Generalized obligations (_obligation / _requires / _attests)   │
│                                              │                                         │
│  3. plug-rules        • JSON Schema Draft 2020-12 (node fields & edge properties)      │
│                       • CEL engine (transition guards, before_commit mutators, authz)  │
│                                              │                                         │
│  4. plug-plugin-api   Stable 4-surface extension traits + 3-tier plugin runtime:       │
│                       ┌──────────────┬──────────────┬───────────────┬──────────────┐   │
│                       │ AuthnPlugin  │ AuthzPlugin  │ StorageDriver │  HookPlugin  │   │
│                       └──────┬───────┴──────┬───────┴───────┬───────┴──────┬───────┘   │
│                              │              │               │              │           │
│                              ▼              ▼               ▼              ▼           │
│                       Built-in Rust | Out-of-process HTTP/stdio/sock | WASM (wasmtime) │
│                                                             │                          │
│  5. Storage Drivers   ┌─────────────────┬───────────────────┴──┬───────────────────┐   │
│     (M1 Ships First)  │   PostgreSQL    │        SQLite        │  InMemory (tests) │   │
│                       └─────────────────┴──────────────────────┴───────────────────┘   │
│                       (Future plugins: SlateDB/S3, Turso/libSQL, MySQL, etc.)          │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### Cargo Workspace Layout & Fast Dev DX

Splitting the codebase into a small, acyclic Cargo workspace gives third-party Rust plugin authors a tiny zero-I/O API crate (`plug-plugin-api`) without pulling in Axum or SQL drivers, while allowing Cargo to compile crates in parallel:

```text
plug/
├── Cargo.toml                  # Workspace root
├── .cargo/config.toml          # Optional fast dev DX: cranelift codegen + lld/mold linker
├── crates/
│   ├── plug-model/             # Pure zero-I/O types: Node, Edge, OntologyDocument, Template, Command, ApiError
│   ├── plug-plugin-api/        # Traits & wire contracts: StorageDriver, AuthnPlugin, AuthzPlugin, HookPlugin
│   ├── plug-rules/             # jsonschema + CEL compiler/evaluator + template expander
│   ├── plug-store-sqlite/      # SQLite StorageDriver (WAL, local single-file & auto-daemon)
│   ├── plug-store-postgres/    # PostgreSQL StorageDriver (production multi-client, advisory fencing)
│   ├── plug-engine/            # Multi-space router, Commit Sequencer, rail.plan/apply, obligations, outbox
│   ├── plug-plugins/           # Built-in plugins (OIDC, API keys, WebAuthn, CEL authz, HTTP/stdio/WASM loaders)
│   ├── plug-net/               # Axum HTTP/OpenRPC, MCP, local .sock daemon, optional `--features web`
│   └── plug-cli/               # Single `plug` binary (server, daemon, mcp, CLI)
└── tests/                      # Generic StorageConformance suite, simulation tests, E2E scenarios
```

**Compiler & DX Strategy:**
- **Dev builds:** Opt-in `.cargo/config.toml` profile supporting `rustc_codegen_cranelift` (`-Z codegen-backend=cranelift` on nightly) plus `lld`/`mold` for fast incremental rebuilds during local development.
- **Release builds:** Standard stable Rust + LLVM optimizations for production binaries.
- **WASM plugin execution:** `wasmtime` (which uses Cranelift internally to JIT-compile WebAssembly modules in milliseconds with strict fuel/memory sandboxing).

---

## 3. Core Graph Data Model (`plug-model`)

Everything in Plug—domain entities, scopes, principals, obligations, templates, and UI surfaces—is represented with **two primitives**: `Node` and `Edge`.

### 3.1 `Node` and `Edge`

```rust
pub struct SpaceId(pub CompactString);    // ^[a-z0-9][a-z0-9_-]{1,62}$
pub struct NodeId(pub Ulid);              // Immutable 16-byte ULID
pub struct Revision(pub u64);             // 0 = empty space; monotonic +1 per Commit
pub struct Digest(pub [u8; 32]);          // BLAKE3-256

pub struct Node {
    pub id: NodeId,
    pub space_id: SpaceId,
    pub node_type: TypeKey,
    pub name: String,
    pub slug: Option<CompactString>,      // Unique within space_id when present
    pub state: StateKey,
    pub scope: Option<NodeId>,            // Home scope node (must have category == Scope)
    pub fields: serde_json::Map<String, serde_json::Value>, // JSON Schema Draft 2020-12
    pub attachments: Vec<Attachment>,
    pub rev: Revision,                    // Last revision that mutated this node
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub created_by: PrincipalRef,
}

pub enum Endpoint {
    Local(NodeId),                        // Node inside the same Space
    External(CompactString),              // Cross-space URI, GitHub PR URL, external ID
}

pub struct Edge {
    pub space_id: SpaceId,
    pub from: NodeId,
    pub kind: EdgeKindKey,
    pub to: Endpoint,                     // Composite PK: (space_id, from, kind, to)
    pub props: serde_json::Map<String, serde_json::Value>,
    pub rev: Revision,
    pub created_at_ms: i64,
}
```

Using `(space_id, from, kind, to)` as the natural composite primary key for edges eliminates synthetic edge IDs, enforces pair uniqueness automatically, and makes `unlink` O(1).

### 3.2 First-Class `Principal` and `Scope` Node Categories

Every `NodeTypeDef` declares an explicit `category`:

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeCategory {
    Entity,     // Ordinary domain records (issue, change, vendor_contract, guest, ...)
    Scope,      // Partition / containment boundary (project, workstream, environment, wedding, ...)
    Principal,  // Actor / identity in the graph (human, agent, ci_verifier, couple, vendor, ...)
}
```

This makes **scopes** and **principals** completely symmetric in the kernel:

| Capability | `category: scope` | `category: principal` |
|---|---|---|
| **Graph representation** | Ordinary `Node` with custom `fields_schema`, states, transitions, and edges. | Ordinary `Node` with custom `fields_schema`, states, transitions, and edges. |
| **Category config** | `scope_config: { active_states, allow_nesting, hierarchy_edge?, allow_overlay }` | `principal_config: { authenticatable, active_states, human_presence_capable }` |
| **Containment / Relations** | Nodes point to their home scope via `node.scope = Some(scope_id)`. Nested scopes use declared acyclic edges (e.g. `subscope`). | Group membership (`member_of`), delegation (`sponsored_by`), and team ownership use declared acyclic `principal_relations` edges. |
| **Runtime enforcement** | Setting `node.scope` requires the target node's type to have `category == Scope` and be in an `active_state`. | Authenticating into a principal requires `authenticatable == true` and an `active_state`. Revoking/disabling a principal node immediately blocks future writes and emits a policy barrier. |
| **Special kernel bindings** | Scopes may attach an `OntologyOverlay` scoped to their subtree. | Protected `_identity_binding` records map `(authn_plugin_id, external_sub) -> PrincipalNodeId`, decoupling identity providers from ontology types. |

### 3.3 Reserved System Types (`_` Prefix)

Prefixes starting with `_` are owned by the kernel so user ontologies cannot collide with or forge them:

- **`_obligation`**, **`_requires`**, **`_attests`**: Generalized approvals/gates. Transitions declaring `requires_obligations: ["deploy_review"]` require the attached `_obligation` node's status to be `satisfied`. Attestations support `eligible_principal_types`, `min_approvals`, `distinct_sponsors` (walking `sponsored_by` edges so 5 agents under 1 human count as 1 approval), `exclude_creator`, `veto_on_any_reject`, and `require_human_presence`.
- **`_identity_binding`**: Maps external authn credentials to a `Principal` node. Protected from `tx.apply`.
- **`_template`**: Optional graph-stored template definitions (in addition to ontology-embedded templates), governed via `rail.apply`.
- **`_surface`**: Optional UI surface definitions (declarative view specs or content-addressed UI bundles) updated atomically alongside ontology changes via `rail.apply`.

### 3.4 What Is CEL (Common Expression Language)?

Plug uses **CEL** (Google's [Common Expression Language](https://cel.dev), via the Rust `cel` crate) as its built-in, zero-dependency expression language for:

1. **Transition guards** (e.g., `open_incoming_edges('blocks') == 0` or `node.fields.quoted_cents <= scope.fields.total_budget_cents`),
2. **Built-in `before_commit` mutators & assertions** (e.g., `remaining_cents = node.fields.quoted_cents - node.fields.deposit_paid_cents`),
3. **Default authorization rules** (e.g., `principal.type == 'vendor' && action in ['read', 'attest'] && has_edge(node.id, 'assigned_to', principal.id)`),
4. **Template parameter expressions** (computing field values and conditional node inclusion during template expansion).

**Why CEL instead of a full scripting language or bespoke DSL?**
- **Non-Turing-complete & guaranteed to terminate:** No unbounded loops, no recursion, no filesystem/network I/O—safe to compile and execute inline inside the write path in microseconds.
- **One language everywhere:** Guards, field derivations, templates, and default authorization share one familiar C/JS-like expression syntax with strongly typed graph helpers (`has_edge`, `open_incoming_edges`, `edge_count`, `in_group`, `in_scope`, `obligation_satisfied`).
- **Strictly optional for authorization and hooks:** Because `AuthzPlugin` and `HookPlugin` are plugin interfaces, teams that prefer OPA, Cedar, TypeScript/Python webhooks, or WASM plugins can plug those in alongside or instead of CEL.

---

## 4. Multi-Ontology Hosting

A single Plug server hosts arbitrary, unrelated domains side-by-side through a two-level hierarchy:

### Level 1 — Spaces (Hard Multi-Tenant Isolation)

- Each **Space** (`space_id`) has:
  - Its own independent root `OntologyDocument` (`format: "plug.ontology/2"`) and `ontology_rev`,
  - Its own gapless revision stream (`rev = 0, 1, 2, ...`) and `incarnation`,
  - Its own `NodeId` / `slug` uniqueness namespace,
  - Its own configured `AuthzPlugin` policies and `HookPlugin` bindings (while sharing the server's `StorageDriver` and optional global `AuthnPlugin` providers).
- **Zero accidental cross-ontology leakage:** Every storage query, index scan, and edge traversal is partitioned by `space_id`. A software engineering space (`buildbetter-eng`) and a wedding planning space (`alice-wedding`) can live in the same Postgres database (or separate SQLite files under one data directory) without ever seeing each other's types or nodes.
- **Explicit cross-space links:** When two spaces *do* want to reference each other, they use `Endpoint::External("plug://<other_space>/<node_id>")`.

### Level 2 — Scope Overlays (Specialization Within a Space)

- Inside a Space, any `Scope` node (whose `ScopeTypeDef.allow_overlay == true`) may attach an `OntologyOverlay` via `rail.apply`.
- **What an overlay may do:**
  - Add new `Entity` node types, `edge_types`, `templates`, `before_commit` hooks, and `after_commit` hooks for nodes inside that scope subtree.
  - Extend or narrow fields/guards on existing entity types within that scope.
  - Add stricter `Forbid` authorization rules scoped to that subtree.
- **Security boundary:** An overlay can **never** redefine Space-level `principal_types`, weaken `principal_relations`, or grant `Permit` rules that bypass Space-level authorization.

---

## 5. First-Class Templates

Templates let humans and agents stamp out validated, multi-node subgraphs (e.g., a BuildBetter release checklist with gates + work items, or a wedding vendor onboarding bundle) in **one atomic, idempotent commit**.

### 5.1 `TemplateDef` Schema

Templates live in `OntologyDocument.templates` (or Scope Overlays) and are versioned and ratified via `rail.plan` / `rail.apply`:

```rust
pub struct TemplateDef {
    pub id: TemplateKey,                                // e.g. "release_train", "bug_triage"
    pub display_name: String,
    pub description: String,
    pub target_scope_types: Vec<TypeKey>,               // Empty = any scope or unscoped
    pub params_schema: serde_json::Value,               // JSON Schema Draft 2020-12
    pub nodes: Vec<TemplateNodeSpec>,                   // Max 200 expanded nodes per call
    pub edges: Vec<TemplateEdgeSpec>,
}

pub struct TemplateNodeSpec {
    pub temp_key: CompactString,                        // e.g. "$release" or "$gate_{item.name}"
    pub for_each: Option<String>,                       // Optional CEL expr evaluating to a list
    pub when: Option<String>,                           // Optional CEL bool predicate
    pub node_type: TypeKey,
    pub name_expr: String,                              // CEL string expression
    pub slug_expr: Option<String>,
    pub initial_state: Option<StateKey>,
    pub fields_exprs: BTreeMap<CompactString, String>,  // field -> CEL expr over params, scope, principal, item
}

pub struct TemplateEdgeSpec {
    pub from: CompactString,                            // "$temp_key" or CEL expr resolving to NodeId
    pub kind: EdgeKindKey,
    pub to: CompactString,                              // "$temp_key" or CEL expr resolving to Endpoint
    pub for_each: Option<String>,
    pub when: Option<String>,
    pub props_exprs: BTreeMap<CompactString, String>,
}
```

### 5.2 Atomic Execution (`Command::ApplyTemplate`)

```rust
Command::ApplyTemplate {
    space_id: SpaceId,
    template_id: TemplateKey,
    scope: Option<NodeId>,
    params: serde_json::Value,
    idempotency_key: IdempotencyKey,
    dry_run: bool,
}
```

1. Validate `params` against `TemplateDef.params_schema` (Draft 2020-12).
2. Check caller authorization (`action = "template_apply"`, target scope) and `target_scope_types`.
3. Deterministically expand `nodes` and `edges` (evaluating `for_each`, `when`, and field CEL expressions) into a single standard `ChangeSet` of `Op::CreateNode` + `Op::LinkEdge` using `$temp_key` `NodeRef`s (capped at 200 nodes / 1,000 ops).
4. Submit that `ChangeSet` through the **exact same Commit Sequencer** as `ApplyTx`.
   - Every expanded node and edge is validated against `fields_schema`, `before_commit` mutators, CEL guards, edge constraints, and per-op authorization.
   - If *any* node or edge fails validation or authz, **zero** records are written and the caller gets structured diagnostics with the failing `$temp_key` and hint.
   - Supports `dry_run: true` to preview the expanded subgraph before committing.

---

## 6. Plugin System (`plug-plugin-api` & `plug-plugins`)

Plug's core kernel defines **four clean plugin surfaces** and **three integration tiers** so anyone can drop in custom behavior using whichever method is fastest for them.

### 6.1 The Four Plugin Surfaces

| Surface | Kernel Trait | What It Controls | Built-In Defaults |
|---|---|---|---|
| **1. Storage** | `StorageDriver` | Durable reads/writes, transactions, revision log, indexes, leases, blobs, writer fencing. | **PostgreSQL**, **SQLite**, **InMemory** |
| **2. Authentication** | `AuthnPlugin` | Verifying credentials on incoming requests and resolving `PrincipalContext` + `TokenCaveats` + optional `HumanPresenceProof`. | **Anonymous Loopback**, **OIDC / JWT**, **Scoped API Keys**, **WebAuthn Presence** |
| **3. Authorization** | `AuthzPlugin` | Deciding `Allow` / `Deny(reason)` for `(principal, action, resource, scope, graph_reader)` with default-deny semantics. | **Built-in CEL Policy Evaluator** (`forbid` > `permit`) |
| **4. Event Hooks** | `HookPlugin` | Three lifecycle points: (a) `before_commit` in-tx field mutators/validators, (b) `admission` pre-tx external checks/patches, (c) `after_commit` durable async event delivery. | **CEL `before_commit`**, **HTTP Admission Webhooks**, **Durable HMAC `after_commit` Webhooks** |

### 6.2 Three Integration Tiers (Optimized for Fast Onboarding)

The kernel talks only to the four Rust traits above. Plugin authors choose the tier that best matches their speed, language, and latency needs:

| Tier | How a Plugin Runs | Best For | Authoring Effort |
|---|---|---|---|
| **Tier 1: Native Rust Crate** | Compiled in (or feature-flagged in Cargo workspace) implementing `plug-plugin-api` traits directly. | **Storage drivers** (Postgres, SQLite, future SlateDB/Turso) and high-throughput built-ins (CEL, OIDC, API keys). | Medium (Rust trait impl; zero serialization overhead) |
| **Tier 2: Out-of-Process Plugin (HTTP or Local Stdio / Unix Socket)** | A tiny JSON-RPC 2.0 service (`plug.plugin/1`) in **any language** (TypeScript, Python, Go, Rust). Runs as a remote HTTPS service (HMAC-signed + SSRF-guarded) or a local child process/sidecar over stdio/Unix socket. | **Fastest onboarding for 90% of custom authn, authz (e.g. OPA/Cedar/SpiceDB), admission checks, and event sinks.** | **~30 lines of code, zero Rust/WASM toolchain needed** |
| **Tier 3: Sandboxed WASM Component (`wasmtime`)** | WebAssembly Component Model (`.wasm` matching `plug-plugin.wit`), JIT-compiled via `wasmtime` (Cranelift backend) with strict CPU fuel & memory caps and zero ambient I/O. | Portable, sub-millisecond in-process custom `before_commit` mutators, custom `authz` evaluators, or self-contained ontology bundles distributed as a single artifact. | Low–Medium (Rust, Go/TinyGo, JS/ComponentizeJS, Python/componentize-py) |

**Lock-Safety Invariant for External Plugins:**
- Synchronous Tier 2 plugins (`AuthnPlugin`, external `AuthzPlugin`, `admission` hooks) **never run while holding a database transaction lock**.
- For `admission` hooks, the engine runs the plugin against a snapshot read, receives any allowed patches (restricted to the hook's declared `owns` fields), and attaches `Precondition { target, rev }` before entering the Commit Sequencer. If a concurrent writer mutated the node in the meantime, the sequencer cleanly returns `PreconditionFailed` for automatic CAS retry.

### 6.3 Example Plugin Configuration (`plug.toml`)

```toml
[storage]
driver = "postgres"                 # "postgres" | "sqlite" | "memory"
url = "${PLUG_DATABASE_URL}"

[[plugins.authn]]
id = "corp-oidc"
kind = "builtin.oidc"
issuer = "https://accounts.example.com"
audience = "plug-prod"

[[plugins.authn]]
id = "api-keys"
kind = "builtin.api_key"

[[plugins.authn]]
id = "custom-sso"
kind = "http"                       # Tier 2: any language over HTTP or stdio/unix socket
endpoint = "https://auth-bridge.internal/plug/authn"
timeout_ms = 1000

[plugins.authz]
mode = "chain"                      # Default-deny; any Forbid wins
providers = [
  { id = "cel", kind = "builtin.cel" },
  { id = "opa", kind = "http", endpoint = "http://127.0.0.1:8181/v1/data/plug/allow", fail_mode = "closed" }
]

[[plugins.hooks.before_commit]]
id = "custom-slug-normalizer"
kind = "wasm"                       # Tier 3: Cranelift-compiled wasmtime sandbox
path = "./plugins/slug_normalizer.wasm"
fuel_limit = 1_000_000

[[plugins.hooks.after_commit]]
id = "slack-notifier"
kind = "stdio"                      # Tier 2: local script/sidecar
command = ["node", "./plugins/slack-sink.mjs"]
```

---

## 7. Storage Abstraction: PostgreSQL & SQLite (`plug-plugin-api` + Storage Crates)

Rather than coupling the engine to an embedded LSM or S3 object store, Plug v2 defines a narrow **`StorageDriver`** trait (~12 methods) and ships **PostgreSQL** (`plug-store-postgres`) and **SQLite** (`plug-store-sqlite`) in M1 alongside an `InMemory` driver for fast unit tests.

### 7.1 `StorageDriver` Trait Boundary

```rust
#[async_trait]
pub trait StorageDriver: Send + Sync {
    async fn init_space(&self, space: &SpaceMeta, ontology: &OntologyDocument) -> Result<(), StorageError>;
    async fn get_space_meta(&self, space_id: &SpaceId) -> Result<Option<SpaceMeta>, StorageError>;
    async fn list_spaces(&self) -> Result<Vec<SpaceMeta>, StorageError>;

    /// Acquires/renews single-writer epoch lease for a space (G5 fencing).
    async fn acquire_writer_epoch(&self, space_id: &SpaceId, holder_id: &str) -> Result<Epoch, StorageError>;

    /// Point-in-time read-only snapshot (never blocks concurrent writers).
    async fn snapshot(&self, space_id: &SpaceId) -> Result<Box<dyn StorageReader>, StorageError>;

    /// Atomic multi-record commit verified against expected writer epoch and head_rev (G1, G3, G4, G5).
    async fn commit(&self, space_id: &SpaceId, epoch: Epoch, batch: CommitBatch) -> Result<Revision, StorageError>;

    /// Content-addressed blob storage for payloads > 64 KiB (attachments, UI bundles).
    async fn put_blob(&self, digest: Digest, bytes: Bytes) -> Result<(), StorageError>;
    async fn get_blob(&self, digest: Digest) -> Result<Option<Bytes>, StorageError>;

    /// Outbox checkpoint and DLQ operations for after_commit HookPlugins.
    async fn get_hook_checkpoint(&self, space_id: &SpaceId, hook_id: &str) -> Result<Revision, StorageError>;
    async fn set_hook_checkpoint(&self, space_id: &SpaceId, hook_id: &str, rev: Revision) -> Result<(), StorageError>;
    async fn record_hook_dlq(&self, space_id: &SpaceId, entry: DeadLetter) -> Result<(), StorageError>;
}
```

`StorageReader` provides the read primitives needed by queries, CEL graph helpers, and `OverlayReader` (for non-blocking `rail.plan`):
- `get_node(id)` / `get_node_by_slug(slug)`
- `scan_nodes(scope, node_type, state, cursor, limit)`
- `list_edges_out(from, kind?)` / `list_edges_in(to, kind?)` / `has_edge(from, kind, to)`
- `get_lease(node_id)` / `get_idempotency(hash)` / `has_consumed_nonce(nonce)`
- `get_ontology(version)` / `scan_revisions(after_rev, limit)`

### 7.2 Shared Relational Schema (Postgres + SQLite)

Both `plug-store-postgres` and `plug-store-sqlite` share the same clean, normalized 10-table layout (implemented with `sqlx` and tiny dialect differences for JSONB vs. JSON/TEXT and advisory locks vs. `BEGIN IMMEDIATE`):

| Table | Primary Key | Key Indexes & Purpose |
|---|---|---|
| `spaces` | `(space_id)` | `incarnation`, `head_rev`, `history_floor`, `ontology_rev`, `writer_epoch`, `writer_holder`, `lease_expires_at_ms`. |
| `ontologies` | `(space_id, version)` | Full canonical `OntologyDocument` JSON + `blake3` digest + `applied_at_ms`. |
| `nodes` | `(space_id, id)` | Unique `(space_id, slug)` where `slug IS NOT NULL`; covering index `(space_id, scope_id, node_type, state, id)` for fast scoped queries. |
| `edges` | `(space_id, from_id, kind, to_kind, to_id)` | Reverse index `(space_id, to_kind, to_id, kind, from_id)` for incoming blocker checks, `has_edge`, and `on_delete` enforcement. |
| `revisions` | `(space_id, rev)` | Gapless commit log (`CommittedEntry` forward/inverse diffs, actor, timestamp, affected node IDs). Source of truth for `history`, SSE/WS deltas, and `after_commit` hooks. |
| `idempotency_keys` | `(space_id, key_hash)` | 24-hour idempotency replay cache (`blake3(principal || method || key)` + params hash + cached `Commit`). |
| `work_leases` | `(space_id, node_id)` | Ephemeral claim leases for types with `work_lease: true` (`holder`, `agent_label`, `worktree`, `branch`, `expires_at_ms`). |
| `consumed_nonces` | `(space_id, nonce)` | Single-use `HumanPresenceProof` nonces (consumed atomically in the `rail.apply` / `history.redact` transaction). |
| `blobs` | `(digest)` | Immutable content-addressed binary payloads (`>64 KiB` attachments, UI bundles, optional CRDT snapshots). |
| `hook_checkpoints` / `hook_dlq` | `(space_id, hook_id)` / `(space_id, hook_id, rev)` | Durable cursor and dead-letter queue for async `after_commit` plugins. |

### 7.3 G1–G5 Durability & Concurrency Guarantees

| Guarantee | SQLite (`plug-store-sqlite`) | PostgreSQL (`plug-store-postgres`) |
|---|---|---|
| **G1: Gapless revisions** | Single Commit Sequencer per Space + `BEGIN IMMEDIATE` checks `spaces.head_rev == expected`. | Single Commit Sequencer per Space + `SELECT ... FROM spaces WHERE space_id = $1 FOR UPDATE` verifies `head_rev == expected`. |
| **G2: Linearizable reads** | SQLite WAL mode provides non-blocking snapshot reads concurrent with writes. | PostgreSQL MVCC (`REPEATABLE READ` snapshot transactions) provides zero-lock concurrent reads. |
| **G3: Atomic multi-op commits** | All node/edge/index/rev/idempotency/nonce writes commit in one SQL transaction. | All node/edge/index/rev/idempotency/nonce writes commit in one SQL transaction. |
| **G4: 24h idempotency** | Checked and recorded inside the committing SQL transaction. | Checked and recorded inside the committing SQL transaction. |
| **G5: Stale writer fencing** | File lock (`flock`) + `spaces.writer_epoch` checked inside every commit transaction. | Transaction checks `spaces.writer_epoch == expected` on the locked `spaces` row (plus session advisory lock for fast failover detection). A fenced writer immediately gets `ErrorCode::Fenced`. |

### 7.4 Non-Blocking `rail.plan` via `OverlayReader`

`rail.plan` wraps any driver's `Box<dyn StorageReader>` snapshot in an in-memory `OverlayReader` (holding staged node/edge overwrites and tombstones in `BTreeMap`s). It simulates migrations, validates affected nodes against candidate schemas and CEL guards, and runs a **non-lockout proof** (verifying the ratifying admin principal retains `rail_plan`, `rail_apply`, and core access)—without writing a single row to Postgres or SQLite or blocking live traffic.

---

## 8. Unified Command Surface, Transports & Worktree DX (`plug-net` & `plug-cli`)

Every entry point decodes into **one `model::Command` enum** and returns `Result<serde_json::Value, ApiError>` with structured `ErrorCode`s and actionable `hint` strings:

- **Reads:** `GetNode`, `Query` (bounded scan + keyset pagination + `count_only`), `AvailableActions` (introspects valid transitions + unmet guards/fields/obligations), `History`, `Brief` (token-budgeted orientation packet for agents), `WhoAmI`, `ServerHello`, `Discover` (auto-generated OpenRPC 1.3 via `schemars`).
- **Writes:** `ApplyTx` (atomic `ChangeSet` up to 1,000 ops with `Precondition`s and `IdempotencyKey`), `ApplyTemplate` (atomic template expansion), `Lease` (`Claim`, `ClaimNext`, `Heartbeat`, `Release`).
- **Ontology Rails & Admin:** `RailPlan`, `RailApply` (requires `HumanPresenceProof` / interactive confirmation), `HistoryRedact`, `SpaceCreate` / `SpaceList`.

### Transports

1. **Stateless HTTP JSON-RPC (`POST /v1/rpc`) + SSE Event Tailing (`GET /v1/events?space=...&after_rev=...`):** Production API for agents, services, and remote CLIs.
2. **Ontology-Reflective MCP (`POST /mcp` & `plug mcp --stdio`):**
   - Tool schemas dynamically embed the active Space's node types, `fields_schema`, edge types, templates, states, and actions.
   - Emits `notifications/tools/list_changed` whenever `rail.apply` bumps `ontology_rev`.
   - `rail_apply` is deliberately excluded from agent MCP execution tools to preserve human ratification.
3. **Git-Worktree Local Auto-Daemon (`.sock`):**
   - Resolves the shared workspace via `--server`/`PLUG_SERVER` → `.plug/config.yaml` → `git rev-parse --git-common-dir` so parallel `git worktree` checkouts share one Space.
   - In local SQLite mode without a remote server, the first CLI/MCP invocation auto-spawns a lightweight background `plug daemon` on `~/.plug/run/<ws_hash>.sock` (auto-exiting on idle) so 20+ local agents share one Commit Sequencer with <0.5 ms latency and zero SQLite lock contention.
4. **Optional Web Edge (`--features web`):**
   - Browser-only `/v1/ws` pushing authz-filtered `Delta`s (with `policy_barrier` on policy/principal changes), optional `loro` CRDT rich-text co-editing reconciled with plain-text agent patches, ephemeral presence, and sandboxed `_surface` UI bundles. Not compiled into headless agent/CLI builds by default.

---

## 9. Unopinionated Proof: Two Ontologies on One Server

Both domains below run side-by-side as separate Spaces on the exact same `plug` binary with zero domain code in the kernel:

| Concept | Space A: `buildbetter-eng` (Software Factory) | Space B: `alice-wedding` (Event Planning) |
|---|---|---|
| **Scope types (`category: scope`)** | `program`, `workstream`, `environment` | `wedding` (`event_date`, `total_budget_cents`) |
| **Principal types (`category: principal`)** | `human`, `agent`, `ci_verifier`, `service` (with `sponsored_by`, `member_of`) | `couple`, `planner`, `vendor` |
| **Entity types (`category: entity`)** | `work_item` (`work_lease: true`), `finding`, `change`, `gate`, `operation`, `release`, `resource_lock` | `vendor_contract` (`work_lease: false`), `guest` |
| **Edge types** | `blocks` (acyclic), `depends_on`, `tracks`, `targets`, `gated_by`, `locks` | `depends_on` (acyclic), `assigned_to` |
| **Guards & Mutators** | `open_incoming_edges('blocks') == 0`, required `commit` attachment before `done` | `before_commit` computes `remaining_cents`; guard enforces `quoted_cents <= scope.fields.total_budget_cents` |
| **Obligations** | `deploy_review`: 2 approvals, `distinct_sponsors: true`, `require_human_presence: true`, `exclude_creator: true` | `contract_signoff`: 2 approvals (`couple` + `vendor`), `veto_on_any_reject: true` |
| **Templates** | `release_train` (creates `release` + `gate`s + `operation` + `gated_by` edges atomically) | `vendor_onboarding` (creates `vendor_contract` + links `assigned_to` vendor atomically) |

---

## 10. Milestone Implementation Playbook (`M0`–`M5`)

| Milestone | Scope | Exit Gate |
|---|---|---|
| **M0: Model, Plugin API & Rules** | `plug-model`, `plug-plugin-api`, `plug-rules` | `cargo test` passes: `proptest` JSON round-trips, `NodeCategory` (`entity`/`scope`/`principal`) validation, BuildBetter & Wedding ontologies compile, CEL guards/mutator DAG/authz pass, `TemplateDef` expands deterministically into atomic `ChangeSet`s. |
| **M1: Postgres & SQLite Storage Drivers** | `plug-store-sqlite`, `plug-store-postgres`, `InMemory` | Generic `StorageConformance` suite passes identically across `InMemory`, `SQLite` (WAL), and `PostgreSQL` (Docker PG17): G1–G5 invariants, multi-space isolation, `OverlayReader` prefix/index merges, atomic rollback, `blobs`, and stale-writer fencing (`ErrorCode::Fenced`). |
| **M2: Multi-Space Engine, Rails & Obligations** | `plug-engine` | 50 concurrent `ClaimNext` workers produce 50 distinct leases with 0 `WriteConflict`s; `ApplyTemplate` is all-or-nothing; `rail.plan` leaves live DB untouched and rejects admin lockout (`LockoutRefused`); `rail.apply` enforces single-use nonces; sponsor-deduplicated obligation quorums pass under deterministic `SimClock`. |
| **M3: 3-Tier Plugin Runtime** | `plug-plugins` | Built-in OIDC/JWT + API keys + WebAuthn + CEL authz; Tier 2 HTTP & stdio/Unix-socket plugins (authn, authz, admission with CAS retry, `after_commit` with HMAC + SSRF redirect block + DLQ); Tier 3 `wasmtime` WASM Component plugin with fuel/memory limit enforcement. |
| **M4: HTTP/OpenRPC, MCP, CLI & Worktree Daemon** | `plug-net`, `plug-cli` | OpenRPC `rpc.discover` snapshot tests; ontology-reflective MCP emits `tools/list_changed` on `rail.apply`; anonymous loopback enforcement; 20 parallel CLI processes across `git worktree`s auto-spawn 1 `.sock` daemon with 0 lock errors. |
| **M5: Optional Web Edge & Go Plug Migration** | `plug-net` (`--features web`), migration tool | `/v1/ws` deltas + `PolicyBarrier` + optional `loro` CRDT reconciliation; dry-run & live importer that reads existing Go Plug PG17 scopes/items/edges into a v2 Space with parity verification before any cutover. |
