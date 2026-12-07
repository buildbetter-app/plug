# Plug v2 — Rust Architecture Specification

> **Status:** Draft Specification (`v2/rust-architecture`)  
> **Scope:** Clean-room Rust rewrite of Plug on branch `v2/rust-architecture`. The existing Go production server (`:7788`, `:7790`, `plug-ledger-pg17`) continues running undisturbed. Milestones and implementation are intentionally held off until this architecture specification is locked in.

---

## 1. Vision & Core Pillars

Plug v2 is a **typed, schema-enforced, ACID operational graph kernel** (`plug-kernel`) paired with a **composable standard plugin library** (`plug-std`). Instead of building a custom analytical graph database storage engine or hardcoding domain workflows into the core, Plug delegates ACID storage to **PostgreSQL and SQLite** and enforces runtime rails—schemas, structural edge invariants, authorization, and plugin rules—inside the server's write path.

Five non-negotiable pillars define the architecture:

1. **Ultra-Low-Heuristic Graph Kernel (`plug-kernel`):** Bare `Node` + `Edge` primitives with **zero hardcoded domain concepts**—no baked-in state machines, work leases, obligations, attachments, UI surfaces, CRDTs, edge names, or even fixed principal/scope categories in the kernel.
2. **Flat Trait Composition & `GraphPlugin` Extensibility:** Node types are built by composing flat, collision-checked **Traits** (never class inheritance). `GraphPlugin`s define reusable traits, preset ontology fragments, custom commands (lowered to atomic `ChangeSet`s), in-transaction validators/mutators, and action introspection.
3. **Five Clean Plugin Surfaces:** **Storage**, **Authentication**, **Authorization**, **Graph**, and **Hooks** sit behind narrow traits across three integration tiers (Native Rust, Out-of-process HTTP/stdio/Unix socket, and Sandboxed WASM via `wasmtime`) so teams can integrate custom plugins quickly.
4. **Multi-Ontology Hosting:** A single deployment hosts hard-isolated **Spaces** in `plug-kernel` (with `Endpoint::External` for safe external or cross-Space links), plus monotonic **Scope Overlays** inside a Space via `std.scopes`.
5. **Sensible Defaults Out of the Box (`plug-std`):** The default `plug` binary compiles in `plug-std`—opt-in, swappable `GraphPlugin`s for `std.scopes` (projects-as-nodes), `std.principals`, `std.state_machine`, `std.templates`, `std.artifacts`, `std.threads`, `std.work_lease`, `std.obligations`, `std.cel`, `std.authentication.*`, and optional `std.surfaces` / `std.crdt`.

---

## 2. Three-Layer System Architecture

```text
  Agents / CLI / Git Worktrees (Stateless)         Web Browsers (Optional `--features web`)
  POST /v1/rpc | POST /mcp | stdio | .sock         /v1/ws (Delta, Optional CRDT / Surfaces)
                      │                                              │
                      ▼                                              ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                `plug` (Rust Workspace)                                 │
│                                                                                        │
│  Layer 3: plug-net & Domain Packs                                                      │
│  • Axum HTTP JSON-RPC + OpenRPC 1.3, Ontology/Plugin-Reflective MCP, clap CLI          │
│  • Git-worktree local auto-daemon (.sock), optional `--features web`                   │
│  • Domain packs (e.g. software-factory, crm, wedding) = ontology JSON + plugin config  │
│                                              │                                         │
│                                  1 unified Command enum                                │
│                                              ▼                                         │
│  Layer 2: plug-std (Compiled-In, Opt-In & Swappable Default Plugins)                   │
│  • std.scopes        std.principals     std.state_machine   std.templates              │
│  • std.artifacts     std.threads        std.work_lease      std.obligations            │
│  • std.cel           std.authentication.*                   std.surfaces / std.crdt    │
│                                              │                                         │
│                       5 Stable Plugin Surfaces (plug-plugin-api)                       │
│  ┌───────────────┬──────────────────┬──────────────────┬──────────────┬─────────────┐  │
│  │ StorageDriver │ Authentication   │ Authorization    │ GraphPlugin  │ HookPlugin  │  │
│  │               │ Plugin           │ Plugin           │              │             │  │
│  └───────┬───────┴────────┬─────────┴────────┬─────────┴──────┬───────┴──────┬──────┘  │
│          │                └──────────────────┼────────────────┴──────────────┘         │
│          │                  Tier 1: Native Rust | Tier 2: HTTP/stdio/sock | Tier 3: WASM│
│          ▼                                   ▼                                         │
│  Layer 1: plug-kernel (Embeddable Typed, Schema-Enforced, ACID Graph Primitive)        │
│  • Multi-Space router + single-writer Commit Sequencer (G1–G5)                         │
│  • Bare Node & Edge + 6 primitive ops (Create/Patch/Delete Node, Link/Patch/Unlink)    │
│  • Flat Trait Composer + JSON Schema Draft 2020-12 + structural edge invariants        │
│  • Generic composite/unique node_indexes + transactional plugin_state (KV/TTL) + blobs │
│  • Safe schema evolution: rail.plan (lock-free OverlayReader) & atomic rail.apply       │
│                                              │                                         │
│                                              ▼                                         │
│  Layer 0: Storage Drivers (Ship First)                                                 │
│  ┌─────────────────────────┬─────────────────────────┬──────────────────────────────┐  │
│  │       PostgreSQL        │         SQLite          │      InMemory (tests)        │  │
│  └─────────────────────────┴─────────────────────────┴──────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### Planned Cargo Workspace Layout (Embeddable Core)

`plug-kernel` plus a storage driver (`plug-store-sqlite` or `plug-store-postgres`) can be embedded directly as a standalone typed, ACID graph library with zero HTTP/MCP dependencies:

```text
plug/
├── Cargo.toml                  # Workspace root
├── .cargo/config.toml          # Optional fast dev DX: cranelift codegen + lld/mold linker
├── crates/
│   ├── plug-model/             # Zero-I/O types: Node, Edge, TraitDef, OntologyDocument, Command, ApiError
│   ├── plug-plugin-api/        # 5 extension traits & wire contracts (Storage, Authentication, Authorization, Graph, Hook)
│   ├── plug-store-sqlite/      # SQLite StorageDriver (WAL, local single-file & auto-daemon)
│   ├── plug-store-postgres/    # PostgreSQL StorageDriver (production multi-client, MVCC + advisory fencing)
│   ├── plug-kernel/            # Multi-Space Commit Sequencer, Trait composer, schema/edge enforcement, rail.plan/apply
│   ├── plug-std/               # Compiled-in standard Graph/Authentication/Authorization plugins (all opt-in/swappable)
│   ├── plug-plugins/           # Tier 2 HTTP/stdio/sock JSON-RPC loaders & Tier 3 wasmtime WASM host
│   ├── plug-net/               # Axum HTTP/OpenRPC, MCP reflection, local .sock daemon, optional `--features web`
│   └── plug-cli/               # Single `plug` binary (server, daemon, mcp, CLI)
└── tests/                      # StorageConformance suite, simulation tests, E2E scenarios
```

**Compiler & Runtime DX:**
- **Dev builds:** Opt-in `.cargo/config.toml` supporting `rustc_codegen_cranelift` + `lld`/`mold` for fast incremental rebuilds.
- **Release builds:** Standard stable Rust + LLVM optimizations.
- **Tier 3 WASM sandboxing:** `wasmtime` (Cranelift JIT) with strict CPU fuel limits, memory caps, and zero ambient I/O.

---

## 3. Layer 1 — The Irreducible Graph Kernel (`plug-model` & `plug-kernel`)

Everything in the graph is represented with **two bare primitives** (`Node` and `Edge`). The kernel carries **zero** hardcoded domain fields (`state`, `slug`, `name`, `scope`, `attachments`, `work_lease`, `_obligation`, `_surface`).

### 3.1 `Node`, `Edge`, and `Endpoint`

```rust
pub struct SpaceId(pub CompactString);    // ^[a-z0-9][a-z0-9_-]{1,62}$
pub struct NodeId(pub Ulid);              // Immutable 16-byte ULID
pub struct Revision(pub u64);             // 0 = empty space; monotonic +1 per Commit
pub struct Digest(pub [u8; 32]);          // BLAKE3-256
pub struct ActorId(pub CompactString);    // Opaque canonical audit ID from AuthenticationPlugin

pub struct Node {
    pub id: NodeId,
    pub space_id: SpaceId,
    pub node_type: TypeKey,
    pub fields: serde_json::Map<String, serde_json::Value>, // Validated by composed JSON Schemas
    pub rev: Revision,                    // Last revision that mutated this node
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub created_by: ActorId,
}

pub enum Endpoint {
    Local(NodeId),                        // Node inside the SAME Space (full referential integrity)
    External(CompactString),              // Opaque external URI / cross-Space ref (never touches other Spaces)
}

pub struct Edge {
    pub space_id: SpaceId,
    pub from: NodeId,
    pub kind: EdgeKindKey,
    pub to: Endpoint,                     // Composite PK: (space_id, from, kind, to_kind, to_id)
    pub props: serde_json::Map<String, serde_json::Value>,
    pub rev: Revision,
    pub created_at_ms: i64,
}
```

Using `(space_id, from, kind, to_kind, to_id)` as the natural composite primary key for edges eliminates synthetic edge IDs, enforces pair uniqueness automatically, prevents collisions between `Local` and `External` spellings, and makes `unlink` O(1).

### 3.2 Flat Trait Composition & Structural Edge Invariants

Instead of monolithic type structs with hardcoded flags or class inheritance, `NodeTypeDef` uses **flat Trait composition** (similar to Rust traits / ECS components):

```rust
pub struct TraitDef {
    pub key: TraitKey,                    // e.g. "std.stateful", "std.scope", "std.blob_backed"
    pub owner_plugin: Option<PluginId>,   // None for pure declarative schema traits
    pub config_schema: serde_json::Value, // JSON Schema for per-use `TraitUse.config`
    pub fields_schema: serde_json::Value, // JSON Schema fragment contributed to composed nodes
    pub owned_fields: Vec<CompactString>, // Field keys exclusively written/validated by this trait (disjoint)
    pub indexes: Vec<IndexDef>,           // Secondary / unique indexes contributed automatically
}

pub struct TraitUse {
    pub trait_key: TraitKey,
    #[serde(default)]
    pub config: serde_json::Value,
}

pub struct NodeTypeDef {
    pub display_name: String,
    #[serde(default)]
    pub compose: Vec<TraitUse>,           // Flat composition; field/ownership collisions rejected at compile time
    #[serde(default)]
    pub fields_schema: serde_json::Value, // Type-specific JSON Schema Draft 2020-12
    #[serde(default)]
    pub indexes: Vec<IndexDef>,           // Declared secondary or unique indexes
}

pub struct IndexDef {
    pub name: CompactString,
    /// Ordered key paths: `fields.<json_path>` and/or system metadata
    /// (`$created_at_ms`, `$updated_at_ms`, `$created_by`, `$node_type`).
    pub keys: Vec<CompactString>,
    #[serde(default)]
    pub unique: bool,                     // Enforced atomically within space_id
    #[serde(default = "default_true")]
    pub sparse: bool,                     // When true (default), nodes missing any indexed key are omitted
}

pub struct EdgeTypeDef {
    #[serde(default)]
    pub from_types: Vec<TypeKey>,         // Allowed source node types
    #[serde(default)]
    pub from_traits: Vec<TraitKey>,       // Allowed source traits (any node composing the trait)
    #[serde(default)]
    pub to_types: Vec<TypeKey>,           // Allowed local target node types
    #[serde(default)]
    pub to_traits: Vec<TraitKey>,         // Allowed local target traits
    #[serde(default)]
    pub allow_external: bool,             // Permits Endpoint::External
    pub external_pattern: Option<String>, // Optional regex validating External URI format
    #[serde(default)]
    pub acyclic: bool,                    // Enforced by kernel on LinkEdge (bounded traversal)
    pub max_out: Option<u32>,
    pub max_in: Option<u32>,
    pub on_delete_from: OnDeletePolicy,   // Restrict | Detach | Cascade when `from` node is deleted (default Detach)
    pub on_delete_to: OnDeletePolicy,     // Restrict | Detach | Cascade when `to` node is deleted (default Detach)
    #[serde(default)]
    pub props_schema: serde_json::Value,  // JSON Schema Draft 2020-12 for edge.props
}
```

**Key properties of Trait Composition:**
- **Zero inheritance diamonds:** Composition is flat. At ontology compile time (`rail.plan`), the kernel merges `fields_schema` fragments conjunctively (`allOf`), verifies `owned_fields` are disjoint, and calls every referenced `GraphPlugin::validate_ontology`.
- **Edges target traits or concrete types:** An edge like `attached_to` (`to_traits: ["std.attachable"]`) or `discusses` (`to_traits: ["std.commentable"]`) works automatically with any future node type that composes that trait.
- **Indexed metadata for fast chronological queries:** Allowing `$created_at_ms` / `$created_by` inside composite `IndexDef`s lets plugins get O(log N + K) chronological pagination (e.g. `["fields.thread_id", "$created_at_ms"]`) with zero custom SQL.
- **Bounded directional cascading deletes:** `on_delete_from` and `on_delete_to` (`Restrict | Detach | Cascade`, default `Detach`) distinguish deleting the source vs. target node—for example, deleting a `thread` (`to`) cascades to its `comment`s (`from`), while deleting a `comment` (`from`) only detaches the edge. Cascades are bounded by `max_cascade_depth = 16` and the `1,000`-op `ChangeSet` cap, abort cleanly if any cascaded node hits a `Restrict` edge, and run `AuthorizationPlugin` on every cascaded target.

### 3.3 Six Primitive Graph Operations (`ChangeSet`)

Every write—whether direct `ApplyTx` or lowered from a `GraphPlugin` command—commits through **one atomic `ChangeSet`** (capped at 1,000 ops) with optional CAS `Precondition`s and `IdempotencyKey`:

```rust
pub enum Op {
    CreateNode { temp_key: Option<CompactString>, node_type: TypeKey, fields: JsonMap },
    PatchNode  { target: NodeRef, fields: JsonMap }, // Top-level key replacement; JSON null removes a field
    DeleteNode { target: NodeRef },
    LinkEdge   { from: NodeRef, kind: EdgeKindKey, to: EndpointInput, props: JsonMap }, // Strict: fails if edge exists
    PatchEdge  { from: NodeRef, kind: EdgeKindKey, to: EndpointInput, props: JsonMap }, // Updates edge.props, preserves created_at_ms
    UnlinkEdge { from: NodeRef, kind: EdgeKindKey, to: EndpointInput },
}
```

- **`node_type` is immutable via `ApplyTx`** (only changeable through an explicit `rail.apply` migration).
- **`PatchNode` uses top-level key replacement** (JSON `null` deletes the key), keeping `changed_fields` exact for field-level `AuthorizationPlugin` checks and avoiding surprise partial object merges.
- **`LinkEdge` is strict** (`EdgeAlreadyExists` on duplicate `(space_id, from, kind, to)`); updating edge properties uses **`PatchEdge`** so `created_at_ms` is preserved and authorization/audit diffs stay crisp.

### 3.4 Safe Ontology Evolution (`rail.plan` & `rail.apply`)

- **`rail.plan` (non-blocking dry run):** Wraps any `StorageDriver`'s point-in-time `StorageReader` snapshot in an in-memory `OverlayReader` (holding staged overwrites and tombstones in `BTreeMap`s). It compiles the candidate `OntologyDocument`, runs `GraphPlugin::validate_ontology` on all enabled plugins, simulates migrations/re-validations on affected nodes and edges, and runs a **non-lockout proof** (verifying via `AuthorizationPlugin` that the calling `ActorContext` retains `rail_plan` and `rail_apply` under the candidate ontology)—without writing a single row or blocking live traffic.
- **`rail.apply` (atomic cutover without write starvation):** Checks `expected_ontology_rev == current_ontology_rev` (rather than requiring strict `head_rev` equality on busy Spaces) plus `plan_digest`, re-validates only the delta nodes/edges modified in `(plan_rev, head_rev]` (capped at `1,000` delta records; returns `PlanStale` if exceeded or invalidated), checks `AuthorizationPlugin` + `GraphPlugin::before_rail_apply`, and commits the new `OntologyDocument` + `ontology_rev` atomically inside one `CommitBatch`. Synchronous inline migrations/index backfills are capped at `10,000` affected nodes (`MigrationTooLarge` if exceeded).

### 3.5 Kernel Invariants & Edge-Case Contracts

Nine kernel contracts lock down security, cross-DB parity, and operational resilience:

1. **`owned_fields` Protection & 2-Phase `before_commit` Pipeline:** Any field declared in `TraitDef.owned_fields` is rejected on direct `ApplyTx` (`ErrorCode::OwnedFieldProtected`) unless the trait explicitly sets `allow_direct_write: true`. Inside the Commit Sequencer, writes execute in a deterministic 4-step pipeline: **(a) Phase 1 Mutate** (owning plugins write only their disjoint `owned_fields` in declared order) -> **(b) Schema & Structural Check** (JSON Schema Draft 2020-12, `acyclic`, `max_out`/`max_in`, directional `on_delete_from`/`on_delete_to`) -> **(c) Phase 2 Validate** (plugins verify final `(old_node, new_node)` diffs) -> **(d) In-Tx Authorization Re-check** (Tier 1/Tier 3 `AuthorizationPlugin` across all affected & cascaded records).
2. **Directional `on_delete` (`on_delete_from` / `on_delete_to`):** Separate delete policies for source and target endpoints; any `Restrict` hit anywhere in a cascade rolls back the entire transaction.
3. **Per-Space Blob Isolation & Orphan GC:** Blobs are scoped by `(space_id, digest)` so no Space can read or probe another Space's blobs. `PutBlob` writes unpinned blobs with a 24-hour staging window; committing a reference (or explicit pin op) marks the blob pinned so background GC only reclaims abandoned uploads.
4. **Plugin-Private `plugin_state`:** Every `plugin_state` read/write is strictly namespaced by `(space_id, plugin_id)` so plugins cannot read each other's secrets (API key hashes, credential bindings, presence nonces). `plugin_state` writes are **never** emitted into public `revisions` diffs or SSE/WebSocket streams.
5. **Order-Preserving Binary Index Tuples:** `node_indexes.key_tuple` uses a canonical order-preserving binary encoding (`BYTEA` in Postgres, `BLOB` in SQLite: type-tagged `null < bool < sign-flipped numeric < null-escaped UTF-8`) so numeric, negative, and timestamp indexes sort identically across Postgres, SQLite, and `InMemory`. Indexes are `sparse: true` by default and reject non-scalar (object/array) key values.
6. **Strict `Op` Semantics:** Immutable `node_type`, top-level `PatchNode` replacement (`null` deletes), strict `LinkEdge` + dedicated `PatchEdge`.
7. **Non-Starving `rail.apply` & Backfill Caps:** `expected_ontology_rev` + `(plan_rev, head_rev]` delta re-validation (max `1,000` delta records) and `10,000`-node inline backfill cap.
8. **Atomic Space Bootstrap & Monotonic `Clock`:** `SpaceCreate` (gated by server-level `space_admin` authorization) accepts an optional `bootstrap: Option<BootstrapBatch>` committed atomically at `rev = 1` as `ActorId::system("bootstrap")` (solves default-deny chicken-and-egg setup). All timestamps come from an injectable `Clock` trait (`SystemClock` in prod, `SimClock` in tests) clamped monotonically per Space: `commit_ts = max(clock.now_ms(), space.last_commit_ts_ms)`.
9. **Hard Resource Ceilings & `HistoryRedact` Tombstones:** `max_changeset_ops = 1_000`, `max_node_bytes = 256 KiB`, `max_acyclic_visit = 10_000` (`ClosureTooLarge`), `max_cascade_depth = 16`, and `max_query_scan_rows = 2_000` (if authorization post-filtering hits the scan ceiling before `limit`, `Query` yields matches found so far plus an opaque `next_cursor`). `HistoryRedact` replaces the targeted revision payload with a tombstone (`redacted: true`), keeping G1 gapless revision numbers intact while `as_of` reads over redacted history return `ErrorCode::HistoryGone`.

---

## 4. Multi-Ontology Hosting

### Level 1 — Spaces (Kernel-Enforced Hard Multi-Tenant Isolation)

- Each **Space** (`space_id`) has its own:
  - Independent `OntologyDocument` (`format: "plug.ontology/2"`) and `ontology_rev`,
  - Gapless revision stream (`rev = 0, 1, 2, ...`) and `incarnation`,
  - Isolated `nodes`, `edges`, `node_indexes`, `plugin_state`, and plugin bindings (while sharing the server's `StorageDriver` and optional default `AuthenticationPlugin`s).
- **Zero accidental cross-ontology leakage:** Every storage query, index scan, and edge traversal is partitioned by `space_id`. Unrelated domains (e.g. `buildbetter-eng` and `alice-wedding`) run side-by-side in one Postgres database or SQLite data directory with complete isolation.
- **Explicit external & cross-Space links (`Endpoint::External`):**
  - When an `EdgeTypeDef` sets `allow_external: true` (with optional `external_pattern`), edges may target opaque strings such as `https://github.com/org/repo/pull/514` or `plug://<other_space>/<node_id>`.
  - `Endpoint::External` **never** queries another Space, creates cross-tenant foreign keys, leaks target existence, or requires distributed commits. Clients authorized in both Spaces resolve `plug://` URIs at the application layer.

### Level 2 — Scope Overlays (Delivered by `std.scopes`)

Inside a single Space, teams that share nodes/edges can specialize subsets of the graph via **`std.scopes`** without complicating `plug-kernel`:
- Any node composing `std.scope` with `allow_overlay: true` may attach an `OntologyOverlay` via `rail.apply`.
- **Strict monotonicity invariant:** Overlays may only **add** traits, `allOf` schema narrowings, templates, scoped hooks, or **`Deny` (`Forbid`) authorization rules** to nodes within that scope subtree.
- **Security boundary:** An overlay can **never** weaken Space-level schemas, shadow existing trait/type names, or grant `Allow` (`Permit`) authorization rules that bypass Space-level policies. Moving a node between scopes re-validates the node against the destination scope's effective composed schema.

---

## 5. The Five Plugin Surfaces & Three Integration Tiers (`plug-plugin-api`)

### 5.1 Plugin Surfaces

| Surface | Kernel Trait | Responsibility |
|---|---|---|
| **1. Storage** | `StorageDriver` | Durable snapshots, atomic multi-record `CommitBatch` (nodes, edges, indexes, `plugin_state`, revisions, idempotency), content-addressed `blobs`, writer epoch fencing. |
| **2. Authentication** | `AuthenticationPlugin` | Verifies credentials on incoming requests and resolves an opaque `ActorContext` + `TokenCaveats`. |
| **3. Authorization** | `AuthorizationPlugin` | Decides `Allow` / `Deny(reason)` / `Abstain` for every read, write op, custom command, and rail action under default-deny semantics. |
| **4. Graph** | `GraphPlugin` | Extends the graph model itself: contributes `TraitDef`s, preset ontology fragments, custom commands lowered to `ChangeSet`, in-tx `before_commit` validators/mutators, and `introspect_actions`. |
| **5. Hooks** | `HookPlugin` | Lifecycle reactions: `admission` (pre-tx external checks/patches with CAS preconditions) and `after_commit` (durable async event delivery with checkpoints & DLQ). |

### 5.2 `GraphPlugin` Trait Boundary

```rust
#[async_trait]
pub trait GraphPlugin: Send + Sync {
    /// Static manifest: traits, default ontology fragments (types/edges/templates), and custom commands.
    fn manifest(&self) -> GraphPluginManifest;

    /// Validates trait configs and composed node types during `rail.plan` / ontology compilation.
    fn validate_ontology(&self, ctx: &OntologyCompileCtx) -> Result<(), OntologyError>;

    /// Runs inside the Commit Sequencer on affected nodes/edges before storage commit.
    /// Sees `(old_node, new_node)` diffs, may compute `owned_fields`, enforce invariants,
    /// and read/write transactional `plugin_state` (KV + TTL).
    fn before_commit(&self, ctx: &mut CommitCtx) -> Result<(), ApiError>;

    /// Optional gate executed atomically during `rail.apply` (e.g. human-presence verification).
    fn before_rail_apply(&self, _ctx: &mut RailApplyCtx) -> Result<(), ApiError> { Ok(()) }

    /// Lowers a plugin-defined custom command (e.g. `transition`, `lease.claim`, `template.apply`)
    /// into primitive `ChangeSet` ops + optional transactional `plugin_state` ops.
    async fn handle_command(&self, ctx: &CommandCtx, cmd: PluginCommand) -> Result<PluginCommandPlan, ApiError>;

    /// Exposes valid actions & unmet preconditions for `AvailableActions` and MCP reflection.
    fn introspect_actions(&self, ctx: &IntrospectCtx) -> Vec<ActionAvailability>;
}
```

### 5.3 Three Integration Tiers (Optimized for Fast Onboarding)

| Tier | Execution Model | Best For | Lock-Safety Rule |
|---|---|---|---|
| **Tier 1: Native Rust Crate** | Compiled in (zero serialization overhead). | `StorageDriver` (Postgres, SQLite), `plug-std` defaults, high-throughput plugins. | May run synchronously inside Commit Sequencer (`before_commit`, in-tx `AuthorizationPlugin`). |
| **Tier 2: Out-of-Process (HTTP, Stdio, or Unix Socket)** | Tiny JSON-RPC 2.0 service (`plug.plugin/1`) in **any language** (~30 lines of TS/Python/Go). HTTPS calls are HMAC-signed + SSRF-guarded. | Fastest onboarding for custom `Authentication`, external `Authorization` (OPA, Cedar, SpiceDB, OpenFGA), `admission` checks, custom `handle_command`, and `after_commit` sinks. | **Never runs under a DB write lock.** Evaluates against a lock-free snapshot and attaches `Precondition`s (`ontology_rev` + node `rev`s) for automatic CAS retry. |
| **Tier 3: Sandboxed WASM Component (`wasmtime`)** | `.wasm` module matching `plug-plugin.wit`, Cranelift-JIT compiled with strict CPU fuel & memory caps and zero ambient I/O. | Portable, sub-millisecond in-process custom `GraphPlugin::before_commit` mutators/validators or custom `AuthorizationPlugin`s distributed as single artifacts. | Bounded fuel/memory; safe inside Commit Sequencer. |

### 5.4 Example Configuration (`plug.toml`)

```toml
[storage]
driver = "postgres"                 # "postgres" | "sqlite" | "memory"
url = "${PLUG_DATABASE_URL}"

[[plugins.authentication]]
id = "corp-oidc"
kind = "builtin.oidc"
issuer = "https://accounts.example.com"
audience = "plug-prod"

[[plugins.authentication]]
id = "api-keys"
kind = "builtin.api_key"

[[plugins.authentication]]
id = "custom-sso"
kind = "http"                       # Tier 2: any language over HTTP or stdio/unix socket
endpoint = "https://auth-bridge.internal/plug/authentication"
timeout_ms = 1000

[plugins.authorization]
mode = "chain"                      # Default-deny; any Deny wins
providers = [
  { id = "cel", kind = "std.cel" },
  { id = "opa", kind = "http", endpoint = "http://127.0.0.1:8181/v1/data/plug/allow", fail_mode = "closed" }
]

[[plugins.graph]]
id = "std"
kind = "bundle"
enable = ["std.scopes", "std.principals", "std.state_machine", "std.templates", "std.artifacts", "std.threads"]

[[plugins.graph]]
id = "custom-slug-normalizer"
kind = "wasm"                       # Tier 3: Cranelift-compiled wasmtime sandbox
path = "./plugins/slug_normalizer.wasm"
fuel_limit = 1_000_000

[[plugins.hooks.after_commit]]
id = "slack-notifier"
kind = "stdio"                      # Tier 2: local sidecar
command = ["node", "./plugins/slack-sink.mjs"]
```

---

## 6. Authentication & Authorization

### 6.1 Authentication (`AuthenticationPlugin`)

The kernel makes **zero assumptions** about how callers are modeled—an actor may be an external OIDC subject, a scoped API key, a local loopback user, or a graph node resolved by `std.principals`.

```rust
pub struct AuthenticationRequest {
    pub space_id: SpaceId,
    pub transport: TransportKind,            // Http | Mcp | UnixSocket | Stdio | Embedded
    pub bearer_token: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub client_cert_subject: Option<String>,
    pub remote_addr: Option<String>,
}

pub enum AuthenticationOutcome {
    Abstain,                                 // Credential scheme not handled -> try next plugin
    Authenticated(ActorContext),             // Verified -> stop chain and proceed
    Rejected(AuthenticationError),           // Invalid/expired credential -> fail closed immediately
}

pub struct ActorContext {
    pub id: ActorId,                         // Canonical audit ID (e.g. "node:01J...", "oidc:iss|sub", "apikey:k_...")
    pub authentication_plugin: CompactString,
    pub caveats: TokenCaveats,               // Hard narrowing ceiling enforced before Authorization
    pub claims: serde_json::Map<String, serde_json::Value>,
}

pub struct TokenCaveats {
    pub allowed_spaces: Option<Vec<SpaceId>>,
    pub allowed_actions: Option<Vec<ActionKey>>,
    pub allowed_targets: Option<Vec<NodeId>>,
    pub expires_at_ms: Option<i64>,
}
```

**Authentication invariants:**
1. **Fail-closed chain:** Configured `AuthenticationPlugin`s run in order. First `Authenticated` wins; first `Rejected` aborts immediately (never falls through on an invalid token); if all plugins return `Abstain`, the kernel rejects with `ErrorCode::Unauthenticated` (unless `builtin.anonymous_loopback` is explicitly enabled for local Unix `.sock` / `127.0.0.1` development).
2. **Space binding & expiry:** Before invoking `AuthorizationPlugin` or storage, the kernel rejects expired `caveats.expires_at_ms` (`TokenExpired`) and rejects any request whose `space_id` is excluded by `caveats.allowed_spaces` (`Forbidden`), preventing cross-Space credential replay.
3. **Graph-backed Principals (`std.principals` in `plug-std`):**
   - Optional plugin that wraps base `AuthenticationPlugin`s to map verified external credentials to graph `NodeId`s.
   - Stores credential-to-`NodeId` bindings and single-use human-presence nonces in **transactional `plugin_state`**—never in user-editable `node.fields` (preventing account takeover via `PatchNode`).
   - Reads the mapped node via `StorageReader`, verifies it composes `std.principal` with `authenticatable == true` and satisfies `active_when`, sets `actor.id = "node:<ulid>"`, and populates `actor.claims` (`principal_node_id`, `principal_type`, optional `human_presence_verified`).
   - Deactivating a principal node blocks subsequent requests immediately and emits a `policy_barrier` event.

### 6.2 Authorization (`AuthorizationPlugin`)

```rust
pub struct AuthorizationRequest<'a> {
    pub space_id: &'a SpaceId,
    pub actor: &'a ActorContext,
    pub action: AuthorizationAction,
    pub resource: AuthorizationResource<'a>,
    pub reader: &'a dyn StorageReader,       // Bounded point-in-time snapshot for graph-aware policies
}

pub enum AuthorizationDecision {
    Allow,
    Deny { reason: String, policy_id: Option<CompactString> },
    Abstain,
}

#[async_trait]
pub trait AuthorizationPlugin: Send + Sync {
    async fn authorize(&self, req: &AuthorizationRequest<'_>) -> Result<AuthorizationDecision, AuthorizationError>;

    /// Optional index predicate pushdown for fast authorized `Query` scans.
    fn query_filter_pushdown(&self, _actor: &ActorContext) -> Option<QueryPredicate> { None }
}
```

**Authorization invariants:**
1. **Default-deny & `Deny` overrides `Allow`:** In chain mode (e.g. `std.cel` + `std.scopes` overlay forbids + external OPA/Cedar/SpiceDB), any `Deny` immediately fails closed; if all plugins return `Abstain`, access is denied (`ErrorCode::Forbidden`). External Tier 2 plugin timeouts/errors default to `fail_mode: closed` (`AuthorizationUnavailable`).
2. **Caveats strictly narrow:** `TokenCaveats` are enforced *before* `AuthorizationPlugin`; a read-only token can never write regardless of broader actor policies.
3. **TOCTOU & Lock-Safety:**
   - **Tier 1 (Rust) & Tier 3 (WASM)** `AuthorizationPlugin`s re-check atomically inside the Commit Sequencer against the exact committing snapshot.
   - **Tier 2 (HTTP / stdio)** `AuthorizationPlugin`s run against a lock-free snapshot *outside* the Commit Sequencer and attach `Precondition`s (`ontology_rev` + touched node `rev`s); any concurrent mutation triggers `PreconditionFailed` for automatic CAS re-evaluation.
4. **No existence oracles on reads:** Point reads (`GetNode`) failing `read_node` return `NotFound` by default (configurable to `Forbidden` for debugging). `Query` combines optional `query_filter_pushdown` with bounded post-filtering and opaque keyset cursors.

### 6.3 Authorization Checkpoints

| Checkpoint | Evaluated On | Key Details |
|---|---|---|
| `read_node` / `read_edge` / `read_blob` | `GetNode`, `Query`, `History`, `AvailableActions`, `GetBlob` | Pushdown + bounded post-filtering; `NotFound` default avoids existence oracles. |
| `create_node` / `patch_node` / `delete_node` | Every node op in `ChangeSet` (including `on_delete: cascade` targets) | `patch_node` supplies `old_node`, `new_node`, and `changed_fields` for field-level ACLs. |
| `link_edge` / `unlink_edge` | Every edge mutation | Supplies `from_node`, `kind`, `to` (`Local` or `External`), and `props`. |
| `command:<plugin>.<cmd>` | Custom `GraphPlugin` commands (`transition`, `lease.claim`, `template.apply`, etc.) | Checked at command entry **and** on every lowered primitive `Op` in the resulting `ChangeSet`. |
| `rail_plan` / `rail_apply` / `space_admin` / `history_redact` | Ontology evolution & Space administration | `rail.plan` verifies the ratifying `ActorContext` retains `rail_plan` + `rail_apply` under the candidate ontology (`LockoutRefused` otherwise). |

**Supported paradigms (zero kernel priors):**
- **RBAC:** `actor.claims.roles` or graph edges (`has_edge(actor.claims.principal_node_id, 'has_role', ...)`).
- **ABAC + Field-level:** `action == 'patch_node' && actor.id == old_node.created_by && !changed_fields.contains('budget_cents')`.
- **ReBAC (Zanzibar-style):** bounded generic traversal (`reachable(actor_node, '<any_edge>', target, 8)`) in `std.cel`, or external SpiceDB / OpenFGA via Tier 2 HTTP.
- **Scoped Overlays (`std.scopes`):** contributes a chain `AuthorizationPlugin` enforcing subtree `Deny` rules monotonically.

---

## 7. Layer 2 — Standard Plugin Library (`plug-std`) & Worked Patterns

All modules below compile into the default `plug` binary as Tier 1 Rust plugins using the **exact same `plug-plugin-api` traits** available to third-party authors. Spaces enable only what they need:

| Plugin | What It Contributes | Kernel Primitives Used |
|---|---|---|
| **`std.scopes`** | `std.scope` / `std.scoped` traits (projects-as-nodes), parent acyclicity, composite scope indexes, Level 2 Scope Overlays. | Nodes, edges/indexes, `AuthorizationPlugin` chain. |
| **`std.principals`** | `std.principal` trait (`authenticatable`, `active_when`, `human_presence_capable`), credential binding & single-use presence nonces. | Nodes, `AuthenticationPlugin` decorator, transactional `plugin_state`. |
| **`std.state_machine`** | `std.stateful` trait (supports one or multiple named FSMs per node), guards, `transition` command, `AvailableActions` introspection. | `fields`, declared composite indexes, `GraphPlugin`. |
| **`std.templates`** | First-class parameterized subgraph blueprints (`TemplateDef`, `for_each`, `when`, CEL field/prop expressions) expanded atomically via `template.apply` into one `ChangeSet` (with `dry_run` preview). | `GraphPlugin::handle_command` -> atomic `ChangeSet`. |
| **`std.artifacts`** | `artifact` node type, `std.attachable` / `std.blob_backed` / `std.immutable` traits, `attached_to` edge, `artifact.attach` command. | Nodes, edges, `blobs` + `StorageReader::has_blob`, `(old_node, new_node)` diff. |
| **`std.threads`** | `thread` + `comment` node types, `std.commentable` trait, `discusses` / `in_thread` / `replies_to` edges, `thread.open` / `reply` / `resolve` commands. | Nodes, edges, `on_delete: cascade`, composite index `["fields.thread_id", "$created_at_ms"]`. |
| **`std.work_lease`** | `std.claimable` trait + `lease.claim` / `claim_next` / `heartbeat` / `release` commands. | Transactional `plugin_state` with TTL (zero domain SQL tables). |
| **`std.obligations`** | Generalized approval/quorum gates (`_obligation`, `_requires`, `_attests`, `attest` command) with generic `dedupe_root_edge: Option<EdgeKindKey>` (zero hardcoded edge names). | Nodes, edges, `GraphPlugin::before_commit`. |
| **`std.cel`** | Common Expression Language (non-Turing-complete, guaranteed termination) for transition guards, `before_commit` mutators, template expressions, generic bounded graph helpers (`has_edge`, `reachable`, `root_along`, `edge_count`), and default `AuthorizationPlugin`. | `StorageReader` snapshot. |
| **`std.authentication.*`** | `anonymous_loopback`, `api_key`, `oidc`, `webauthn_presence`. | `AuthenticationPlugin`, transactional `plugin_state`. |
| **`std.surfaces` / `std.crdt`** | Optional UI surface bundles and rich-text CRDT co-editing (excluded from headless builds). | Nodes, `blobs`, `--features web`. |

### 7.1 Worked Example — Artifacts (`std.artifacts`) & Comment Threads (`std.threads`)

Both ship purely as composed graph definitions + tiny `GraphPlugin` hooks:

```json
{
  "node_types": {
    "artifact": {
      "display_name": "Artifact",
      "compose": [
        { "trait": "std.blob_backed", "config": { "digest_field": "blob_digest", "optional": true } },
        { "trait": "std.immutable", "config": { "lock_fields": ["kind", "blob_digest", "uri", "media_type"] } }
      ],
      "fields_schema": {
        "type": "object",
        "required": ["kind", "media_type"],
        "properties": {
          "kind": { "type": "string" },
          "media_type": { "type": "string" },
          "blob_digest": { "type": "string" },
          "uri": { "type": "string", "format": "uri" },
          "size_bytes": { "type": "integer", "minimum": 0 },
          "summary": { "type": "string" }
        }
      }
    },
    "thread": {
      "display_name": "Comment Thread",
      "compose": [
        { "trait": "std.stateful", "config": { "initial": "open", "states": ["open", "resolved"], "transitions": [
          { "action": "resolve", "from": ["open"], "to": "resolved" },
          { "action": "reopen", "from": ["resolved"], "to": "open" }
        ]}}
      ],
      "fields_schema": { "type": "object", "properties": { "anchor": { "type": "object" } } }
    },
    "comment": {
      "display_name": "Comment",
      "fields_schema": {
        "type": "object",
        "required": ["thread_id", "body"],
        "properties": {
          "thread_id": { "type": "string" },
          "body": { "type": "string", "minLength": 1 }
        }
      },
      "indexes": [
        { "name": "by_thread_time", "keys": ["fields.thread_id", "$created_at_ms"] }
      ]
    }
  },
  "edge_types": {
    "attached_to": { "from_types": ["artifact"], "to_traits": ["std.attachable"], "on_delete_from": "detach", "on_delete_to": "detach" },
    "discusses":   { "from_types": ["thread"],   "to_traits": ["std.commentable"], "max_out": 1, "on_delete_from": "detach", "on_delete_to": "cascade" },
    "in_thread":   { "from_types": ["comment"],  "to_types": ["thread"],           "max_out": 1, "on_delete_from": "detach", "on_delete_to": "cascade" },
    "replies_to":  { "from_types": ["comment"],  "to_types": ["comment"],          "max_out": 1, "acyclic": true, "on_delete_from": "detach", "on_delete_to": "detach" }
  }
}
```

### 7.2 First-Class Templates (`std.templates`)

Templates stamp out validated multi-node subgraphs in **one atomic, idempotent commit** (capped at 200 expanded nodes / 1,000 ops):

```rust
pub struct TemplateDef {
    pub id: TemplateKey,                                // e.g. "release_train", "vendor_onboarding"
    pub display_name: String,
    pub description: String,
    pub params_schema: serde_json::Value,               // JSON Schema Draft 2020-12
    pub nodes: Vec<TemplateNodeSpec>,
    pub edges: Vec<TemplateEdgeSpec>,
}

pub struct TemplateNodeSpec {
    pub temp_key: CompactString,                        // e.g. "$release" or "$gate_{item.name}"
    pub for_each: Option<String>,                       // Optional expression evaluating to a list
    pub when: Option<String>,                           // Optional bool predicate
    pub node_type: TypeKey,
    pub fields_exprs: BTreeMap<CompactString, String>,  // field -> expression over params, actor, item
}

pub struct TemplateEdgeSpec {
    pub from: CompactString,                            // "$temp_key" or expression resolving to NodeId
    pub kind: EdgeKindKey,
    pub to: CompactString,                              // "$temp_key" or expression resolving to Endpoint
    pub for_each: Option<String>,
    pub when: Option<String>,
    pub props_exprs: BTreeMap<CompactString, String>,
}
```

`template.apply` validates `params`, expands `nodes` + `edges` deterministically into a standard `ChangeSet` of `CreateNode` + `LinkEdge` ops, and submits it through the **exact same Commit Sequencer** (supporting `dry_run: true` preview and returning `$temp_key`-annotated diagnostics on any failure with zero partial writes).

---

## 8. Storage Abstraction: PostgreSQL & SQLite (`StorageDriver`)

Plug v2 defines a narrow **`StorageDriver`** trait and targets **PostgreSQL** (`plug-store-postgres`) and **SQLite** (`plug-store-sqlite`) first alongside an `InMemory` driver for tests.

### 8.1 `StorageDriver` & `StorageReader` Boundary

```rust
#[async_trait]
pub trait StorageDriver: Send + Sync {
    async fn init_space(&self, space: &SpaceMeta, ontology: &OntologyDocument) -> Result<(), StorageError>;
    async fn get_space_meta(&self, space_id: &SpaceId) -> Result<Option<SpaceMeta>, StorageError>;
    async fn list_spaces(&self) -> Result<Vec<SpaceMeta>, StorageError>;

    /// Acquires/renews single-writer epoch lease for a Space (G5 fencing).
    async fn acquire_writer_epoch(&self, space_id: &SpaceId, holder_id: &str) -> Result<Epoch, StorageError>;

    /// Point-in-time read-only snapshot (never blocks concurrent writers).
    async fn snapshot(&self, space_id: &SpaceId) -> Result<Box<dyn StorageReader>, StorageError>;

    /// Atomic multi-record commit verified against expected writer epoch and head_rev (G1, G3, G4, G5).
    /// Atomically persists nodes, edges, declared node_indexes, plugin_state ops, revision log, and idempotency key.
    async fn commit(&self, space_id: &SpaceId, epoch: Epoch, batch: CommitBatch) -> Result<Revision, StorageError>;

    /// Per-Space content-addressed blob storage for binary payloads (artifacts, optional UI bundles).
    async fn put_blob(&self, space_id: &SpaceId, digest: Digest, bytes: Bytes, created_at_ms: i64) -> Result<(), StorageError>;
    async fn get_blob(&self, space_id: &SpaceId, digest: Digest) -> Result<Option<Bytes>, StorageError>;
    async fn sweep_unpinned_blobs(&self, space_id: &SpaceId, older_than_ms: i64) -> Result<u64, StorageError>;
}
```

`StorageReader` provides lock-free read primitives for queries, `AuthorizationPlugin`, `GraphPlugin`, and `OverlayReader`:
- `get_node(id)` / `scan_index(index_name, prefix, after_key, limit)` / `get_unique_index(index_name, key)`
- `list_edges_out(from, kind?)` / `list_edges_in(to, kind?)` / `has_edge(from, kind, to)`
- `get_plugin_state(plugin_id, key)` / `scan_plugin_state(plugin_id, prefix, limit)` (honoring `expires_at_ms`)
- `has_blob(digest)` / `get_idempotency(hash)`
- `get_ontology(version)` / `scan_revisions(after_rev, limit)`

### 8.2 Minimal Generic Relational Schema (Postgres + SQLite)

Both `plug-store-postgres` and `plug-store-sqlite` share a pure, domain-agnostic 9-table schema (implemented via `sqlx` with tiny dialect differences for `JSONB` vs. `TEXT` and `FOR UPDATE` + advisory locks vs. `BEGIN IMMEDIATE`):

| Table | Primary Key | Purpose & Key Indexes |
|---|---|---|
| `spaces` | `(space_id)` | `incarnation`, `head_rev`, `history_floor`, `ontology_rev`, `writer_epoch`, `writer_holder`, `lease_expires_at_ms`. |
| `ontologies` | `(space_id, version)` | Full canonical `OntologyDocument` JSON + `blake3` digest + `applied_at_ms`. |
| `nodes` | `(space_id, id)` | `node_type`, `fields` (JSONB/JSON), `rev`, `created_at_ms`, `updated_at_ms`, `created_by`. Index `(space_id, node_type, id)`. |
| `edges` | `(space_id, from_id, kind, to_kind, to_id)` | `props`, `rev`, `created_at_ms`. Reverse index `(space_id, to_kind, to_id, kind, from_id)` for incoming traversals & `on_delete`. |
| `node_indexes` | `(space_id, index_name, key_tuple, node_id)` | Generic declared secondary & unique indexes over `fields.*` and `$created_at_ms` / `$created_by` / `$node_type`. `key_tuple` is order-preserving binary (`BYTEA`/`BLOB`); sparse by default. Unique indexes enforce `(space_id, index_name, key_tuple)` where `is_unique = true`. |
| `revisions` | `(space_id, rev)` | Gapless commit log (`CommittedEntry` forward/inverse node/edge diffs, `actor_id`, timestamp, affected IDs, `redacted` tombstone flag). Never contains `plugin_state`. Source of truth for `history`, SSE/WS deltas, and `after_commit` hooks. |
| `idempotency_keys` | `(space_id, key_hash)` | 24-hour replay cache (`blake3(actor_id || method || key)` + params hash + cached `Commit`). |
| `blobs` | `(space_id, digest)` | Per-Space content-addressed binary payloads (`blake3`, `created_at_ms`, `pinned`), eliminating cross-Space existence oracles and allowing 24h GC of unpinned staging uploads. |
| `plugin_state` | `(space_id, plugin_id, key)` | Strictly plugin-private transactional KV with optional `expires_at_ms` (committed inside `CommitBatch`, never emitted to `revisions`). Powers `std.work_lease` TTLs, `std.principals` credential bindings & presence nonces, and `after_commit` hook checkpoints/DLQ. |

### 8.3 G1–G5 Durability & Concurrency Guarantees

| Guarantee | SQLite (`plug-store-sqlite`) | PostgreSQL (`plug-store-postgres`) |
|---|---|---|
| **G1: Gapless revisions** | Single Commit Sequencer per Space + `BEGIN IMMEDIATE` checks `spaces.head_rev == expected`. | Single Commit Sequencer per Space + `SELECT ... FROM spaces WHERE space_id = $1 FOR UPDATE` verifies `head_rev == expected`. |
| **G2: Linearizable reads** | SQLite WAL mode provides non-blocking snapshot reads concurrent with writes. | PostgreSQL MVCC (`REPEATABLE READ` snapshot transactions) provides zero-lock concurrent reads. |
| **G3: Atomic multi-op commits** | All node, edge, `node_indexes`, `plugin_state`, revision, and idempotency writes commit in one SQL transaction. | All node, edge, `node_indexes`, `plugin_state`, revision, and idempotency writes commit in one SQL transaction. |
| **G4: 24h idempotency** | Checked and recorded inside the committing SQL transaction. | Checked and recorded inside the committing SQL transaction. |
| **G5: Stale writer fencing** | File lock (`flock`) + `spaces.writer_epoch` checked inside every commit transaction. | Transaction checks `spaces.writer_epoch == expected` on the locked `spaces` row (plus session advisory lock for fast failover). Fenced writers immediately receive `ErrorCode::Fenced`. |

---

## 9. Unified Command Surface & Transports (`plug-net` & `plug-cli`)

Every transport decodes requests into **one `model::Command` enum** and returns `Result<serde_json::Value, ApiError>` with structured `ErrorCode`s and actionable `hint` strings:

- **Reads:** `GetNode`, `Query` (index-backed scan + keyset pagination + `count_only`), `AvailableActions` (aggregated from enabled `GraphPlugin::introspect_actions`), `History`, `GetBlob`, `WhoAmI`, `ServerHello`, `Discover` (auto-generated OpenRPC 1.3 via `schemars`).
- **Writes:** `ApplyTx` (atomic `ChangeSet` up to 1,000 ops with `Precondition`s and `IdempotencyKey`), `InvokePluginCommand` (dispatches to a `GraphPlugin::handle_command` such as `transition`, `template.apply`, `lease.claim`, `artifact.attach`, `thread.reply`), `PutBlob`.
- **Governance:** `RailPlan`, `RailApply`, `HistoryRedact`, `SpaceCreate` / `SpaceList`.

### Transports

1. **Stateless HTTP JSON-RPC (`POST /v1/rpc`) + SSE (`GET /v1/events?space=...&after_rev=...`) + Blob HTTP (`PUT/GET /v1/blobs/{digest}`):** Production API for agents, services, and remote CLIs.
2. **Ontology- & Plugin-Reflective MCP (`POST /mcp` & `plug mcp --stdio`):**
   - Tool schemas dynamically reflect the active Space's composed `node_types`, `edge_types`, and enabled `GraphPluginManifest` commands (templates, transitions, threads, leases, etc.).
   - Emits `notifications/tools/list_changed` whenever `rail.apply` bumps `ontology_rev`.
   - `rail_apply` is excluded from default agent MCP tool exposure unless explicitly authorized.
3. **Git-Worktree Local Auto-Daemon (`.sock`):**
   - Resolves the shared Space via `--server` / `PLUG_SERVER` -> `.plug/config.yaml` -> `git rev-parse --git-common-dir` so parallel `git worktree` checkouts share one Space.
   - In local SQLite mode without a remote server, the first CLI/MCP invocation auto-spawns a lightweight background `plug daemon` on `~/.plug/run/<ws_hash>.sock` (auto-exiting on idle) so 20+ local agents share one Commit Sequencer with sub-millisecond latency and zero SQLite lock contention.
4. **Optional Web Edge (`--features web`):**
   - Browser-only `/v1/ws` pushing authorization-filtered `Delta`s (with `policy_barrier` on policy/actor changes) plus optional `std.crdt` and `std.surfaces` support. Not compiled into headless CLI/agent builds by default.

---

## 10. Unopinionated Proof: Two Domains on One Server

Both Spaces run side-by-side on the exact same `plug` binary with **zero** domain code in `plug-kernel`:

| Concept | Space A: `buildbetter-eng` (Software Factory) | Space B: `alice-wedding` (Event Planning) |
|---|---|---|
| **Enabled `plug-std` plugins** | `std.scopes`, `std.principals`, `std.state_machine`, `std.work_lease`, `std.obligations`, `std.templates`, `std.artifacts`, `std.threads`, `std.cel` | `std.scopes`, `std.principals`, `std.state_machine`, `std.obligations`, `std.templates`, `std.artifacts`, `std.cel` *(no `std.work_lease`, no `std.threads`)* |
| **Composed node types** | `program`/`workstream` (`std.scope`), `human`/`agent`/`ci_verifier` (`std.principal`), `work_item` (`std.stateful` + `std.claimable` + `std.attachable` + `std.commentable`), `release`, `artifact`, `thread`, `comment` | `wedding` (`std.scope`), `couple`/`planner`/`vendor` (`std.principal`), `vendor_contract` (`std.stateful` + `std.attachable`), `guest` (`std.stateful`), `artifact` |
| **Ontology-defined edges** | `blocks` (acyclic), `delegated_by` (acyclic, `max_out: 1`), `attached_to`, `discusses`, `in_thread`, `replies_to`, `implemented_by` (`allow_external: true`) | `depends_on` (acyclic), `assigned_to`, `attached_to` |
| **Guards, Obligations & Templates** | `deploy_review` (`dedupe_root_edge: "delegated_by"`, `min_approvals: 2`), `release_train` template | `before_commit` computes `remaining_cents`; `contract_signoff` (`couple` + `vendor`); `vendor_onboarding` template |

---

## 11. Core Implementation Focus (Layer 0 + Layer 1)

Implementation begins strictly with **Core**—zero domain plugins, zero HTTP/MCP transports yet—so the typed, schema-enforced, ACID graph primitive is rock-solid and independently embeddable:

1. **`plug-model`:** Pure zero-I/O data model (`Node`, `Edge`, `Endpoint`, `TraitDef`, `NodeTypeDef`, `EdgeTypeDef`, `IndexDef`, `OntologyDocument`, 6-op `ChangeSet`/`Precondition`, `Commit`, `ApiError`, and order-preserving binary `TupleEncoder`).
2. **`plug-plugin-api`:** All 5 plugin traits (`StorageDriver`/`StorageReader`, `AuthenticationPlugin`, `AuthorizationPlugin`, `GraphPlugin`, `HookPlugin`), `Clock`/`SimClock`, `CommitBatch`, and `PluginStateOp`.
3. **`plug-kernel` + `InMemoryStorageDriver`:** Multi-Space router, single-writer Commit Sequencer (G1–G5), flat trait composer + JSON Schema Draft 2020-12 validation, `owned_fields` protection + 2-phase `before_commit`, directional `on_delete_from`/`on_delete_to` + bounded `acyclic`/`max_out`/`max_in`, order-preserving `node_indexes`, plugin-private `plugin_state`, per-Space `blobs`, `OverlayReader` + `rail.plan`/`rail.apply` with delta re-validation & non-lockout proof, `SpaceCreate.bootstrap`, and `HistoryRedact`.
4. **`plug-store-sqlite` & `plug-store-postgres`:** 9-table `StorageDriver` implementations verified by one shared `StorageConformance` test suite.
