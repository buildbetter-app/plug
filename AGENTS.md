# Working in the Plug repository

## Plugin-first development and external-product isolation

- Reserve core for universal graph and transport behavior. Put product integrations, provider clients, and custom workflows in standalone `crates/plug-plugin-*` crates. This applies to Paseo, Linear, GitHub, Slack, and OpenAI or other LLM providers.
- Put domain schemas, fields, indexes, and seed data in `ontologies/` or `crates/plug-ontology-*`. Keep source-system mappings such as `legacy_id` in `crates/plug-migrate-*` and declare any retained fields in the destination ontology. Keep BuildBetter conventions out of core and the standard plugins.
- Reuse `GraphPlugin` for graph behavior and commands, `AuthorizationPlugin` for policy, and `HookPlugin` for commit notifications. Store per-space plugin settings under `ontology.plugins[plugin_id]`.
- When a plugin needs a missing capability, add the smallest general-purpose seam that another plugin could use unchanged. Keep product names, payloads, and policy decisions on the plugin side.
- Wire optional plugins in `crates/plugd` through `plug_net::Config`. Keep both `plug-net` and `plug-kernel` free of dependencies on concrete optional plugins.

## HTTP, RPC, and clients

- Implement `plug_net::PluginExtension` for plugin HTTP handlers and read-only queries. The host mounts GET and POST at `/v1/spaces/{space}/plugins/{plugin_id}/{*path}` and handles space parsing, actor authentication, same-origin writes, and the `Plug-RPC: 1` POST header.
- The shell and CLI discover registered extensions with `GET /v1/spaces/{space}/plugins` (`plug plugin list`). Use `plugin.query` for reads and `plugin.command` for graph commands. Both take `plugin_id`, `name`, and plugin-defined `params`.
- Gate plugin UI on discovery. If a mount is absent or disappears, hide its controls and keep the base workflow usable. Keep optional views in `web/plug-shell/src/plugins/`. For an explicitly requested CLI feature, return a clear missing-plugin error.
- Use explicit space selection or space discovery in both clients. Never hardcode a tenant, default space ID, or provider-specific RPC method in core.

## Building graph UIs

Before designing or changing shell, plugin, declarative or bundled UIs, read [Building UIs for Plug graphs](engdocs/v2/GRAPH_UI.md). Identify the person's job and the graph facts that support it. Apply the shared defaults and verify the relevant [customer review checks](engdocs/v2/GRAPH_UI.md#before-showing-a-customer) before handoff. Fix recurring issues at the shared component or renderer and cover the failing case.

## Crate boundary map

Bare crate names are relative to `crates/`. Paths ending in a slash or starting with `web/` are relative to the repository root.

| Location | Responsibility |
| --- | --- |
| `plug-model` | Shared graph, ID, ontology, transaction, and error types. |
| `plug-plugin-api` | Provider-neutral traits and contexts shared by the kernel and plugin implementations. |
| `plug-capability-api` | Provider-neutral notification, agent messaging, and management interfaces shared by optional plugins. |
| `plug-plugin-agents` | Space-scoped principal bindings, reference wakes, presence and directory queries. |
| `plug-plugin-paseo` | Agent runtime provider implementing the messaging and management interfaces over the Paseo CLI. |
| `plug-kernel` | Graph execution, ontology compilation, authorization orchestration, and atomic commits. |
| `plug-store-*` | SQLite and PostgreSQL storage drivers. |
| `plug-std-*`, `plug-std` | Reusable, cross-ontology behaviors such as IDs, scopes, and obligations, plus their standard bundle. |
| `plug-net` | HTTP, JSON-RPC, SSE, authentication at the transport boundary, and generic extension mounts. |
| `plug-cli`, `web/plug-shell` | CLI and browser clients for graph operations and discovered plugins. |
| `plug-plugin-*` implementations | Optional product and workflow integrations. Examples include `plug-plugin-subscriptions` and `plug-plugin-editorial-guard`. |
| `plugd` | Daemon composition root. Select storage, read runtime configuration, and register plugins. |
| `ontologies/`, `plug-ontology-bb` | Domain definitions, including the BuildBetter ontology and its bootstrap data. |
| `plug-migrate-v1` | V1 import, source-specific ID mapping, and migration parity checks. |

## Verification

Use `scripts/ci/plug-ci --certify --pr N` on a pushed PR head to run the local commit gate. See [Local CI and PR certification](engdocs/v2/LOCAL_CI.md) for exact-SHA verification, receipts and release exports.

- Run affected Rust tests and builds with `RUSTFLAGS="-D warnings"`. Include `cargo test -p plugd` when changing plugin wiring, and exercise discovery with the extension present and absent.
- For shell changes, run `npm test -- --run && npm run build` from `web/plug-shell`.

The [architecture specification](engdocs/v2/ARCHITECTURE.md) describes the kernel and plugin layers. The [wire contract](engdocs/v2/LAYER3_WIRE_CONTRACT.md) covers space-scoped HTTP, authentication, and JSON-RPC. For the current extension dispatch contract, see [PluginExtension](crates/plug-net/src/extension.rs).
