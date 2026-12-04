# Generalized Format (Edition 2 Without Profile I) Two-Engine Qualification

This integration package implements the two-engine Acceptance **B** and
Acceptance **F** qualification suites for Plug's independent **Format G
(Edition 2 without Profile I)** track across both real **SQLite
(`schema_version = 5`)** and real **PostgreSQL 17.11 (`plug_postgres_g2`)**.

## Scope

- **Zero Profile I / V-P dependence**: No compiled Profile I index packages are
  imported, and every Format-G runtime is verified to omit all Profile I routes
  (`gate.attest`, `presence.challenge`, `presence.verify`, `identity.stop`,
  `identity.*`, `grant.*`) and maintain `IdentitySealed == false`.
- **Acceptance B (`acceptance_b_test.go`)**:
  - **B1**: Pre-G vs post-G RPC differential across `bead.get`, `bead.ready`
    (list, `countOnly`, `groupByType`), `bead.create`, `bead.update`,
    `bead.claim`, `bead.claimNext` (positive and terminal `null`), `bead.close`
    (omitted and explicit-equal), `bead.fail`, `bead.cancel`, `bead.reopen`,
    `bead.defer`, `bead.blocked`, `bead.cycles`, `tx.apply` ordered close,
    `gate.list`, `view.run` stale, `admin.compact`, `history.query`/`get`/`diff`,
    and `event.list`, plus Native Beads (`N`) dynamically loaded from
    `internal/core/dumpformat/testdata/producer-0f44-reprocody.tar`.
  - **B2**: Legacy gate indicators (`LegacyGateIndicatorsEnabled: true` vs
    `false` and pure-G genesis refusal) including stale/pending nonmanual
    `gate.report` and threshold-1 `gate.approve` with zero protected effects,
    plus authenticated fixed-policy `F` preservation over `authzrpc` +
    `authzfixed`.
  - **B3**: Arbitrary generalized ontologies (`minimal-document.json`, renamed
    `folio`/`available`, rich multi-state `brief` with all 13 Edition-2 field
    kinds, write classes, structural `edge_kinds`, `queues` with `age_case`,
    literal `scope_types.active.status_in`, `node.transition`, and live
    `ontology.{get,describe,schema,check,plan,diff}` over `target`) and strict
    G-without-I route/version/storage assertions.
- **Acceptance F (`acceptance_f_test.go`)**:
  - **F1**: Offline genesis (`cli.Init` with `--preset beads` and
    `--ontology-file`), populated-target refusal with zero mutations,
    idempotent repeat returning exact `GenesisReceipt`, `cli.OpenLocal`
    preflight refusal before writer lease acquisition (`active_lease`
    untouched), and cold reopen via `composition.Open`.
  - **F2**: Quiesced physical `R -> G` switch on anonymous SQLite,
    authenticated SQLite, and PostgreSQL 17.11 (prepared `plug_postgres_g2`,
    restricted DML-only runtime role, fenced old role, CAS
    `installation_selection`), real old-binary denial (`OpenStrictPreG` with
    zero mutations), cold reopen, pre-G/at-G/post-G history and event readback,
    dual-key replay across G, corrupt/missing/reordered section rejection, full
    `admin.dump` -> `admin.restore` round-trip, and large bounded-section
    materialized switches (`1,001+` changed rows across multiple `<= 1,024`-row
    sections).
