# plug-migrate-v1

Import a frozen v1 ledger into a dedicated v2 space. The default space ID is `buildbetter-eng`. The embedded ontology is the BuildBetter document from commit `350ab25dc67a84532296eeef184fa93fd23d395d`. Use `--ontology FILE` to supply another compatible document.

```sh
plug-migrate-v1 --input-json snapshot.json --dry-run
plug-migrate-v1 --input-json snapshot.json --target-sqlite ./v2.sqlite \
  --project-hierarchy '{"proj-eks-upgrade-*":"proj-infrastructure"}' --create-obligations
```

For PostgreSQL, use `--target-postgres-url "$V2_DSN"` with a dedicated v2 database. The real run prints the plan and the observed parity report and exits unsuccessfully if parity fails. Dry-run plans never open the target.

## Capture from v1

```sh
plug-migrate-v1 --v1-server http://127.0.0.1:7788 \
  --v1-console http://127.0.0.1:7790 --export-snapshot snapshot.json --dry-run
```

The reader discovers projects with `GET /api/health`. Use `--scopes project/proj-ops,project/proj-infrastructure` to select scopes explicitly. Paged `view.run` reads and per-item `history.get` reads share one incarnation and revision across all scopes. The history body supplies links and comments. Each RPC carries the typed scope, the `Plug-RPC` header and an optional bearer token from `PLUG_TOKEN`. The caller needs read access to every record intended for migration. A frozen export includes the full returned view and history data, including private metadata visible to that caller.

## Snapshot and mapping

See [the multi-project fixture](tests/fixtures/multi.json) for a complete example. Projects may be scope strings or objects with a scope, name and description. Item IDs are globally unique within the export. Optional gates may be item IDs, descriptors with an `item_id` and `policy_key`, or standalone gate records with item fields. Use RFC 3339 timestamps or epoch milliseconds for comments. Dated comments sort chronologically with input order breaking ties. Undated comments follow in their original order.

Normalized `blocks` links run from the blocker to the blocked task. Stored v1 history lists the blocker as the target of the dependent's outgoing link. The HTTP reader reverses this relation when creating the normalized export and retains the original assertion in `v1_history`. Sorted edges make the choice of cycle breaks reproducible. The report identifies skipped links, cross-project milestone assignments, and values that required normalization.

The target keeps the complete frozen JSON as a pinned blob under an artifact of kind `plug-v1-snapshot`. Its `blob_digest` is the plan's BLAKE3 `snapshot_digest`. JSON-file imports retain the original file bytes. This preserves assignees, legacy attributes, skipped links, and unknown fields alongside the mapped graph. The artifact also binds the chosen mapping options.

## Retry and verification

Rerun the same frozen file with the same mapping options to resume an interrupted import. Committed graph keys, memberships, thread content and obligations identify completed work even after kernel idempotency records expire. A different snapshot or mapping requires a separate target space. Avoid application writes in the migration space until parity has passed.

Library callers can use `verify::verify_parity(&source, &kernel, &space_id)` independently of migration. Its checks cover graph counts, legacy ID lookups in the actual unique index, mapped fields, edge endpoints, comment content and attribution, project ownership, milestone membership, and the archived source bytes.
