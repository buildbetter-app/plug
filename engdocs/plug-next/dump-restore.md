# Dump, restore, and portability

Plug-native dump and restore preserve a Plug store in the engine-neutral
`plug-dump/1` format. Restore publishes into an empty target and rebuilds
derived indexes and leases. Beads archives use a separate forward import path
that requires a destination with an inherited Beads workflow and the
explicit `beads-import` marker.

## Validate a Beads source archive

The bounded Beads exporter profile uses these manifest fields.

| Manifest field | Accepted value or rule |
| --- | --- |
| `format` and `schema` | `plug-dump/1` and schema `1`. |
| `beads_reference` | The pinned exporter reference `9d6fff760b7a314b476539198504d77ce0959656`. |
| `main_version` and `ignored_version` | The paired migration versions `72` and `28`. |
| `scope` | `offline-head-and-source-archives`. |
| `history` | `unavailable` or `available-unverified`; these are source disclosures, not a full-history restore certificate. |
| `projects` | At least one project, canonical prefixes, one `id_mode` (`sequential` or `hash`), and counters that cover every observed ID. Duplicate or ambiguous prefixes refuse. |

The archive is a canonical USTAR tar. `manifest.json` is first and all other
members are strictly sorted. Members are regular files with mode `0600`, zero
UID/GID and epoch timestamps; links, PAX metadata, duplicate members, unknown
members, malformed JSON, duplicate JSON keys, and trailing data refuse. The
complete archive is limited to 128 MiB. The recognized record members are
`bead`, `edge`, `comment`, `memory`, `config`, and `beads-archive`, together
with `config/sources.json`.

Validation also checks every declared size and SHA-256, the complete
configuration-provenance family, paired migration hashes, typed source-column
schemas, status and kind mappings, ID and child-counter bounds, relation
owners and targets, and the source disposition census. Active workflow rows,
operational rows, unsupported source tables, inconsistent identities or
relations, and unknown kinds are refused. The reader retains the exporter’s
source-state disclosures; the offline merger applies the separate refusal for
unmerged or dirty source declarations described below. A validation error
returns before any store operation; it never produces a partial restore.

The validator requires these two disclosure warnings in the manifest:

```text
not a complete store migration or Plug restore certificate
source history and attribution are unverified; no Plug versions, changesets or live leases invented
```

Those strings describe the evidence boundary. They are retained when archives
are merged and must not be rewritten into a claim of complete history.

## Offline merge

`dumpformat.Merge(readers ...io.Reader)` validates every input, while
`dumpformat.MergeArchives(archives ...*Archive)` consumes results already
returned by `Read`. The output is deterministic under input permutation: it
sorts projects, records, source evidence, and tar members, derives a merged
store identity from the sorted input digests, recomputes member checksums, and
runs the complete output through `Read` again.

The merger preserves project prefixes and allocator evidence, record IDs,
source rows and content digests, configuration paths and precedence, secret
references, and the original warnings and verification limits. It refuses
duplicate or ambiguous prefixes, conflicting global records or configuration,
incompatible dispositions, unsupported schema or kind versions, nonempty
conflict or working-set declarations, and differing evidence for one
migration version. A refusal returns an error and no output bytes; no live
store is touched. This is an offline merge of the bounded source archive, not
a native-store restore or full-history replay.

## Restore contract and refusal boundary

Use these commands for native archives.

```text
plug dump --output FILE [--history full|head] [--page-size N]
plug restore FILE [--history full|head]
```

The server exposes paged, admin-only RPCs.

| Method | Contract shape |
| --- | --- |
| `admin.dump` | `history` is `full` or `head`; `cursor` continues a snapshot; `pageSize` is 1 through 67108864; the result is a `DumpPage` with `dumpId`, zero-based `page`, base64 `data`, optional `nextPage`, `done`, and a per-page `sha256`. |
| `admin.restore.begin` | Admits a manifest and an explicit history policy in `history` (`full` by default; `partial` and `snapshot` are opt-ins; `head` remains a compatibility alias for `snapshot`) and returns `RestoreStatus` in `receiving` state. RPC admission currently refuses `partial` mode with `restore_violation`. The target must be empty before a session is admitted. |
| `admin.restore.chunk` | Appends one zero-based `page` for a `restoreId`; `data` and its required `sha256` are checked before the page is retained. Pages are contiguous and unique. |
| `admin.restore.finish` | Takes `restoreId` and `manifestSha256`, validates the complete archive, then publishes the restore atomically if the target is still empty. |

Every method requires `humanPresence`. The proof is bound to the method and
the sensitive archive or manifest digest. API-key, iframe, and other-origin
bearer calls cannot satisfy the interactive presence mode. A host that cannot
inject a trusted verifier must fail closed with `human_presence_required`.

The catalog's restore errors have distinct meanings:

| Error code | Meaning |
| --- | --- |
| `restore_requires_empty` | The target already has records, history, or a committed revision, including a race detected at final publication. Restore never clears existing data. |
| `restore_checksum_failed` | A manifest, member, page, archive, or submitted digest is malformed or does not match. |
| `archive_too_large` | A dump exceeds the applicable archive ceiling. |
| `restore_violation` | The validated input asks for an unsupported restore capability, has a non-contiguous or duplicate page, or carries an unrecorded disclosure/contract violation. |
| `human_presence_required` | The required trusted human-presence proof is missing, invalid, or unavailable. |

`invalid_params`, `not_found`, `busy`, `rate_limited`, `lease_not_held`, and
`lease_expired` remain the ordinary catalog errors for malformed arguments,
missing sessions, contention, and lease loss. They do not turn a refused
archive into a successful restore. A successful admitted restore returns a
`RestoreStatus`; a partial failure is represented by its `warnings` field,
while validation and capability refusals remain errors.

### Restore history modes

The CLI `plug restore` command accepts `--history full` or `--history head`.
Native `--history full` restore requires a marked full archive carrying both
its identity registry and retained replay history; unmarked native full-history
archives are refused because ordinary source versions and changesets are not
replayed on the direct restore seam. For an unmarked native head archive, use
`plug restore FILE --history head` (or `history: "snapshot"` / `"head"` on
`admin.restore.begin`). The current image is published into a new incarnation,
with a history floor that fences old cursors. A marked head archive without its
retained publication member is refused.

Source imports via `admin.restore.begin` default to `full` mode and require
verified, contiguous, and mappable history. RPC admission currently refuses
`partial` mode with `restore_violation` rather than fabricating a range; a
source archive with unavailable history requires `snapshot` mode (`head`
alias). History declarations and restore mode are bound into the import
profile.

Unmarked native head dumps above 128 MiB use disk-backed streaming up to 2 GiB.
Marked archives replay their retained history and carry their workflow
checkpoint inside that retained publication member, so they always take the
bounded archive path rather than the streamed head path. The writer
authenticates member sizes and content digests before delivering archive bytes.
The upload path checks page digests and stages the streamed archive on disk.
Restore authenticates the full archive and publishes records, retained
evidence, allocator state and any workflow checkpoint atomically.

### Allocator continuation

Native dumps include the engine-neutral allocator snapshot. Beads source
archives declare allocator evidence in their project entries, including the
ID mode and counters. Forward import binds original identities and allocator
provenance to its destination plan. Subsequent creations use the recorded
target prefix decision.

## Retained import evidence and readback limits

Beads import is one-way. Existing import receipts and source records can
remain as inert historical evidence in native backups.

Forward recovery verifies the restored runtime against the original captures.
With streaming store blobs, the retained-source reader decodes configuration entries,
portable history commits, events and frame rows, manifest inventory entries, and NDJSON rows
individually. A completed capture keeps the exact wire bytes and the typed
state needed for census comparisons. Native delta replay reads one logical
row at a time across authenticated parts. Catalog, migration and
source-identity checks use these validated rows and config entries. The
capture-set root and protected metadata have their own admission limits.
Startup's protected metadata allowance covers the base64 representation of
the existing binary source-plan range. SQLite startup streams the persisted
restore changeset one change or event at a time and preserves its order for
header validation. Native transport history markers check their ledger entries individually
inside the separately bounded native record.
SQLite checks the workflow checkpoint's encoded size in the pinned query.
Recovery reads the typed origin and borrows the logical image directly from
the checkpoint envelope. The workflow reader then admits each logical
section under its existing section and aggregate limits.

The retained capture limit is 64 MiB per encoded JSON element. It admits
large individual source values while bounding the largest frame in memory.
The 160 MiB decoded estimate allows for the input, a decoded string copy
and structural overhead. The shared capture budget charges strict-decoder
scratch, live element work, and retained images separately from admission
of the head's wire bytes. Configuration walks borrowed spans and builds one
decoded graph, with the live element charge covering the graph and scalar
unescaping. Nesting remains capped at 128 for capture elements.
The `reverse_json_limit` refusal
includes the member, a structural JSON path and a zero-based index.
Arrays appear as `[]`, and data-defined map keys appear as `<id>`.

## Warnings and secret references

There are three different kinds of warning-like information:

1. `result.warnings` are catalog warning objects returned with a committed
   operation. The current closed warning subset is
   `ontology_drifted`, `subscriber_skipped`, `post_subscriber_failed`, and
   `visibility_lost`; clients show committed warnings in JSON and on stderr.
2. `RestoreStatus.warnings` is the status payload's warning list. It does not
   make a failed validation or unsupported capability successful.
3. `manifest.warnings` are source disclosures. For the current bounded
   exporter archive they must contain the two exact incomplete-conversion
   statements above, and a merger carries them forward unchanged.

Secret values stay references by default. The validator accepts a canonical
single-member `{"$secret":"name"}` object, rejects raw credential values or
digests under sensitive keys, and never calls a secret provider. The catalog's
`includeCiphertext` option is an explicit admin dump contract that requires
the same trusted human-presence proof; it is not enabled by default and is not
implemented by the current executable.
