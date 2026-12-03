# V1 shared integration host

Owner-track test support for generalized ontology V1 (ledger issue
0000000011). A library used by the V1 integration test packages: disposable
SQLite and PostgreSQL engines, the fixed-policy host over loopback HTTP,
credential issuance, exact wire recording with redaction, and complete store
digests for zero-write and replay assertions.

The package is `testonly` and may import `testing`. It keeps no mutable
package state except the write-once process PostgreSQL fixture that
`RunWithPostgres` installs for `Engines`.

It provides:

- engines and the PostgreSQL fixture;
- the store digest;
- redaction and the evidence recorder;
- the wire client;
- the host, with its seeding, facts, credentials and composition hooks;
- the Q4, Q5 and Q6 query helpers;
- the views extension (`view.run`, `view.explain`);
- the watch hook.

Users:

- `internal/integration/v1vertical` runs the harness cells H1-H4 and the
  diagnostics on both engines.
- `internal/integration/v1vertical/typedscope` runs the typed-scope
  diagnostic H2T.
- `internal/integration/v1vertical/COMPOSITION.md` describes how the
  integrated V1 host composes the leaves through `HostConfig`.

## Engines and the PostgreSQL fixture

- `RunWithPostgres(m, "plug-swarm-<package>-")` is the whole `TestMain`. It
  exits 1 before any container starts when `PLUG_TEST_CONTAINER_LABEL` is
  missing or `TEST_UNDECLARED_OUTPUTS_DIR` is not absolute. Otherwise, in
  this order:
  1. Before any Docker call, it names the one fixture, writes
     `postgres-<container name>.json` (`removed: false`, no container ID
     yet) and prints the exact name and run label (`v1host: starting
     disposable PostgreSQL container <name>, run label <label>; ...`).
  2. Still before `docker run`, it starts the reaper and installs the
     SIGINT and SIGTERM guard, both keyed on that exact name.
  3. It starts exactly one labelled `--rm` container under that name,
     identifies it, rewrites the file with the identity and prints it.
  4. It runs the tests, removes the container by exact name and rewrites
     the file with `removed` and `removed_utc`.

  A failed start or removal fails the run.
- `StartPostgres` identifies the container positively. Docker must report,
  for the exact name, the container ID `docker run` returned, this run's
  `plug.test.run` label, the pinned image and auto-removal. The published
  address must be the single loopback binding `127.0.0.1:<port>`, and port
  55433 (the live ledger) is refused. The server reached through that port
  must report one of the container's own network addresses
  (`inet_server_addr()`). Any failure removes the container by exact name.
- Backstops, all keyed on the exact name from before `docker run`:
  - SIGINT and SIGTERM, from step 2 until the final evidence is written,
    remove the container first (after an in-flight `docker run` returned,
    since Docker may still create the container until then), record
    `interrupted` and exit 1. This covers a signal while the container
    starts or waits to accept connections.
  - A `-test.timeout` panic due within 15 s removes the container first and
    records `interrupted`. That deadline is armed when the tests start,
    because the testing package's alarm starts then.
  - A reaper in its own session removes the exact name once the test process
    has ended (a panicking test, SIGKILL or a crash, during the start too)
    and notes it in `postgres-<name>.reaper.log`. Because a `docker run` can
    outlive the process and create the container later, it checks the exact
    name 12 times, 5 s apart, until it removes it.
- `Engines(t, run)` runs `run` as `sqlite` then `postgres` subtests, on a
  fresh SQLite file and a fresh PostgreSQL database that is dropped
  `WITH (FORCE)` at cleanup. PostgreSQL is mandatory: without a fixture the
  test fails, and it is never skipped. `EnginesWith(t, pg, run)` takes an
  explicit `StartPostgres` fixture instead.
- `Engine` methods:
  - `Open` opens the store.
  - `OpenReadback` opens a separate read-only connection.
  - `ReadDigest` reads the store digest.
  - `Fresh` returns a new location of the same engine.
  - `Identity` returns the non-secret engine identity: SQLite version and
    journal mode, or PostgreSQL version, system identifier, current database
    and fixture identity.
  - `Secrets` returns the DSN material, for redaction only.
- DSNs never reach output. `Engine` and `Postgres` format without them, and
  errors that could carry them are scrubbed.

## Docker use

- The fixture uses one daemon, `unix:///var/run/docker.sock`. `DOCKER_HOST`,
  `DOCKER_CONTEXT` and the `DOCKER_TLS*` and `DOCKER_CERT_PATH` variables are
  stripped.
- It runs only `run`, `port`, `container inspect --format <identity fields>`
  and `rm -f -v`, each on one exact name of the form
  `plug-swarm-<package>-<24 hex>`.
- It never lists, filters, stops or execs into containers, and never selects
  them by image.
- If a run is killed and its container remains, remove only the exact name
  recorded in `postgres-<name>.json` and stdout. Both hold the name from
  before `docker run`.

## Store digest (labelled readback)

Readback means direct reads of the store, clearly labelled. It is never a
substitute for the public wire.

- **Connection.** `ReadDigest(ctx, db, engine)` reads through a separate
  read-only connection in one snapshot:
  - SQLite: a `query_only` connection with `mode=rw`. It never creates a file
    and can read a closed WAL store.
  - PostgreSQL: a session with `default_transaction_read_only=on`, read in
    one `REPEATABLE READ READ ONLY` transaction.
- **Inventory.** The table list is read live, from `sqlite_master` or from
  `information_schema.tables`, so a table added later is covered without a
  code change.
- **Hashing.** Each table hash covers its name, its column names and the
  sorted exact encoding of every row. The encoding keeps the type tag,
  length and raw bytes. `Digest` hashes every non-volatile table.
- **Volatile tables.** These are hashed and reported but kept out of
  `Digest`. `VolatileTables(engine)` lists them with the reason:

  | Engine | Table | Why it changes without a graph write |
  |---|---|---|
  | SQLite | `active_lease` | Lease, Renew and Release |
  | PostgreSQL | `plug_postgres.lease` | Lease, Renew and Release |
  | PostgreSQL | `plug_postgres.locks` | lock rows committed outside the write transaction; a refused or rolled-back write may add rows |

- **Counters.** `StoreDigest` reports engine, store ID, incarnation, head,
  history floor, live records, receipts (ordinary and no-op), changesets and
  per-table digests. `Changed` lists the tables that differ.
- **Assertions.**
  - `RequireZeroWrite`: head, counters, inventory and `Digest` are all
    unchanged. Volatile changes are only logged.
  - `RequireWrite(want)`: head advances by `want.Head`, with one changeset
    per step. Receipts and live records change by the wanted amounts, and
    `Digest` changes if and only if `want` is non-zero.
  - `RequireReplay`: the replay is a zero write with the same HTTP status and
    no error. The result bytes are equal, and only the replay carries the
    top-level `"_meta":{"replayed":true}`. When the JSON-RPC ids are equal,
    the replay is exactly the original bytes with that member inserted
    before the final brace. The raw response bytes are decoded independently
    of any parsed fields.

## Redaction

`Redactor` removes credential material from evidence bytes. Every replaced
value becomes `<redacted>`. The rules apply in this order:

1. **Field rule.** The string value of every credential-named JSON member,
   matched case-insensitively:
   - the listed names `token`, `accessToken`, `refreshToken`, `apiKey`,
     `authorization`, `bearer`, `dsn`, `databaseUrl`, `password`, `secret`,
     `clientSecret`, `statusSecret`, `privateKey` and `seed`
     (`DefaultCredentialFields`). `statusSecret` is the stop-status
     capability of `identity.stop`: the fence owner returns a stop's status
     to whoever holds it.
   - any member name that ends in `secret`, `token` or `password`
     (`CredentialFieldSuffixes`) after letters, digits, `_` and `-`, such as
     `status_secret`, `stopSecret`, `sessionToken` or `adminPassword`. A
     name that only contains one of these words, such as `tokenType` or
     `secretRef`, is not matched.

   `AddField` adds names. Only string values are matched.
2. **Literal rule.** Every secret registered with `AddSecret(label, value)`,
   wherever it occurs, raw or JSON-escaped (with and without HTML escaping,
   so `&` written as `\u0026` is covered). Longer secrets go first.
3. **API-key rule.** Any Plug API key `plg_k_<32 hex>_...`, issued or not.
4. **Bearer rule.** The credential after a `Bearer` scheme word. It also
   matches ordinary text such as "bearer keys", so route descriptions, step
   names and roles avoid the word "bearer" followed by a space.
5. **URL rule.** Any `postgres`, `postgresql`, `sqlite`, `mysql` or `file`
   URL, including a JSON-escaped separator. Inside a JSON string it stops at
   an escaped quote, so the redacted document stays valid JSON.

`Redact` reports the rules that fired, every replaced value as its rule
plus the SHA-256 of the exact replaced bytes, and the SHA-256 of the whole
original and redacted bytes. Assertions always use the in-memory originals.

A cell that creates a secret the host did not issue, such as the status
secret of an `identity.stop` request, registers it with
`Recorder.Redactor().AddSecret(label, secret)` before sending it. The field
rule covers the JSON member; the literal rule also covers every other copy,
such as one in a hint, a note, plain text, or the body of the non-JSON-RPC
stop-status request. The secret scan then reports any copy that reaches
evidence.

## Evidence recorder

`NewRecorder(t, suite, engine, cells...)` owns
`$TEST_UNDECLARED_OUTPUTS_DIR/<suite>/<engine>/`, one recorder per suite and
engine. The directory must be empty, so two recorders never mix evidence.
The recorder removes `PLUG_SERVER`, `PLUG_TOKEN` and `PLUG_LEDGER_SCOPE` from
the process environment and registers the engine's DSNs as literal secrets.

| File | Content |
|---|---|
| `cells.json` | per cell: `status` (`PASS`, `RED` or `NOT_RUN`), `reason`, and for an executed cell `proof: public-wire`, `route`, start and end, `exchanges`, `digests`, `transient_refusals` and ordered `steps` (each with its `exchanges` and, when any, `transient_refusals`); at the end `final: true` and the `secret_scan` summary |
| `wire.jsonl` | one line per exchange: cell, step, sequence, method, raw RPC id, role, principal, credential SHA-256, HTTP status, start and elapsed time, redacted request and response bytes (base64), SHA-256 of the original bytes, redaction flags, error code, `trace_id` (`error.data.traceId`), `replayed`, and `attempt` (the send of its call, from 1) |
| `digests.jsonl` | labelled readback digests (`source: readback`); a transient refusal adds `attempt-<n>-before` and `attempt-<n>-after` of its step |
| `redactions.jsonl` | every redaction: cell, step, field, sequence, rules, matches and both SHA-256 values |
| `engines.jsonl`, `hosts.jsonl` | engine identities and host lifecycle events of cells |
| `notes.jsonl` | free-form cell notes, and one `transient-refusal` note per time-limit refusal the host client saw (see "Wire client") |
| `watch.jsonl` | frames of watch streams opened with `Host.OpenWatch` (only when a watch transport is mounted) |

- **Statuses.** `cells.json` is written atomically (temporary file, then
  rename) at creation with every cell `NOT_RUN`, and again after every
  change.
  - `Cell(id, route, run)` runs a predeclared cell as a subtest. It is
    `RED` from its start, so a crash, kill or timeout leaves `RED`.
  - It becomes `PASS` only when its test passed, every step it declared or
    ran is `PASS`, and it made at least one public wire exchange, meaning a
    complete HTTP response through the client.
  - Otherwise it is `RED` with every reason: a failed step, a declared step
    that never ran, no public exchange, a skip, a panic, or a failure
    outside the steps.
  - `NotRun(id, reason)` sets the reason of a cell that did not run.
  - A cell whose subtest `go test` does not start (excluded by `-run`, or
    after `-failfast`) stays `NOT_RUN` with that reason.
- **Steps.** `Cell.Declare` predeclares steps. `Cell.Step` runs one as a
  subtest. A failed step ends the cell, and the rest stay `NOT_RUN`. Cells
  and steps never call `t.Parallel`. A step whose subtest does not start
  (`-run` or `-failfast`) is `NOT_RUN` with that reason and ends the cell,
  which is then `RED`: a cell runs all its steps.
- **Redaction.** Every line and every `cells.json` write passes through the
  recorder's redactor. Changes to whole lines are logged in
  `redactions.jsonl`.
- **Secret scan.** `Scan` and `ScanSecrets` read every file of the
  directory, plus the PostgreSQL fixture evidence of the engine and any
  extra files. Each file is scanned raw line by line and then as JSON; every
  string, and every string that decodes as base64 (the wire bytes), is
  scanned decoded. A scan reports registered literals, credential fields
  whose value is not the placeholder, Plug API keys, bearer credentials and
  connection URLs. A hit names the file, line, view and rule, never the
  secret. The recorder scans its directory at the end of its test and fails
  the test on any hit.

## Wire client

`NewClient(recorder, baseURL, httpClient)` accepts only
`http://<loopback IP>:<port>`. Its default HTTP client uses no proxy,
follows no redirects and does no compression.

- **Sending.** `Send` posts exact caller bytes to `POST /rpc/v1` with
  `Plug-RPC: 1`, `Content-Type: application/json` and, with a credential,
  `Authorization: Bearer <token>`. `Call` builds the bytes with `Request`
  (id `<cell>/<step>`, `_meta` from `Meta`). `Resend` sends an earlier
  exchange's bytes again, optionally with a re-issued credential.
- **Recording.** Headers are never recorded. Every token sent is registered
  with the redactor first.
- **Exchange.** It holds the exact request and response bytes, the HTTP
  status, start and elapsed time, the parsed `result`, the `error` and its
  `error.data.code`, and `Replayed`. `Replayed` comes only from the
  top-level `"_meta":{"replayed":true}` member; the owner skeleton read
  `_meta` from inside `result`, which was a bug. Transport and decode
  failures are reported in the exchange.
- **Credential.** It keeps its token unexported and never formats or
  marshals it. `TokenParam()` returns a request parameter value that
  encodes as the token, for redaction controls that put a credential inside
  a request body (cell H4). It formats as the placeholder; the recorder has
  registered the token, so every copy is redacted in evidence.
  `Authorize(req)` sets `Authorization: Bearer <token>` on an outgoing
  request. It is for transport code outside the `Client`, such as a watch
  transport opening its stream; the token is never formatted or returned.
- **Helpers.** `Key(label)` is the hex SHA-256 of the label, a valid
  idempotency key. `OutcomeProblems`, `RequireOK` and `RequireErrorCode`
  check the HTTP status and the typed error code. An unexpected error is
  named with its code, message, retryable flag, trace ID, elapsed time and
  attempt, and why a time-limit refusal was not resent. `ReplayProblems`
  (and `RequireReplay`) names an error response the same way instead of
  comparing bytes against it.
- **Transient time-limit refusals.** On a loaded host the stock
  composition answers some requests `authz_unavailable` (HTTP 200) or
  `authn_unavailable` (HTTP 503), both retryable. The owner's and the
  review's per-request diagnostics (instrumented builds, 2026-12-03) traced
  every refusal they instrumented to a fixed time limit expiring: a chain
  component's budget (`internal/core/authz` `Chain.budget`, 50 ms by
  default), the Writer's fixed 100 ms authorize stage
  (`internal/core/pipeline` `Writer.authorize`), or the 50 ms
  authentication provider limit. The wire carries no server-side cause
  (every `authz_unavailable` source answers the same shape), so for any
  other refusal the cause is unconfirmed and that expiry only suspected.
  - A client from `NewClient` sends every call once. The host's client
    (`Host.Client`, and every query helper through it) resends a refusal
    with the exact same bytes (same JSON-RPC id and idempotency key), at
    most `HostConfig.TransientAttempts` sends in all (default
    `DefaultTransientAttempts`, 6), with a backoff of 50 ms times the
    attempt.
  - It resends only a refusal that `ClassifyTransient` calls retryable:
    the code with its HTTP status, `retryable: true`, no hint, no details,
    no result, no replay marker, and an elapsed time in
    `[TransientMinElapsed, TransientMaxElapsed)` = [50 ms, 5 s). A sooner
    answer cannot be such an expiry; a later one is a stall and surfaces.
  - It proves each refused attempt changed nothing: a readback digest
    before every send and after a refusal must agree (`ZeroWriteProblems`),
    and the storage lease must not be lost (a past renewal error is only
    recorded). Otherwise it stops and returns the refusal.
  - Every send is a `wire.jsonl` line. Each time-limit refusal is a
    `transient-refusal` note (`TransientNote`: step, sequence, attempt,
    code, trace ID, elapsed time, window, digest marks, lease, decision,
    and the cause "unconfirmed"); the ones in the window count in the
    cell's and step's `transient_refusals`, so load-induced refusals stay
    visible rather than hidden. The returned exchange carries the earlier
    refusals in `Refused`, its `Attempt`, and in `Retry` why a refusal was
    not resent (`exhausted: ...`, `stopped: ...`, `not retried: ...`).
  - A call that expects a time-limit refusal sends with
    `WithoutTransientRetry(ctx)`; `OutcomeProblems` refuses such an
    expectation on an exchange the client resent. A host that must record
    every refusal as it came sets `TransientAttempts: 1`.

## Host

`OpenHost(t, engine, recorder, cell, HostConfig{})` opens one disposable
fixed-policy host on a fresh store location and closes it at the end of
`t`. `NewHost(ctx, ...)` is the explicit form; its caller closes the host.
Call `OpenHost` on the goroutine of `t`; inside a recorder cell that is the
cell's test, so one host spans the cell's steps.

- **Open.** The host opens the store, acquires its lease and renews it in
  the background every `driver.LeaseRenewEvery`; the drivers do not renew
  the 10 s lease themselves. `LeaseStatus` reports the epoch, loss, renewals
  and the first renewal error.
- **Seeding.** The store must be fresh (head 0). One `conformance.Seed`
  changeset by `system:v1-configuration` creates the protected
  configuration: the ontology source (`ontology/v1-host`, default
  `{Base: ontology.DefaultDocument()}`), the lifecycle policy
  `lifecycle-policy/v1-host` with exact grants (`CloseGrant`) when
  `InstallLifecycle` is set, and any caller `Records` (for example the V1
  edition-2 extension document). The store is then at head 1 with no
  receipt. Workload kinds such as `bead` are refused: workload is written
  only through the public route. A host is never re-seeded.
- **Ontology.** On every bind the protected records are read from a reader
  pinned to the head, and the `Ontology` hook compiles the installed catalog
  from them. The default, `CompileOntology`, uses
  `service.CompileStoredOntology`.
- **Facts.** `HostFacts` gives one active project `v1-project` and an
  involved grant on it for each principal with `ProjectGrant`: by default
  only the owner. `HostConfig.Facts` edits them once, at open.
  `Host.ReplaceFacts` replaces them through the bound `MutableFacts`, which
  commits one ACL revision; later binds use the replaced facts.
- **Principals and credentials.** `DefaultPrincipals`:

  | Role | Principal | Grant |
  |---|---|---|
  | owner | User `user:v1-owner` | involved on the project |
  | worker | Agent `agent:v1-worker`, sponsor `user:v1-owner` | none |
  | reader | User `user:v1-reader` | none |
  | verifier | Service `service:v1-ci-verifier` | none |
  | outsider | Agent `agent:v1-outsider`, sponsor `user:v1-outsider` | none, nor for its sponsor |

  An `Issuer` (default `NewAPIKeys`, a fresh `authnapikey` ring) issues one
  credential per principal at open and at every reopen.
  - The issuer is created before the composition, and its provider goes
    into `authzrpc.Config`.
  - Its credentials are issued after `Compose` and before the listener
    serves, so an issuer may use what `Compose` built for the bind (for
    example the principal registry of the presence composition).
  - Every token is registered with the recorder's redactor before any
    request can send it. Evidence carries only role, principal and
    `credential_sha256`.
  - `Host.Credential(role)` panics for an unknown role, so a typo never
    sends an unauthenticated request silently.
  - An issuer may have no provider only when `Compose` installs the
    authentication itself. `config.Provider` is then nil, and
    `WrapProvider` is not applied. Without `Compose`, such an issuer is
    refused before anything is served.
- **Composition.** Every bind runs these steps, in order:
  1. A loopback listener. Its URL is known before any hook runs.
  2. The installed catalog.
  3. At open and reopen only, a new issuer.
  4. Fresh `MutableFacts`.
  5. A fresh views extension when `MountViews` is set, then fresh
     extensions from the `Extensions` factory.
  6. The issuer's provider, wrapped by `WrapProvider`.
  7. `authzrpc.Config` with `Hierarchy`, the `DefaultProject`, the tracked
     ontology audit, the installed catalog and a stable 64-byte
     `CursorKey`. The lifecycle policy is added when installed.
  8. `Configure` makes the last edit.
  9. `Compose` builds the composition. The default is `authzrpc.New`.
     Constructors that wrap `authzrpc.New` plug in here: the fence owner,
     and the presence and fence composition.
  10. At open and reopen only, the credentials.
  11. `Watch` mounts a watch transport.
  12. `WrapHandler` wraps the handler outermost.

  Nothing is served until every step has succeeded.
- **Transport.** The transport admits only authenticated requests once a
  provider is installed, `server.hello` included: a request without a
  bearer gets HTTP 401 `unauthenticated`.
- **Lifecycle.**
  - Every `Close`, `Reopen` and `Rebind` first ends the current bind, in
    this order:
    1. It stops keep-alives and the listener, so no new request arrives.
    2. It runs `Composed.Close` while requests may still be active. A
       stream the composition serves, such as the fence owner's watch,
       therefore ends because the composition closed, not because its
       client gave up.
    3. It cancels the bind's lifetime context.
    4. It waits for active requests. A request still active after
       `HostConfig.CloseGrace` (default `DefaultCloseGrace`, 3 s) has its
       connection closed by the harness. A `host-unbind-forced` note
       records the generation, route, grace and number of active
       connections, so a stream cut by the harness is never mistaken for
       one the composition ended.
  - `Close` then stops the renewal, releases the lease and closes the
    store.
  - `Reopen` is a cold restart on the same location. It checks the store
    identity and never re-seeds. A new issuer re-issues credentials for the
    same principals, so the previous keys are refused. The cursor key stays
    the same.
  - `Rebind` replaces the composition on the same store and lease and keeps
    the credentials.
  - The bind's client resends transient time-limit refusals under
    `TransientAttempts` (see "Wire client"); the `host-config` note records
    the attempt limit and the window.
  - Edits passed to `Reopen` or `Rebind` may change the hooks. An edit that
    changes the seeding or identity fields is refused.
- **Evidence.**
  - `engines.jsonl` gets the engine identity at open.
  - `notes.jsonl` gets a `host-config` note (configuration and its digest)
    and one `host-bind` note per bind: stored records with revisions and
    hashes, lease epoch, head, facts digest and credential hashes.
  - `hosts.jsonl` gets every open, reopen, rebind and close with route,
    listen address, store identity and `config_sha256`.
  - `Host.Digest` records labelled readback digests.
- **Watch.** `Host.Watch` returns the mounted `WatchTransport`, or
  `ErrWatchNotMounted` when `HostConfig.Watch` is unset. See "Watch hook"
  below.

## Query helpers

The V0 fixed-policy reads every V1 host repeats. Each helper sends one call
through the host's public route with the `Client`, so the exchange is
evidence of the cell, and returns the parsed value, the `Exchange` (for
digest and replay assertions) and an error.

| Helper | Call | Result |
|---|---|---|
| `Q4Page(..., limit, cursor)` | `bead.ready {limit, cursor}` | `ReadyPage`: items, `nextCursor`, `asOf` |
| `Q4Pages(..., limit, maxPages)` | `bead.ready` pages labelled `<step>.page<n>`, following `nextCursor` | every page; refuses a bead repeated across pages, a repeated cursor, and a walk longer than `maxPages` |
| `Q6Count` | `bead.ready {countOnly:true}` | `ReadyCount` without groups |
| `Q6Grouped` | `bead.ready {countOnly:true, groupByType:true}` | `ReadyCount` with object-form groups that add up to the count; only a typed-scope host serves it (pass `meta.Scope`), and the unmarked fixed host refuses it as `invalid_params` (`unknown parameter "groupByType"`) |
| `Q6ViewSummary(..., filter)` | `view.run {definition:{filter, fields:[], groupBy:["type"]}}` | `ViewSummary`: array-form groups, the CP7 Q6 grouped count (decision #20's type summary); needs `MountViews` |
| `Q5ClaimNext(..., resources)` | `bead.claimNext {filter:{resources}}` | `Claim`: the ClaimResult (results, lease, the claimed record's lease principal) or the cataloged JSON `null`; fills an empty idempotency key with `Key("<cell>/<step>")` and an empty return shape with `full` |

- **Errors.** Anything but HTTP 200 with a well-formed result is a
  `*QueryError` with the method, step, sequence, HTTP status, the typed
  `error.data.code` of a refusal (`RefusalCode(err)`) and the problems.
- **Strict parsing.** `ParseReadyPage`, `ParseReadyCount`,
  `ParseViewSummary`, `ParseGroups` and `ParseClaim` check the catalog
  shapes: required members, no unexpected member, no repeated member,
  nonnegative integers, unique bead IDs and group keys, empty `items` on
  counts, no elided (incomplete) group, and a claim record with the result's
  ID. A page parser refuses a count result and the reverse, and each count
  parser accepts only its own groups form (object for `bead.ready`, array
  for `view.run`).
- **No expectations.** A helper never asserts which beads or counts come
  back; the cell does.
- **View query grammar.** `view.run` queries are equality clauses joined by
  `AND`; select several types with `ViewFilter.Types`.
- **Discovery.** `rpc.methods` is filtered per principal: the User owner
  sees the read methods (the views included) but not `bead.claimNext`.

The unit tests parse observed wire samples copied verbatim from this
leaf's go-test evidence (attempts 3, 57 and 63; see `query_test.go`).

## Views extension

`NewViewsExtension(cursorKey)` (or `NewViewsExtensionWith(ViewsConfig)`) is
an `authzrpc.HostExtension` that binds `view.run` and `view.explain` on the
fixed composition, the V0 CP7 Q6 composition:

- `viewops` over the composition's store and lease;
- `AuthorizeRead` is the guarded service's `bead.get` (`GuardedService.Get`),
  so a view row is visible exactly when `bead.get` would return it;
- `AuthorizeReadBatch` is `GuardedService.AuthorizeReadBatch`, the count
  and type-summary path;
- parent references go through the fixed checker
  (`viewrpc.NewParentProjectionConfig`);
- `viewrpc.BindWithConfig` signs view cursors with the host cursor key
  (at least 32 bytes), so they survive a `Reopen`.

An instance binds once; a second `BindHost` on it is refused, because its
view service belongs to one composition. A registry that already binds a
view method refuses both (`duplicate handler`) without registering either.
`HostConfig.MountViews` creates a fresh instance on every bind, ahead of
the `Extensions`. Without `ViewsConfig.Views` saved views are
unconfigured: `view.explain` and a `view.run` by `viewId` are refused
`not_found`. On the stock host without `MountViews`, `view.run` is
`method_not_found`.

## Watch hook

The stock fixed composition serves HTTP JSON only. On the integrated host,
the fence owner serves the watch stream in its own handler.
`HostConfig.Watch` then returns that handler unchanged, plus a transport
that subscribes and reads the stream; see `COMPOSITION.md` section 4 in
`internal/integration/v1vertical`.

- `WatchMount(ctx, BindContext, composition, handler)` returns a
  `WatchTransport` and the handler to serve.
- `WatchTransport.Open(ctx, WatchRequest)` receives the cell, step,
  credential and parameters. A transport that subscribes over JSON-RPC
  sends that call through `NewClient(BindContext.Recorder,
  BindContext.URL, nil)` under the request's cell and step.
- `Host.OpenWatch(ctx, step, cred, params)` opens a stream on the current
  bind and records every frame in `watch.jsonl`: frame sequence, redacted
  frame bytes (base64) and the SHA-256 of the original bytes. A redacted
  frame is logged in `redactions.jsonl`; the open and the close are notes
  (`watch-open`, `watch-close`). Frames are not JSON-RPC exchanges and
  never count as a cell's public exchange.
- Without a mounted transport, `Host.Watch` and `Host.OpenWatch` return
  `ErrWatchNotMounted` and record nothing.
- A stream may stay open across `Close`, `Reopen` or `Rebind`. The
  composition's close ends it (see "Lifecycle" above), and the cell can then
  read the end of the stream. v1host never closes the client side of a
  stream for the cell.

## Running

- Unit tests (SQLite, pure logic, an httptest JSON-RPC stub and SQLite
  hosts on loopback; no container, not acceptance cells):
  `go test ./internal/integration/v1host/`.
  They point `TEST_UNDECLARED_OUTPUTS_DIR` at a temporary directory. The
  recorder lifecycle test runs the test binary again as a child process,
  because its deliberately `RED` cells must fail a test.
  - The transient resend tests (`transient_test.go`) answer synthetic
    time-limit refusals, from a scripted stub with a fake digest guard and
    from a handler wrapper in front of a real SQLite host, to exercise the
    classification, the zero-write proof, the exact resend and the
    evidence deterministically. They are harness tests, not cells.
  - The fixture start and reaper tests (`fixture_start_test.go`) use a
    fake Docker CLI written into a temporary directory. The code under test
    gets a `PATH` holding only that fake plus `sleep` and `date`, so no
    Docker daemon is reached.
  - `TestRunWithPostgresGuardsTheStart` runs the start sequence in a child
    process and sends it SIGTERM while the fixture waits for readiness.
- Live fixture and engines: `internal/integration/v1vertical`, with
  `PLUG_TEST_CONTAINER_LABEL` and an absolute `TEST_UNDECLARED_OUTPUTS_DIR`
  set.
