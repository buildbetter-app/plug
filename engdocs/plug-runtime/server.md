# Shared Plug server

Source: **`463881cec205e6cd3e5b85d1bac7d4018a153d5f`**;
[guide scope](README.md#snapshot-and-package-boundaries). This guide covers
the runnable command in [`internal/cli/server.go`](../../internal/cli/server.go)
and the composition/configuration owned by
[`internal/server/composition`](../../internal/server/composition/config.go).

## Start a server

`plug server` starts the shared HTTP server described by
`.plug/config.yaml` in the current workspace. The file is required; a missing
file is a configuration refusal, not a request to start a disposable server.
The command prints the bound endpoint to stdout and stays running until it
receives SIGINT or SIGTERM.

```sh
plug server
```

For a disposable loopback server with the embedded UI, use the explicit local
mode:

```sh
plug server --local
```

Local mode always uses memory storage, binds an ephemeral loopback address and
serves `/ui/`. It prints this warning to stderr during startup:

```text
warning: memory storage is disposable; data is discarded when this server exits
```

The normal CLI's `plug --memory` option is a different in-process mode: it
starts no listener or UI and prints `warning: memory storage is disposable; all
data is discarded when this process exits`. Use either mode only when losing
the store at shutdown is acceptable.

## Select storage and listener settings

The server form of `.plug/config.yaml` accepts flat keys or one nested section
level. The supported settings are:

| Setting | Values and behavior |
| --- | --- |
| `driver` or `storage.driver` | `memory` (the default), `sqlite`, or `postgres`/`postgresql`. Memory must not have a DSN; the durable drivers require one. |
| `dsn` or `storage.dsn` | A local SQLite file path or a pgx PostgreSQL DSN. The server passes the value to the selected driver. |
| `listen`/`address` or `server.listen`/`server.address` | A literal host and port. The default is `127.0.0.1:0`, which selects an ephemeral loopback port. |
| `project` or `server.project` | The default project for requests; the default is `default`. |
| `ui` or `server.ui` | `true` or `false`; the default is `true`. Set `false` to omit the embedded UI route. |
| `rollback_window` or `server.rollback_window` | `true` or `false`; the default is `false`. When enabled, the common write boundary refuses newly created user-content kinds that have no actual reverse Beads mapping, naming the offending kind in a typed `unsupported` error. Canonically mapped kinds remain allowed, and operational receipts/audit metadata remains allowed and is reported as rollback loss. |
| `ontology.source` | An existing protected branch-zero ontology ID such as `ontology/workspace`. Startup validates the installed source before admitting RPCs. |
| `authority` or `server.authority` | The ledger's lowercase DNS name, for example `plug.example.com`. It identifies this process's node URLs. |
| `tls.cert_file`, `tls.key_file` | The PEM certificate chain and private key for direct HTTPS. Configure both files. The certificate must cover the configured authority. |
| `auth.mode` | Defaults to `anonymous`. To verify issued OIDC sessions, use `authenticated` and configure `auth.oidc_file`. |
| `auth.oidc_file` | A JSON file containing the public OIDC provider settings. Sessions use this process's SQLite or PostgreSQL store. Relative TLS and OIDC file paths resolve beside `.plug/config.yaml`. |

An administrator can select an existing installed ontology with
`ontology.source: ontology/<id>` (or a nested `ontology` / `source` map).
This is a protected branch-zero identity, not a document, executable binding
or permission grant. Startup loads its current durable revision and refuses
missing, malformed, wrong-kind or uncompilable sources before admitting RPCs.
Omitting the key retains the default ontology. The file cannot install a
source; its initial publication belongs to an explicit authorized write/init
lifecycle. Hosts with plugin validators must provide their actual validating-pre
inventory through `composition.Config`; YAML does not register plugins.

With a configured authorization chain, installed ontology reads require the
current read adapter and protected `ontology.apply` remains unavailable until
its separate policy revalidation capability exists. Ordinary Writer authority
does not grant protected apply. Hosts exposing event reads under policy must
supply `composition.Config.EventAuthorization`, covering ordinary images and
all condition-notice resources. Missing capability with configured policy
keeps `event.list` unadvertised.

`rollback_window` is a server-wide, common write-admission control. Leave it
disabled for ordinary operation. On switch day, the operator prepares the
configuration with `rollback_window: true` before admitting switch traffic;
this branch only documents that change and never activates it. After the
prepared rollback window closes, the operator prepares the matching
`rollback_window: false` configuration and restarts through the
normal host control plane. The setting does not change authorization, CAS,
lifecycle, transaction atomicity, or receipt/audit admission.

Hosts with additional reverse mappings supply `composition.Config.ReverseConverter`.
This concrete converter requires executable record transformations to canonical
Beads content; a kind label cannot authorize a write. Composition shares it
with both write guards and `Runtime.ConvertReverse` for detached inventory
conversion. A nil converter
uses the canonical built-ins, and native workflow runs/items remain refused
while the window is enabled. YAML and RPC cannot register conversions. Custom
mappings still undergo source census and canonical output validation; they do
not broaden the archive loader or restore contract.

For example, a persistent SQLite server can use:

```yaml
driver: sqlite
dsn: .plug/server.db
listen: 127.0.0.1:8080
project: local
ui: true
auth:
  mode: anonymous
```

To serve a ledger behind a hostname-routing proxy, bind its process to a
private network address, configure its DNS authority, and use TLS on the
backend connection. Configure the proxy to verify the backend certificate
and preserve the public Host header. Several ledgers can use separate ports
and DNS names on the same machine. For example, these settings can accompany
the SQLite configuration above.

```yaml
listen: 10.0.1.6:8443
authority: plug.example.com
tls:
  cert_file: ledger-chain.pem
  key_file: ledger-key.pem
auth:
  mode: authenticated
  oidc_file: issuer.json
```

The OIDC file names the existing issuer and its provisioned users.

```json
{
  "issuer": "https://id.example.com",
  "clientId": "plug",
  "redirectUri": "https://login.example.com/callback",
  "authorizationEndpoint": "https://id.example.com/authorize",
  "tokenEndpoint": "https://id.example.com/token",
  "jwksUrl": "https://id.example.com/keys",
  "users": {"reader-subject": "user:reader"}
}
```

An existing trusted OIDC login integration must issue an unexpired Plug core
session in this ledger. The stock server verifies that session on each
authenticated read. After node-identity migration, opening
`https://plug.example.com/<id-or-slug>` presents the token form.

Memory is explicit when it is selected in the server config, although
`plug server --local` is the simpler disposable path:

```yaml
driver: memory
listen: 127.0.0.1:0
```

A PostgreSQL-backed server uses a real pgx DSN and keeps its durable state in
the selected database:

```yaml
driver: postgres
dsn: 'postgres://plug_user@db.example/plug?sslmode=require'
listen: 127.0.0.1:8080
ui: false
```

Keep credentials out of committed configuration and replace the example DSN
with the operator's protected value. SQLite paths are opened as local files;
the parent directory must already be usable by the process. PostgreSQL
initialization requires a role that can create Plug's private schema. Unknown,
duplicate, malformed and ambiguous YAML settings fail closed, and startup
errors redact the configured DSN.

The server and client forms of `.plug/config.yaml` are intentionally separate:

| Command | Configuration shape |
| --- | --- |
| `plug server` | `driver`/`dsn`/`listen`/`project`/`ui` and the nested aliases above. |
| `plug` client mode | `server: URL`, `storage: sqlite` with an optional local `path`, or the equivalent top-level `driver`/`path` shorthand; see [CLI](cli.md#local-storage-and-client-configuration). |

After starting a server, point the CLI at the printed endpoint explicitly or
through `PLUG_SERVER`; do not expect the client parser to reinterpret a server
DSN as a local CLI configuration.

## Use the remote CLI

The client sends the same JSON-RPC bytes as local mode to `/rpc/v1`:

```sh
PLUG_SERVER=http://127.0.0.1:8080 \
  plug --project local --json ready

plug --server http://127.0.0.1:8080 --project local --json \
  create --title "First bead"
```

Use `PLUG_TOKEN` only when a separately composed authenticated server issued a
bearer credential. An anonymous server admits loopback requests without a
token; supplying a token to it is an authentication failure. Full command,
retry and cancellation behavior is in the [CLI guide](cli.md), and transport
admission limits are in [RPC and HTTP](rpc-http.md).

SQLite and PostgreSQL preserve beads, history, receipts and other durable store
state when the server is stopped and started again with the same configuration.
Memory state ends with the process. The server's active lease, collaboration
sessions, presence, watches, API-key ring and generated cursor signing key are
runtime state; after a restart, clients must reconnect, open a new
collaboration session when needed and obtain fresh cursors.

## Identity and session boundaries

The runnable CLI server defaults to anonymous authentication. Anonymous mode
is loopback-only and has no network override. The unverified `_meta.agent`
label can scope leases and idempotency, but it is not an identity or
authorization claim. The standalone command does not expose a login route,
cookie session or CORS browser flow.

Bearer API keys and `plg_s_` core-session tokens are accepted only when a host
has composed the corresponding authentication provider. An ordinary API key
identifies the admitted request but never proves interactive human presence. A
valid `plg_s_` token is a live `CoreSession` reference issued after verified
interactive login. The `RequireInteractiveUser` check uses that session as
interactive proof and rechecks current revocation and expiry on every call.
A standalone HTTPS process selects its existing OIDC provider and certificate
through the operator settings above.

There are two separate uses of “session”:

- `plug ... session` reads one JSON command array per stdin line. It is a CLI
  stream and does not allocate a server collaboration session.
- RPC `session.open`/`session.close` creates a live collaboration session for
  presence and watch ownership. It is process-local, expires, and is cleared
  when the server restarts. A bearer authentication session, when a host
  provides one, is a separate credential authority.

The server's authenticated identity is stamped by the HTTP admission layer;
caller-supplied actor fields cannot replace it. See the [HTTP admission
boundaries](rpc-http.md#http-admission-and-limits) and the
[collaboration session contract](../../internal/server/collab/README.md) for
the corresponding limits and expiry rules.
