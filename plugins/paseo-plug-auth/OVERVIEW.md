# Plug agent identity

The daemon provisions a Plug v2 agent principal on interactive open. It links the principal to the active parent agent, or to the configured human sponsor when the parent has no active Plug principal. The Plug identity panel shows the recorded delegation and expiry. Its role controls rotate the key, and Revoke disables the principal. Close and archive also revoke it.

In the plugin's host settings, configure the Plug server URL, space ID, absolute path of a daemon-owned mode 0600 provisioner key file, and active human sponsor ULID. Choose a default role and token lifetime, then enable provisioning. Remote servers require HTTPS. The default server is `http://127.0.0.1:7789`, the default space is `buildbetter-eng`, and worker keys last 12 hours by default.

Each agent launch receives `PLUG_SERVER`, `PLUG_SPACE`, and `PLUG_TOKEN_FILE`. Read the token file at request time so a running agent sees a replacement immediately. For clients that accept a bearer only through the environment, use `PLUG_TOKEN="$(cat "$PLUG_TOKEN_FILE")" plug …` for that invocation. The `plug_identity` agent tool returns identity metadata. Credential files and recovery records live under `$PASEO_HOME/plug-auth` (default `~/.paseo/plug-auth`). File permissions protect credentials across Unix accounts. Agents with unrestricted access to the daemon's Unix account share its filesystem privileges.

An optional workspace metadata field `plug.projectId` supplies the Plug project node ULID. A Paseo project ID that is already a ULID can also be used. Project assignment uses `lead` for coordinators, `worker` and `reviewer` for those roles, and omits the optional edge property for observers. Observers can read nodes, edges and blobs. Other roles receive scoped graph and plugin command caveats, subject to Plug authorization.

Every key is bound to its actor, principal node, space and expiry. If the server loses the mint response, the broker attempts to deactivate the principal and holds replacement until the possible key expires. Keep the original provisioner file available to revoke credentials after changing the target space or server. Disabling provisioning stops new launches from receiving credentials. Existing credentials can still be revoked from the panel or by close/archive.

Requires Paseo 0.18.2 or later and a POSIX daemon host. The settings screen and agent panel use React Native on web, desktop and mobile.
