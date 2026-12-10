use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use plug_cli::{PlugClient, client::BlobReceipt};
use plug_model::Digest;
use serde_json::{Value, json};

use crate::{
    Result,
    args::*,
    graph::{self, array, compact, create, nodes, project_id},
};

fn read_json(path: &Path) -> Result<Value> {
    let file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(serde_json::from_reader(file).map_err(|e| format!("{}: {e}", path.display()))?)
}

fn require_live(dry: bool, method: &str) -> Result<()> {
    if dry {
        return Err(format!("{method} does not support --dry-run").into());
    }
    Ok(())
}

async fn plugin(
    client: &PlugClient,
    plugin_id: &str,
    name: &str,
    params: Value,
    dry: bool,
) -> Result<Value> {
    Ok(client
        .plugin_command(plugin_id, name, compact(params), dry)
        .await?)
}

async fn transition(client: &PlugClient, t: Transition, dry: bool) -> Result<Value> {
    if t.patch.as_ref().is_some_and(|p| !p.is_object()) {
        return Err("--patch must be a JSON object".into());
    }
    plugin(
        client,
        "std.state_machine",
        "transition",
        json!({"node_id":t.id,"action":t.action,"reason":t.reason,"patch_fields":t.patch}),
        dry,
    )
    .await
}

async fn update(
    client: &PlugClient,
    kind: &str,
    id: &str,
    fields: Value,
    dry: bool,
) -> Result<Value> {
    let fields = compact(fields);
    if fields == json!({}) {
        return Err(format!("{kind} update needs at least one field").into());
    }
    let node = graph::get(client, kind, id).await?;
    Ok(client
        .tx_apply(
            json!({"ops":[{"op":"patch_node","target":node["id"],"fields":fields}]}),
            dry,
        )
        .await?)
}

async fn project(client: &PlugClient, cmd: Project, dry: bool) -> Result<Value> {
    match cmd {
        Project::Create {
            name,
            parent,
            human_manager,
            agent_manager,
        } => {
            create(
                client,
                "project",
                json!({"name":name,"archived":false}),
                &[
                    ("parent_project", parent),
                    ("human_manager", human_manager),
                    ("agent_manager", agent_manager),
                ],
                dry,
            )
            .await
        }
        Project::Update { id_or_alias, name, description, status_note, status_health } => {
            update(client, "project", &id_or_alias, json!({"name":name,"description":description,"status_note":status_note,"status_health":status_health}), dry).await
        }
        Project::List => Ok(json!(nodes(client, "project").await?)),
        Project::Get { id_or_alias } => graph::get(client, "project", &id_or_alias).await,
    }
}
async fn milestone(client: &PlugClient, cmd: Milestone, dry: bool) -> Result<Value> {
    match cmd {
        Milestone::Create { project, name, due } => {
            create(
                client,
                "milestone",
                json!({"name":name,"due_at_ms":due,"state":"planned"}),
                &[("in_project", Some(project_id(client, &project).await?))],
                dry,
            )
            .await
        }
        Milestone::Update {
            id,
            name,
            description,
            summary,
        } => {
            update(
                client,
                "milestone",
                &id,
                json!({"name":name,"description":description,"summary":summary}),
                dry,
            )
            .await
        }
        Milestone::List { project } => Ok(json!(
            graph::members(client, nodes(client, "milestone").await?, project, None).await?
        )),
    }
}

async fn task(client: &PlugClient, cmd: Task, dry: bool) -> Result<Value> {
    match cmd {
        Task::Create {
            title,
            project,
            milestone,
            owner,
            fields,
        } => {
            let fields = json!({"title":title,"kind":fields.kind.as_deref().unwrap_or("task"),"priority":fields.priority.unwrap_or(2),
                "description":fields.description,"labels":fields.label,"state":"open"});
            create(
                client,
                "task",
                fields,
                &[
                    ("in_project", Some(project_id(client, &project).await?)),
                    ("in_milestone", milestone),
                    ("owned_by", owner),
                ],
                dry,
            )
            .await
        }
        Task::List {
            project,
            milestone,
            state,
        } => {
            let mut rows = nodes(client, "task").await?;
            if let Some(state) = state {
                rows.retain(|n| n["fields"]["state"] == state);
            }
            Ok(json!(
                graph::members(client, rows, project, milestone).await?
            ))
        }
        Task::Get { id_or_alias } => graph::get(client, "task", &id_or_alias).await,
        Task::Update {
            id,
            title,
            fields,
            clear_labels,
        } => {
            let labels = (clear_labels || !fields.label.is_empty()).then_some(fields.label);
            let patch = compact(
                json!({"title":title,"kind":fields.kind,"priority":fields.priority,"description":fields.description,"labels":labels}),
            );
            if patch == json!({}) {
                return Err("task update needs at least one field".into());
            }
            Ok(client
                .tx_apply(
                    json!({"ops":[{"op":"patch_node","target":id,"fields":patch}]}),
                    dry,
                )
                .await?)
        }
        Task::Transition(t) => transition(client, t, dry).await,
        Task::Link(l) => apply_link(client, l, "link_edge", dry).await,
        Task::Unlink(l) => apply_link(client, l, "unlink_edge", dry).await,
    }
}

async fn apply_link(client: &PlugClient, l: Link, op: &str, dry: bool) -> Result<Value> {
    let op = graph::edge_op(op, &l.from, &l.kind, &l.to);
    Ok(client.tx_apply(json!({"ops":[op]}), dry).await?)
}

async fn release(client: &PlugClient, cmd: Release, dry: bool) -> Result<Value> {
    match cmd {
        Release::Create {
            version,
            env,
            sha,
            promoted_from,
            owner,
        } => {
            create(
                client,
                "release",
                json!({"version":version,"environment":env,"git_sha":sha,"state":"draft"}),
                &[("promoted_from", promoted_from), ("owned_by", owner)],
                dry,
            )
            .await
        }
        Release::List => Ok(json!(nodes(client, "release").await?)),
        Release::Transition(t) => transition(client, t, dry).await,
    }
}

fn choice_schema(options: &[String], recommended: Option<&str>) -> Result<Value> {
    let mut choices = Vec::new();
    let mut keys = std::collections::BTreeSet::new();
    for option in options {
        let mut parts = option.splitn(3, ':').map(str::trim);
        let (Some(key), Some(label), Some(description)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err("--option needs key:Label:Description".into());
        };
        if [key, label, description].contains(&"") || !keys.insert(key) {
            return Err("--option needs a unique key and nonempty label and description".into());
        }
        let mut item = json!({"const":key,"title":label,"description":description});
        if recommended == Some(key) {
            item["recommended"] = json!(true);
        }
        choices.push(item);
    }
    if recommended.is_some_and(|key| !keys.contains(key)) {
        return Err("--recommended must name an option key".into());
    }
    Ok(json!({
        "type":"object", "required":["choice"], "additionalProperties":false,
        "properties":{
            "choice":{"type":"string","oneOf":choices},
            "notes":{"type":"string"}
        }
    }))
}

async fn obligation(client: &PlugClient, cmd: Obligation, dry: bool) -> Result<Value> {
    let (name, params) = match cmd {
        Obligation::Open {
            target_id,
            policy,
            digest,
            prompt,
            response_schema,
            option,
            recommended,
        } => {
            let response_schema = if option.is_empty() {
                response_schema
            } else {
                Some(choice_schema(&option, recommended.as_deref())?)
            };
            (
                "obligation.open",
                json!({
                    "target_id": target_id,
                    "policy_key": policy,
                    "sealed_digest": digest,
                    "prompt": prompt,
                    "response_schema": response_schema
                }),
            )
        }
        Obligation::Dismiss {
            id,
            ids,
            epoch,
            reason,
            note,
            superseded_by,
        } => {
            if (reason == "superseded") != superseded_by.is_some() {
                return Err(
                    "--superseded-by is required exactly when the reason is superseded".into(),
                );
            }
            let item = |id: String| {
                compact(json!({"obligation_id":id,"expected_epoch":epoch,
                "reason":reason,"note":note,"superseded_by":superseded_by}))
            };
            let params = if let Some(id) = id {
                item(id)
            } else {
                if ids.len() > 50 {
                    return Err("--ids accepts at most 50 obligations".into());
                }
                json!({"items":ids.into_iter().map(item).collect::<Vec<_>>()})
            };
            ("obligation.dismiss", params)
        }
        Obligation::Attest {
            ob_id,
            epoch,
            outcome,
            evidence,
            response,
            note,
        } => (
            "obligation.attest",
            json!({
                "obligation_id": ob_id,
                "expected_epoch": epoch,
                "outcome": outcome,
                "evidence_uri": evidence,
                "response": response,
                "note": note
            }),
        ),
        Obligation::NewEpoch {
            ob_id,
            digest,
            prompt,
            response_schema,
        } => (
            "obligation.new_epoch",
            json!({
                "obligation_id": ob_id,
                "sealed_digest": digest,
                "prompt": prompt,
                "response_schema": response_schema
            }),
        ),
        Obligation::List { pending } => {
            let mut rows = nodes(client, "_obligation").await?;
            if pending {
                rows.retain(|n| n["fields"]["status"] == "pending");
            }
            return Ok(json!(rows));
        }
    };
    plugin(client, "std.obligations", name, params, dry).await
}

async fn blob_command(
    client: &PlugClient,
    file: &Path,
    plugin_id: &str,
    name: &str,
    params: Value,
    dry: bool,
) -> Result<Value> {
    let bytes = fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    blob_bytes(client, bytes, plugin_id, name, params, dry).await
}

async fn blob_bytes(
    client: &PlugClient,
    bytes: Vec<u8>,
    plugin_id: &str,
    name: &str,
    mut params: Value,
    dry: bool,
) -> Result<Value> {
    let expected = BlobReceipt {
        digest: Digest::of_bytes(&bytes),
        size_bytes: bytes.len() as u64,
    };
    params["blob_digest"] = json!(expected.digest);
    if name == "artifact.attach" {
        params["size_bytes"] = json!(expected.size_bytes);
    }
    if dry {
        return Ok(
            json!({"dry_run":true,"upload":expected,"method":"plugin.command","params":{"plugin_id":plugin_id,"name":name,"params":compact(params)}}),
        );
    }
    let receipt = client.upload_blob(bytes).await?;
    if receipt.digest != expected.digest || receipt.size_bytes != expected.size_bytes {
        return Err("server blob receipt differs from uploaded file".into());
    }
    plugin(client, plugin_id, name, params, false).await
}

async fn surface(client: &PlugClient, cmd: Surface, dry: bool) -> Result<Value> {
    match cmd {
        Surface::List => Ok(json!(nodes(client, "_surface").await?)),
        Surface::Delete { id } => {
            plugin(
                client,
                "std.surfaces",
                "surface.delete",
                json!({"node_id": id}),
                dry,
            )
            .await
        }
        Surface::UpsertDeclarative { spec, id, target } => {
            let params = json!({
                "surface_kind": "declarative", "spec": read_json(&spec)?,
                "node_id": id, "scope_id": target
            });
            plugin(client, "std.surfaces", "surface.upsert", params, dry).await
        }
        Surface::UpsertBundle {
            file,
            bridge_methods,
            target,
            id,
            entry_path,
        } => {
            let params = json!({
                "surface_kind": "bundle", "bridge_methods": bridge_methods,
                "entry_path": entry_path, "scope_id": target, "node_id": id
            });
            blob_command(client, &file, "std.surfaces", "surface.upsert", params, dry).await
        }
    }
}

async fn snapshot_events(client: &PlugClient, mut after: u64) -> Result<Value> {
    let head = client.space_meta().await?["head_rev"]
        .as_u64()
        .ok_or("space metadata missing head_rev")?;
    let mut result = vec![];
    while after < head {
        let page = client.history_list(after, 100).await?;
        let entries = array(&page, "entries")?;
        if entries.is_empty() {
            break;
        }
        for entry in entries {
            let rev = entry["rev"].as_u64().ok_or("history entry missing rev")?;
            if rev <= after {
                return Err("history cursor did not advance".into());
            }
            if rev > head {
                return Ok(json!(result));
            }
            result.push(entry.clone());
            after = rev;
        }
    }
    Ok(json!(result))
}

async fn auth(client: &PlugClient, cmd: Auth, dry: bool) -> Result<Value> {
    require_live(dry, "auth.api_key")?;
    match cmd {
        Auth::Mint {
            actor,
            principal,
            ttl_ms,
            actions,
        } => {
            let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
            let expires = ttl_ms
                .map(|ttl| now.checked_add(ttl).ok_or("TTL exceeds timestamp range"))
                .transpose()?;
            let caveats = compact(json!({
                "allowed_actions": (!actions.is_empty()).then_some(actions), "expires_at_ms": expires
            }));
            Ok(client
                .api_key_mint(
                    &actor,
                    principal.as_deref(),
                    (caveats != json!({})).then_some(caveats),
                )
                .await?)
        }
        Auth::Revoke { prefix } => Ok(client.api_key_revoke(&prefix).await?),
    }
}

impl LeaseOptions {
    fn params(self) -> Value {
        json!({
            "ttl_ms": self.ttl_ms, "agent_label": self.label,
            "worktree": self.worktree, "branch": self.branch
        })
    }
}

pub async fn execute(
    client: &PlugClient,
    cmd: Command,
    dry: bool,
    json_output: bool,
) -> Result<Value> {
    match cmd {
        Command::Health => Ok(client.health().await?),
        Command::Whoami => Ok(client.whoami().await?),
        Command::Space(Space::Meta) => Ok(client.space_meta().await?),
        Command::Space(Space::Ontology { version }) => Ok(client.space_ontology(version).await?),
        Command::Space(Space::Create {
            ontology,
            bootstrap,
        }) => {
            require_live(dry, "space.create")?;
            let bootstrap = bootstrap.as_deref().map(read_json).transpose()?;
            Ok(client
                .space_create(read_json(&ontology)?, bootstrap)
                .await?)
        }
        Command::Project(cmd) => project(client, cmd, dry).await,
        Command::Milestone(cmd) => milestone(client, cmd, dry).await,
        Command::Task(cmd) => task(client, cmd, dry).await,
        Command::Ready { project, limit } => graph::ready(client, project, limit).await,
        Command::Leases => Ok(json!(array(&client.lease_list().await?, "leases")?)),
        Command::Claim { task_id, options } => {
            let mut params = options.params();
            params["node_id"] = json!(task_id);
            plugin(client, "std.work_lease", "lease.claim", params, dry).await
        }
        Command::ClaimNext {
            project,
            state,
            options,
        } => {
            let mut params = options.params();
            params["node_type"] = json!("task");
            params["state"] = json!(state);
            if let Some(project) = project {
                params["edge_kind"] = json!("in_project");
                params["edge_to"] = json!(project_id(client, &project).await?);
            }
            let commit = plugin(client, "std.work_lease", "lease.claim_next", params, dry).await?;
            if dry {
                return Ok(commit);
            }
            let lease = client.lease_for_commit(commit.clone()).await.map_err(|e| {
                format!("claim-next committed revision {}, but its lease lookup failed: {e}. Inspect plug leases before claiming again.", commit["revision"])
            })?;
            Ok(json!({"commit": commit, "lease": lease["lease"]}))
        }
        Command::Heartbeat { task_id, ttl_ms } => {
            let params = json!({"node_id": task_id, "ttl_ms": ttl_ms});
            plugin(client, "std.work_lease", "lease.heartbeat", params, dry).await
        }
        Command::ReleaseLease { task_id, force } => {
            let params = json!({"node_id": task_id, "force": force});
            plugin(client, "std.work_lease", "lease.release", params, dry).await
        }
        Command::Release(cmd) => release(client, cmd, dry).await,
        Command::Comment {
            node_id,
            body,
            attach,
            to,
            plug_only,
        } => {
            let (name, mut params) = if client.node_get(&node_id).await?["node_type"] == "thread" {
                ("thread.reply", json!({"thread_id": node_id, "body": body}))
            } else {
                (
                    "thread.open",
                    json!({"target_id": node_id, "initial_body": body}),
                )
            };
            if plug_only || !to.is_empty() {
                params["to"] = json!(to);
            }
            // Open every input before posting so a missing file cannot strand a comment.
            let mut files = Vec::new();
            for path in attach {
                let bytes = fs::read(&path).map_err(|err| format!("{}: {err}", path.display()))?;
                files.push((path, bytes));
            }
            let comment = plugin(client, "std.threads", name, params, dry).await?;
            if files.is_empty() {
                return Ok(comment);
            }
            let comment_id = comment["results"]
                .as_array()
                .and_then(|rows| rows.iter().find(|r| r["temp_key"] == "$comment"))
                .and_then(|r| r["node_id"].as_str())
                .ok_or("thread command did not return the new comment ID")?;
            let mut attachments = Vec::new();
            for (index, (path, bytes)) in files.into_iter().enumerate() {
                let summary = path.file_name().and_then(|s| s.to_str());
                let params = json!({"target_id":comment_id,"kind":"file","media_type":"application/octet-stream","summary":summary});
                let child = client.for_step(&format!("attachment-{index}"));
                attachments.push(
                    blob_bytes(
                        &child,
                        bytes,
                        "std.artifacts",
                        "artifact.attach",
                        params,
                        dry,
                    )
                    .await
                    .map_err(|err| {
                        format!("comment {comment_id}, attachment {}: {err}", path.display())
                    })?,
                );
            }
            Ok(json!({"comment":comment,"comment_id":comment_id,"attachments":attachments}))
        }
        Command::Threads { node_id } => graph::threads(client, &node_id).await,
        Command::Attach {
            node_id,
            file,
            kind,
            media_type,
            summary,
        } => {
            let params = json!({
                "target_id": node_id, "kind": kind, "media_type": media_type, "summary": summary
            });
            blob_command(
                client,
                &file,
                "std.artifacts",
                "artifact.attach",
                params,
                dry,
            )
            .await
        }
        Command::Obligation(cmd) => obligation(client, cmd, dry).await,
        Command::Skill(cmd) => crate::skill::execute(client, cmd, json_output).await,
        Command::Subscription(cmd) => {
            const ID: &str = "plug.subscriptions";
            if !client.plugins().await?["plugins"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|v| v == ID))
            {
                return Err("plug.subscriptions is not installed in this space".into());
            }
            let (name, params, write) = match cmd {
                Subscription::List => ("list", json!({}), false),
                Subscription::Subscribe { params } => ("subscribe", params, true),
                Subscription::Unsubscribe { id, subscriber_id } => (
                    "unsubscribe",
                    json!({ "id":id,"subscriber_id":subscriber_id }),
                    true,
                ),
                Subscription::Pause { id, subscriber_id } => (
                    "pause",
                    json!({ "id":id,"subscriber_id":subscriber_id }),
                    true,
                ),
                Subscription::Resume { id, subscriber_id } => (
                    "resume",
                    json!({ "id":id,"subscriber_id":subscriber_id }),
                    true,
                ),
                Subscription::Ack { id, subscriber_id } => (
                    "ack",
                    json!({ "id":id,"subscriber_id":subscriber_id }),
                    true,
                ),
                Subscription::Inbox { after, limit } => {
                    ("inbox", json!({ "after":after,"limit":limit }), false)
                }
                Subscription::Deliveries {
                    subscription_id,
                    subscriber_id,
                    limit,
                } => (
                    "deliveries",
                    json!({ "subscription_id":subscription_id,"subscriber_id":subscriber_id,"limit":limit }),
                    false,
                ),
                Subscription::Test {
                    scope,
                    target_expr,
                    node_id,
                    anchor_id,
                    after_rev,
                    limit,
                } => (
                    "test",
                    json!({"scope":scope,"target_expr":target_expr,"node_id":node_id,"anchor_id":anchor_id,"after_rev":after_rev,"limit":limit}),
                    false,
                ),
            };
            if write {
                plugin(client, ID, name, params, dry).await
            } else {
                Ok(client.plugin_query(ID, name, compact(params)).await?)
            }
        }
        Command::Plugin(Plugin::List) => Ok(client.plugins().await?),
        Command::Plugin(Plugin::Query {
            plugin_id,
            name,
            params,
        }) => Ok(client.plugin_query(&plugin_id, &name, params).await?),
        Command::Policy(Policy::Guide) => Ok(client
            .plugin_query("editorial.guard", "guide", json!({}))
            .await?),
        Command::Rail(Rail::Plan { ontology, out }) => {
            let plan = client.rail_plan(read_json(&ontology)?).await?;
            if let Some(path) = out {
                fs::write(path, serde_json::to_vec_pretty(&plan)?)?;
            }
            Ok(plan)
        }
        Command::Rail(Rail::Apply { plan }) => {
            require_live(dry, "rail.apply")?;
            Ok(client.rail_apply(read_json(&plan)?).await?)
        }
        Command::Surface(cmd) => surface(client, cmd, dry).await,
        Command::Auth(cmd) => auth(client, cmd, dry).await,
        Command::Activity {
            before_rev,
            limit,
            kind,
            node,
            within_root,
            within_edges,
            actor,
        } => {
            let within = within_root
                .map(|root| json!({"root": root, "edges": within_edges, "max_depth": 16}));
            let params = compact(json!({"before_rev": before_rev,"limit":limit,"kinds":kind,
                "node_ids":node,"within":within,"actor_ids":actor}));
            Ok(client.rpc("history.query", params).await?)
        }
        Command::Events { after_rev, .. } => snapshot_events(client, after_rev).await,
        Command::Tx { file } => Ok(client.tx_apply(read_json(&file)?, dry).await?),
        Command::Cmd {
            plugin_id,
            name,
            params,
        } => Ok(client
            .plugin_command(&plugin_id, &name, params, dry)
            .await?),
    }
}
