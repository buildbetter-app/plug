use super::*;
use plug_net::{PluginExtension, PluginQueryContext, PluginRequestContext};
use tokio::sync::watch;
#[async_trait]
impl PluginExtension for SubscriptionsPlugin {
    fn plugin_id(&self) -> &str {
        ID
    }
    fn skills(
        &self,
        ctx: &plug_net::PluginSkillContext<'_>,
    ) -> Vec<plug_plugin_api::SkillFragment> {
        let mut body = String::from(
            "Inspect subscriptions with `plug subscription list`. The list includes paused watches by default. Query list with include_paused=false for active watches. Preview a matching rule with `plug subscription test`, then register it with `plug subscription subscribe --params JSON`. Read coalesced notifications with `plug subscription inbox` and acknowledge a notification with `plug subscription ack ID`.",
        );
        if let Ok(settings) = Settings::read(ctx.ontology) {
            for rule in settings.implied {
                body.push_str(&format!("\n\nThe space automatically routes **{}** notifications using the implied rule `{}`.", rule.rule.label, rule.rule.id));
            }
        }
        vec![plug_plugin_api::SkillFragment::new(
            "plug.subscriptions/notifications",
            "Manage subscriptions and notifications",
            &body,
        )]
    }
    fn start(&self, k: Arc<Kernel>, stop: watch::Receiver<bool>) {
        tokio::spawn(self.clone().run(k, stop));
    }
    async fn http(&self, c: PluginRequestContext<'_>) -> Result<Value, ApiError> {
        let name = c.path.trim_matches('/');
        let post = c.method.as_str() == "POST";
        let mut p = if c.body.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&c.body).map_err(|_| invalid("invalid JSON body"))?
        };
        if !p.is_object() {
            return Err(invalid("expected a JSON object"));
        }
        for (key, v) in c.query {
            p[key.as_str()] = if key == "limit" {
                json!(v.parse::<usize>().map_err(|_| invalid("invalid limit"))?)
            } else if key == "include_paused" {
                json!(
                    v.parse::<bool>()
                        .map_err(|_| invalid("invalid include_paused"))?
                )
            } else {
                Value::String(v)
            };
        }
        match (post, name) {
            (false, "list" | "rules" | "explain" | "deliveries" | "inbox") | (true, "test") => {
                self.query(PluginQueryContext {
                    catalog: c.catalog,
                    kernel: c.kernel,
                    space_id: c.space_id,
                    actor: c.actor,
                    name,
                    params: &p,
                })
                .await
            }
            (true, "subscribe" | "unsubscribe" | "ack" | "pause" | "resume") => Ok(json!(
                c.kernel
                    .invoke_plugin_command(
                        c.actor,
                        c.space_id,
                        PluginCommand {
                            plugin_id: ID.into(),
                            name: name.into(),
                            params: p
                        },
                        None,
                        false
                    )
                    .await?
            )),
            _ => Err(ApiError::new(
                ErrorCode::NotFound,
                "unknown subscription route",
            )),
        }
    }
    async fn query(&self, c: PluginQueryContext<'_>) -> Result<Value, ApiError> {
        let now = SystemClock.now_ms();
        let p = c.params;
        if c.name == "test" {
            let view = c.kernel.authorized_snapshot(c.actor, c.space_id).await?;
            return test(&c, &view, now).await;
        }
        let r = c.kernel.storage().snapshot(c.space_id).await?;
        let state = State::load(r.as_ref(), now).await?;
        let cfg = Settings::read(&*ontology(r.as_ref()).await?)?;
        drop(r);
        let view = c.kernel.authorized_snapshot(c.actor, c.space_id).await?;
        let own = principal(c.actor);
        let all = identity::privileged(&view, c.actor, c.space_id, &cfg, None, now).await?;
        let limit = match p.get("limit") {
            Some(v) => v
                .as_u64()
                .ok_or_else(|| invalid("invalid limit"))?
                .clamp(1, 200) as usize,
            None => 50,
        };
        let after = p
            .get("after")
            .map(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    .ok_or_else(|| invalid("invalid inbox cursor"))
            })
            .transpose()?
            .unwrap_or_default();
        let requested = p
            .get("subscriber_id")
            .map(|v| serde_json::from_value::<NodeId>(v.clone()))
            .transpose()
            .map_err(|_| invalid("invalid subscriber_id"))?;
        let permitted = |id: NodeId| (own == Some(id) || all) && requested.is_none_or(|r| r == id);
        let include_paused = p
            .get("include_paused")
            .map(|v| {
                v.as_bool()
                    .ok_or_else(|| invalid("include_paused must be boolean"))
            })
            .transpose()?
            .unwrap_or(true);
        match c.name {
            "rules" => Ok(audit::rules(&cfg, &state, permitted)),
            "explain" => audit::explain(self, &c, &view, &cfg, &state, all, now).await,
            "list" => Ok(
                json!({"subscriptions":state.subscriptions.values().filter(|d|(include_paused || !d.def.paused) && permitted(d.def.subscriber_id)).map(|d|&d.def).collect::<Vec<_>>()}),
            ),
            "inbox" => {
                let own = own.ok_or_else(denied)?;
                let mut rows = Vec::new();
                let mut pending: Vec<_> = state
                    .batches
                    .values()
                    .filter(|b| {
                        b.expires > now && b.finalized && b.subscriber == own && b.inbox_seq > after
                    })
                    .collect();
                pending.sort_by_key(|b| b.inbox_seq);
                let mut cursor = after;
                for b in pending {
                    cursor = b.inbox_seq;
                    let mut context_visible = true;
                    for id in b
                        .request
                        .anchor
                        .into_iter()
                        .chain(b.thread_id)
                        .chain(b.request.reply.as_ref().map(|r| r.node_id))
                    {
                        if !b.request.node_ids.contains(&id) && view.get_node(id).await?.is_none() {
                            context_visible = false;
                            break;
                        }
                    }
                    if context_visible && b.visible(&view).await? {
                        let mut items = Vec::new();
                        for (i, (rev, name)) in b.items.iter().enumerate() {
                            let history = view
                                .scan_revisions(Revision(rev.0.saturating_sub(1)), 1)
                                .await?;
                            if let Some(entry) =
                                history.first().filter(|e| e.rev == *rev && !e.redacted)
                            {
                                for event in evaluate::events(&view, entry).await? {
                                    if event.name == name
                                        && b.sources.get(i).map_or_else(
                                            || b.request.node_ids.contains(&event.node.id),
                                            |id| *id == event.node.id,
                                        )
                                    {
                                        items.push(event.vars(entry, Value::Null));
                                        break;
                                    }
                                }
                            }
                        }
                        if !items.is_empty() {
                            let mut delivery = json!(&b.request);
                            delivery["item_count"] = json!(items.len());
                            delivery["items"] = json!(items);
                            rows.push(delivery);
                        }
                    }
                    if rows.len() == limit {
                        break;
                    }
                }
                Ok(json!({"after":cursor,"deliveries":rows}))
            }
            "deliveries" => audit::deliveries(&c, &view, &state, all, limit, now).await,
            _ => Err(ApiError::new(
                ErrorCode::NotFound,
                "unknown subscription query",
            )),
        }
    }
}

async fn test(
    c: &PluginQueryContext<'_>,
    r: &dyn StorageReader,
    now: i64,
) -> Result<Value, ApiError> {
    let p = c.params;
    let expr = p
        .get("scope")
        .or_else(|| p.get("expr"))
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("scope required"))?;
    CelEvaluator.validate_expr(expr)?;
    let target = p.get("target_expr").and_then(Value::as_str);
    if let Some(t) = target {
        CelEvaluator.validate_expr(t)?;
    }
    let meta = r.space_meta().await?;
    let anchor = if let Some(v) = p.get("anchor_id") {
        let id = serde_json::from_value(v.clone()).map_err(|_| invalid("invalid anchor_id"))?;
        node_value(
            &r.get_node(id)
                .await?
                .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "anchor unavailable"))?,
        )
    } else {
        Value::Null
    };
    let mut samples = vec![];
    if let Some(v) = p.get("node_id") {
        let id = serde_json::from_value(v.clone()).map_err(|_| invalid("invalid node_id"))?;
        let node = r
            .get_node(id)
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "node unavailable"))?;
        let entry = CommittedEntry {
            rev: node.rev,
            actor_id: c.actor.id.clone(),
            timestamp_ms: now,
            ontology_rev: meta.ontology_rev,
            node_diffs: vec![],
            edge_diffs: vec![],
            redacted: false,
        };
        samples.push((
            entry,
            vec![evaluate::Event {
                name: "patch_node",
                node,
                before: Value::Null,
                edge: Value::Null,
                changed: vec![],
            }],
        ));
    } else {
        let limit = p
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(10)
            .clamp(1, 50);
        for entry in r
            .scan_revisions(
                Revision(
                    p.get("after_rev")
                        .and_then(Value::as_u64)
                        .unwrap_or(meta.head_rev.0.saturating_sub(limit)),
                ),
                limit as usize,
            )
            .await?
        {
            let events = evaluate::events(r, &entry).await?;
            samples.push((entry, events));
        }
    }
    let mut results = vec![];
    for (entry, events) in samples {
        for event in events {
            let vars = event.vars(&entry, anchor.clone());
            let matched = evaluate::eval(r, c.actor, c.space_id, now, expr, vars.clone())
                .await?
                .as_bool()
                .ok_or_else(|| invalid("scope must return bool"))?;
            let targets = if let Some(t) = target
                && matched
            {
                evaluate::eval(r, c.actor, c.space_id, now, t, vars).await?
            } else {
                Value::Null
            };
            results.push(json!({"rev":entry.rev,"node_id":event.node.id,"event":event.name,"matched":matched,"targets":targets}));
        }
    }
    Ok(json!({"results":results}))
}
