use super::*;
use identity::Identity;
use std::time::Duration;
use tokio::sync::watch;

impl Batch {
    async fn still_routed(
        &self,
        r: &dyn StorageReader,
        a: &ActorContext,
        cfg: &Settings,
        now: i64,
    ) -> Result<bool, ApiError> {
        if !self.implied {
            return Ok(true);
        }
        let Some(rule) = cfg
            .implied
            .iter()
            .find(|i| i.rule.id == self.request.subscription_id && i.rule.sink == self.sink)
        else {
            return Ok(false);
        };
        let rows = r
            .scan_revisions(Revision(self.event_rev.0.saturating_sub(1)), 1)
            .await?;
        let Some(entry) = rows
            .first()
            .filter(|e| e.rev == self.event_rev && !e.redacted)
        else {
            return Ok(false);
        };
        for event in evaluate::events(r, entry).await? {
            if !self.request.node_ids.contains(&event.node.id) || !event.matches(&rule.rule.watch) {
                continue;
            }
            let vars = event.vars(entry, Value::Null);
            if evaluate::eval(r, a, &self.request.space_id, now, &rule.when, vars.clone())
                .await
                .ok()
                != Some(Value::Bool(true))
            {
                continue;
            }
            if evaluate::eval(
                r,
                a,
                &self.request.space_id,
                now,
                &rule.recipients_expr,
                vars,
            )
            .await
            .and_then(|v| evaluate::recipients(&v))
            .is_ok_and(|ids| ids.contains(&self.subscriber))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(crate) async fn visible(&self, r: &dyn StorageReader) -> Result<bool, ApiError> {
        for id in &self.request.node_ids {
            if r.get_node(*id).await?.is_some() {
                continue;
            }
            if !self.deleted {
                return Ok(false);
            }
            let entries = r
                .scan_revisions(Revision(self.event_rev.0.saturating_sub(1)), 1)
                .await?;
            if !entries.first().is_some_and(|e| {
                e.rev == self.event_rev
                    && !e.redacted
                    && e.node_diffs
                        .iter()
                        .any(|d| d.node_id == *id && d.after.is_none() && d.before.is_some())
            }) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl SubscriptionsPlugin {
    pub(crate) async fn run(self, k: Arc<Kernel>, mut stop: watch::Receiver<bool>) {
        let mut positions = BTreeMap::new();
        loop {
            if *stop.borrow() {
                return;
            }
            let work = async {
                for space in k.list_spaces().await? {
                    let cursor = positions
                        .entry(space.space_id.clone())
                        .or_insert((space.incarnation, Revision::ZERO));
                    if cursor.0 != space.incarnation {
                        *cursor = (space.incarnation, Revision::ZERO);
                    }
                    if let Err(e) = self
                        .tick(&k, &space.space_id, &mut cursor.1, SystemClock.now_ms())
                        .await
                        && e.code != ErrorCode::WriteConflict
                    {
                        // Never include command payloads, credentials or expression values.
                        eprintln!("subscription worker in {}: {:?}", space.space_id, e.code);
                    }
                }
                Ok::<(), ApiError>(())
            };
            tokio::select! {biased; _=stop.changed()=>return, _=work=>{}}
            tokio::select! {_=stop.changed()=>return,_=self.wake.notified()=>{},_=tokio::time::sleep(Duration::from_secs(2))=>{}}
        }
    }
    async fn checkpoint(
        &self,
        k: &Kernel,
        s: &SpaceId,
        base: Revision,
        state: &State,
    ) -> Result<(), ApiError> {
        k.invoke_plugin_command(
            &ActorContext::system(SYSTEM),
            s,
            PluginCommand {
                plugin_id: ID.into(),
                name: "checkpoint".into(),
                params: json!({"base":base,"state":state}),
            },
            None,
            false,
        )
        .await?;
        Ok(())
    }
    pub(crate) async fn tick(
        &self,
        k: &Kernel,
        s: &SpaceId,
        position: &mut Revision,
        now: i64,
    ) -> Result<(), ApiError> {
        let r = k.storage().snapshot(s).await?;
        let meta = r.space_meta().await?;
        let doc = ontology(r.as_ref()).await?;
        let cfg = Settings::read(&doc)?;
        let previous = State::load(r.as_ref(), now).await?;
        let mut state = previous.clone();
        state.expire(now);
        let mut after = (*position).max(meta.history_floor);
        if let Some((inc, rev)) = state.cursor
            && inc == meta.incarnation
        {
            after = after.max(rev);
        }
        if cfg.implied.is_empty() && !state.subscriptions.values().any(|sub| !sub.def.paused) {
            after = meta.head_rev;
        }
        if after < meta.head_rev {
            let entries = r.scan_revisions(after, 64).await?;
            let mut identities = None;
            for entry in entries {
                after = entry.rev;
                if entry.redacted
                    || entry.node_diffs.is_empty() && entry.edge_diffs.is_empty()
                    || entry.timestamp_ms <= now - WEEK
                {
                    continue;
                }
                // A newly installed ontology rule cannot retroactively wake recipients.
                let historical =
                    if cfg.implied.is_empty() || entry.ontology_rev == meta.ontology_rev {
                        None
                    } else {
                        let old = r
                            .get_ontology_arc(entry.ontology_rev)
                            .await?
                            .ok_or_else(|| invalid("historical ontology missing"))?;
                        Some(Settings::read(&old)?)
                    };
                let implied: Vec<_> = cfg
                    .implied
                    .iter()
                    .filter(|i| historical.as_ref().is_none_or(|c| c.implied.contains(i)))
                    .collect();
                let defs: Vec<_> = previous
                    .subscriptions
                    .values()
                    .filter(|d| !d.def.paused && d.since < entry.rev)
                    .collect();
                if implied.is_empty() && defs.is_empty() {
                    continue;
                }
                if identities.is_none() {
                    identities = Some(identity::identities(r.as_ref(), &doc, s, now).await?);
                }
                let mut matched = BTreeSet::new();
                for identity in identities.as_deref().unwrap_or_default() {
                    for d in defs.iter().filter(|d| d.def.subscriber_id == identity.id) {
                        self.process(
                            k,
                            s,
                            identity,
                            &entry,
                            Spec::Explicit(d),
                            &cfg,
                            &mut matched,
                            &mut state,
                            now,
                        )
                        .await?;
                    }
                    for rule in &implied {
                        self.process(
                            k,
                            s,
                            identity,
                            &entry,
                            Spec::Implied(rule),
                            &cfg,
                            &mut matched,
                            &mut state,
                            now,
                        )
                        .await?;
                    }
                }
            }
        }
        drop(r);
        if state != previous {
            state.cursor = Some((meta.incarnation, after));
            self.checkpoint(k, s, meta.head_rev, &state).await?;
        }
        *position = after;
        if after < meta.head_rev {
            self.wake.notify_one();
            return Ok(());
        }
        for b in state
            .batches
            .values()
            .filter(|b| !b.finalized && b.due <= now)
            .take(32)
        {
            self.flush(k, s, &b.request.delivery_id, now).await?;
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    async fn process(
        &self,
        k: &Kernel,
        s: &SpaceId,
        identity: &Identity,
        entry: &CommittedEntry,
        spec: Spec<'_>,
        cfg: &Settings,
        matched: &mut BTreeSet<(NodeId, String, NodeId)>,
        state: &mut State,
        now: i64,
    ) -> Result<(), ApiError> {
        let (rule, expr, sub, recipients) = match spec {
            Spec::Explicit(d) => (&d.def.rule, d.def.expr.as_str(), Some(d), None),
            Spec::Implied(i) => (
                &i.rule,
                i.when.as_str(),
                None,
                Some(i.recipients_expr.as_str()),
            ),
        };
        if !possibly_matches(&rule.watch, entry) {
            return Ok(());
        }
        let Some(a) = identity.narrowed(sub) else {
            return Ok(());
        };
        let own = a.id == entry.actor_id;
        if plug_kernel::auth::enforce_actor_caveats(&a, s, now).is_err() {
            return Ok(());
        }
        let r = k.authorized_snapshot(&a, s).await?;
        let visible = r.scan_revisions(Revision(entry.rev.0 - 1), 1).await?;
        let Some(visible) = visible
            .first()
            .filter(|e| e.rev == entry.rev && !e.redacted)
        else {
            return Ok(());
        };
        let anchor = if let Some(id) = sub.and_then(|d| d.def.anchor_id) {
            let Some(node) = r.get_node(id).await? else {
                return Ok(());
            };
            node_value(&node)
        } else {
            Value::Null
        };
        for event in evaluate::events(&r, visible).await? {
            if !event.matches(&rule.watch) {
                continue;
            }
            let vars = event.vars(visible, anchor.clone());
            if !anchor.is_null()
                && evaluate::eval(
                    &r,
                    &a,
                    s,
                    now,
                    "reachable_any(node.id, scope_edges, anchor.id, 16)",
                    {
                        let mut v = vars.clone();
                        v.insert("scope_edges".into(), json!(cfg.anchor_edges));
                        v
                    },
                )
                .await
                .ok()
                    != Some(Value::Bool(true))
            {
                continue;
            }
            if evaluate::eval(&r, &a, s, now, expr, vars.clone())
                .await
                .ok()
                != Some(Value::Bool(true))
            {
                continue;
            }
            if let Some(expr) = recipients {
                let ids = evaluate::eval(&r, &a, s, now, expr, vars.clone())
                    .await
                    .and_then(|v| evaluate::recipients(&v));
                if !ids.is_ok_and(|ids| ids.contains(&identity.id)) {
                    continue;
                }
            }
            if !matched.insert((identity.id, rule.id.clone(), event.node.id)) {
                continue;
            }
            let key = format!("{}/{}/{}", identity.id, rule.id, event.node.id);
            if let Some(expr) = &cfg.agent_when
                && let Some(writer) = entry
                    .actor_id
                    .as_str()
                    .strip_prefix("node:")
                    .and_then(|x| x.parse().ok())
                && evaluate::eval(&r, &a, s, now, expr, vars).await.ok() == Some(Value::Bool(true))
            {
                observe(state, &key, writer, entry.timestamp_ms);
            }
            if own && !rule.include_own {
                continue;
            }
            let blocked = state
                .alternations
                .get(&key)
                .is_some_and(|a| a.blocked_until > now);
            let batch = enqueue(
                state,
                s,
                identity,
                rule,
                event.node.id,
                recipients.is_some(),
                entry.timestamp_ms,
            );
            batch.items.push((entry.rev, event.name.to_string()));
            batch.event_rev = entry.rev;
            batch.deleted = event.name == "delete_node";
            if blocked {
                batch.due = now;
            }
        }
        Ok(())
    }
    async fn flush(&self, k: &Kernel, s: &SpaceId, id: &str, now: i64) -> Result<(), ApiError> {
        let r = k.storage().snapshot(s).await?;
        let meta = r.space_meta().await?;
        let mut state = State::load(r.as_ref(), now).await?;
        let Some(b) = state
            .batches
            .get(id)
            .filter(|b| !b.finalized && b.due <= now)
            .cloned()
        else {
            return Ok(());
        };
        let doc = ontology(r.as_ref()).await?;
        let ids = identity::identities(r.as_ref(), &doc, s, now).await?;
        let actor = ids
            .iter()
            .find(|i| i.id == b.subscriber && i.credential == b.credential)
            .and_then(|i| i.narrowed(state.subscriptions.get(&b.request.subscription_id)));
        let rule_active = if b.implied {
            Settings::read(&doc)?
                .implied
                .iter()
                .any(|i| i.rule.id == b.request.subscription_id && i.rule.sink == b.sink)
        } else {
            state
                .subscriptions
                .get(&b.request.subscription_id)
                .is_some_and(|d| !d.def.paused)
        };
        drop(r);
        let mut recipient = None;
        if let Some(a) = &actor
            && rule_active
            && b.expires > now
            && plug_kernel::auth::enforce_actor_caveats(a, s, now).is_ok()
        {
            let view = k.authorized_snapshot(a, s).await?;
            if b.visible(&view).await?
                && b.still_routed(&view, a, &Settings::read(&doc)?, now)
                    .await?
            {
                recipient = view.get_node(b.subscriber).await?;
            }
        }
        let key = format!("{}/{}", b.subscriber, b.request.subscription_id);
        let breaker = b.request.node_ids.iter().any(|n| {
            state
                .alternations
                .get(&format!("{key}/{n}"))
                .is_some_and(|a| a.blocked_until > now)
        });
        let status = if recipient.is_none() {
            "suppressed"
        } else if breaker {
            "breaker"
        } else if b.sink == "pull" {
            "pull"
        } else if !self.sinks.contains_key(&b.sink) {
            "sink_unavailable"
        } else {
            let budget = state.budgets.entry(key).or_insert(Budget {
                units: i64::from(b.max_per_hour) * HOUR,
                at: now,
            });
            if budget.take(now, b.max_per_hour) {
                "dispatching"
            } else {
                "rate_limited"
            }
        };
        if status == "suppressed" {
            state.batches.remove(id);
        } else {
            state.inbox_seq += 1;
            let batch = state.batches.get_mut(id).expect("loaded");
            batch.finalized = true;
            batch.inbox_seq = state.inbox_seq;
        }
        state.receipt(&b, now, status);
        // Commit the claim before any irreversible side effect. A crash in flight
        // leaves a pullable digest and an explicit indeterminate push receipt.
        self.checkpoint(k, s, meta.head_rev, &state).await?;
        if status == "dispatching" {
            // Re-read the credential, binding, active_when and graph visibility
            // after claiming, immediately before the external adapter runs.
            let r = k.storage().snapshot(s).await?;
            let current = State::load(r.as_ref(), now).await?;
            let doc = ontology(r.as_ref()).await?;
            let identities =
                identity::identities(r.as_ref(), &doc, s, SystemClock.now_ms()).await?;
            drop(r);
            let a = identities
                .iter()
                .find(|i| i.id == b.subscriber && i.credential == b.credential)
                .and_then(|i| i.narrowed(current.subscriptions.get(&b.request.subscription_id)));
            let outcome = if let Some(a) = a
                && current.batches.contains_key(id)
            {
                let reader = k.authorized_snapshot(&a, s).await?;
                let mut allowed = reader.get_node(b.subscriber).await?.is_some();
                allowed &= b.visible(&reader).await?
                    && b.still_routed(&reader, &a, &Settings::read(&doc)?, now)
                        .await?;
                if allowed {
                    let req = DeliveryRequest {
                        notification: &b.request,
                        subscriber_id: b.subscriber,
                        reader: &reader,
                    };
                    match self.sinks[&b.sink].deliver(&req).await {
                        Ok(DeliveryOutcome::Delivered) => "delivered",
                        Ok(DeliveryOutcome::Skipped) => "skipped",
                        Err(_) => "failed",
                    }
                } else {
                    "suppressed"
                }
            } else {
                "suppressed"
            };
            loop {
                let r = k.storage().snapshot(s).await?;
                let head = r.space_meta().await?.head_rev;
                let mut state = State::load(r.as_ref(), now).await?;
                drop(r);
                if outcome == "suppressed" {
                    state.batches.remove(id);
                }
                state.receipt(&b, now, outcome);
                match self.checkpoint(k, s, head, &state).await {
                    Err(e) if e.code == ErrorCode::WriteConflict => continue,
                    result => return result,
                }
            }
        }
        Ok(())
    }
}
// This filter only rejects impossible matches. Every positive candidate is
// subsequently read and evaluated under the recipient's own authorization.
fn possibly_matches(w: &Watch, entry: &CommittedEntry) -> bool {
    let watches = |name: &str| w.events.is_empty() || w.events.iter().any(|s| s == name);
    w.edge_kinds.is_empty()
        && entry.node_diffs.iter().any(|d| {
            let Some(n) = d.after.as_ref().or(d.before.as_ref()) else {
                return false;
            };
            watches(match (&d.before, &d.after) {
                (_, None) => "delete_node",
                (None, _) => "create_node",
                _ => "patch_node",
            }) && (w.node_types.is_empty()
                || w.node_types.iter().any(|s| s == n.node_type.as_str()))
        })
        || entry.edge_diffs.iter().any(|d| {
            let Some(e) = d.after.as_ref().or(d.before.as_ref()) else {
                return false;
            };
            watches(match (&d.before, &d.after) {
                (_, None) => "unlink_edge",
                (None, _) => "link_edge",
                _ => "patch_edge",
            }) && (w.edge_kinds.is_empty() || w.edge_kinds.iter().any(|s| s == e.kind.as_str()))
        })
}

enum Spec<'a> {
    Explicit(&'a Explicit),
    Implied(&'a Implied),
}
fn observe(state: &mut State, key: &str, writer: NodeId, ts: i64) {
    let a = state.alternations.entry(key.into()).or_insert(Alternation {
        previous: None,
        last: writer,
        times: vec![],
        blocked_until: 0,
    });
    a.times.retain(|t| *t >= ts - WINDOW);
    if a.last == writer || a.previous.is_some_and(|prior| prior != writer) {
        a.times.clear();
    }
    a.previous = (!a.times.is_empty()).then_some(a.last);
    a.last = writer;
    a.times.push(ts);
    if a.times.len() >= 4 {
        a.blocked_until = ts + WINDOW;
        a.times.remove(0);
    }
}
fn enqueue<'a>(
    state: &'a mut State,
    s: &SpaceId,
    identity: &Identity,
    rule: &Rule,
    node: NodeId,
    implied: bool,
    ts: i64,
) -> &'a mut Batch {
    let existing = state
        .batches
        .iter()
        .find(|(_, b)| {
            !b.finalized
                && b.due > ts
                && b.request.item_count < 50
                && b.subscriber == identity.id
                && b.credential == identity.credential
                && b.request.subscription_id == rule.id
                && b.request.node_ids.contains(&node)
        })
        .map(|(id, _)| id.clone());
    let id = existing.unwrap_or_else(|| ulid::Ulid::new().to_string());
    let b = state.batches.entry(id.clone()).or_insert_with(|| Batch {
        inbox_seq: 0,
        event_rev: Revision::ZERO,
        items: vec![],
        deleted: false,
        request: Notification {
            delivery_id: id,
            space_id: s.clone(),
            subscription_id: rule.id.clone(),
            rule_label: rule.label.clone(),
            item_count: 0,
            node_ids: vec![node],
            instruction: "Read with plug subscription inbox".into(),
        },
        subscriber: identity.id,
        credential: identity.credential.clone(),
        sink: rule.sink.clone(),
        first: ts,
        due: ts,
        expires: ts + WEEK,
        finalized: false,
        max_per_hour: rule.max_per_hour,
        implied,
    });
    b.request.item_count += 1;
    b.due = (ts + rule.coalesce_ms).min(b.first + rule.max_wait_ms);
    b
}
