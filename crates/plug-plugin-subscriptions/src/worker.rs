use super::*;
use identity::Identity;
use plug_capability_api::notify::{DeliveryError, SkipReason};
use routing::{Destination, Spec, destinations};
use std::time::Duration;
use tokio::sync::watch;

impl Batch {
    async fn still_routed(
        &self,
        r: &dyn StorageReader,
        a: &ActorContext,
        cfg: &Settings,
        state: &State,
        now: i64,
    ) -> Result<bool, ApiError> {
        let spec = if self.implied {
            cfg.implied
                .iter()
                .find(|i| i.rule.id == self.request.subscription_id)
                .map(Spec::Implied)
        } else {
            state
                .subscriptions
                .get(&self.request.subscription_id)
                .filter(|d| !d.def.paused)
                .map(Spec::Explicit)
        };
        let Some(spec) = spec else { return Ok(false) };
        for (index, (rev, name)) in self.items.iter().enumerate() {
            let entries = r
                .scan_revisions(Revision(rev.0.saturating_sub(1)), 1)
                .await?;
            let Some(entry) = entries.first().filter(|e| e.rev == *rev && !e.redacted) else {
                return Ok(false);
            };
            let mut matched = false;
            for event in evaluate::events(r, entry).await? {
                if event.name != name
                    || !self.sources.get(index).map_or_else(
                        || self.request.node_ids.contains(&event.node.id),
                        |id| *id == event.node.id,
                    )
                {
                    continue;
                }
                if let Some(dest) = destinations(r, a, cfg, spec, entry, &event, now)
                    .await?
                    .and_then(|mut destinations| destinations.remove(&self.subscriber))
                    && self.request.anchor.is_none_or(|id| dest.anchor == Some(id))
                    && (index + 1 < self.items.len()
                        || self
                            .request
                            .reply
                            .as_ref()
                            .is_none_or(|reply| dest.reply.as_ref() == Some(reply)))
                {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Ok(false);
            }
        }
        Ok(!self.items.is_empty())
    }
    pub(crate) async fn visible(&self, r: &dyn StorageReader) -> Result<bool, ApiError> {
        for id in &self.request.node_ids {
            if r.get_node(*id).await?.is_some() {
                continue;
            }
            let mut historical = false;
            for (index, (rev, event)) in self.items.iter().enumerate() {
                if !matches!(event.as_str(), "delete_node" | "unlink_edge")
                    || self.sources.get(index).is_some_and(|n| n != id)
                {
                    continue;
                }
                let entries = r
                    .scan_revisions(Revision(rev.0.saturating_sub(1)), 1)
                    .await?;
                historical = entries.first().is_some_and(|e| {
                    e.rev == *rev
                        && !e.redacted
                        && e.node_diffs
                            .iter()
                            .any(|d| d.node_id == *id && d.after.is_none() && d.before.is_some())
                });
                if historical {
                    break;
                }
            }
            if !historical {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl SubscriptionsPlugin {
    fn same_sink(&self, a: &str, b: &str) -> bool {
        a == b
            || self
                .sinks
                .get(a)
                .zip(self.sinks.get(b))
                .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
    }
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
                let identities = identities.as_deref().unwrap_or_default();
                let specs: Vec<_> = defs
                    .into_iter()
                    .map(Spec::Explicit)
                    .chain(implied.into_iter().map(Spec::Implied))
                    .filter(|spec| possibly_matches(&spec.rule().watch, &entry))
                    .collect();
                let mut matched = BTreeSet::new();
                let mut observed = BTreeSet::new();
                for identity in identities {
                    for &spec in &specs {
                        if spec
                            .ceiling()
                            .is_some_and(|d| d.def.subscriber_id != identity.id)
                        {
                            continue;
                        }
                        self.process(
                            k,
                            s,
                            identity,
                            &entry,
                            spec,
                            &cfg,
                            &mut matched,
                            &mut observed,
                            &mut state,
                            now,
                        )
                        .await?;
                    }
                }
                if !specs.is_empty() {
                    Self::record_missing_credentials(
                        k, s, &entry, identities, &cfg, &specs, &mut state, now,
                    )
                    .await?;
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
    // This pass writes only diagnostic receipts. It never creates an inbox entry
    // or sends on behalf of a principal without a credential.
    #[allow(clippy::too_many_arguments)]
    async fn record_missing_credentials(
        k: &Kernel,
        s: &SpaceId,
        entry: &CommittedEntry,
        identities: &[Identity],
        cfg: &Settings,
        specs: &[Spec<'_>],
        state: &mut State,
        now: i64,
    ) -> Result<(), ApiError> {
        let mut matched = BTreeSet::new();
        let fallback = ActorContext {
            id: entry.actor_id.clone(),
            authentication_plugin: "plug.subscriptions.audit".into(),
            caveats: Default::default(),
            claims: Default::default(),
        };
        let writer = identities
            .iter()
            .find(|i| i.actor.id == entry.actor_id)
            .map(|i| &i.actor)
            .unwrap_or(&fallback);
        let view = k.authorized_snapshot(writer, s).await?;
        let visible = view.scan_revisions(Revision(entry.rev.0 - 1), 1).await?;
        if let Some(visible_entry) = visible
            .first()
            .filter(|e| e.rev == entry.rev && !e.redacted)
        {
            for event in evaluate::events(&view, visible_entry).await? {
                for &spec in specs {
                    let rule = spec.rule();
                    for (id, dest) in
                        destinations(&view, writer, cfg, spec, visible_entry, &event, now)
                            .await?
                            .unwrap_or_default()
                    {
                        if identities.iter().any(|i| i.id == id)
                            || (!rule.include_own
                                && entry.actor_id.as_str() == format!("node:{id}"))
                            || !matched.insert((id, rule.id.clone(), event.node.id))
                        {
                            continue;
                        }
                        let batch = enqueue(
                            state,
                            s,
                            id,
                            "",
                            rule,
                            event.node.id,
                            &dest,
                            spec.explicit().is_none(),
                            entry.timestamp_ms,
                        );
                        batch.request.trigger_actor = Some(entry.actor_id.to_string());
                        batch.authors.insert(entry.actor_id.to_string());
                        batch.request.event_rev = entry.rev.0;
                        let key = batch.request.delivery_id.clone();
                        let batch = state
                            .batches
                            .remove(&key)
                            .expect("new missing-credential receipt");
                        state.receipt(&batch, now, "unroutable").reason =
                            Some("credential_missing".into());
                    }
                }
            }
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
        observed: &mut BTreeSet<String>,
        state: &mut State,
        now: i64,
    ) -> Result<(), ApiError> {
        let rule = spec.rule();
        if !possibly_matches(&rule.watch, entry) {
            return Ok(());
        }
        let Some(a) = identity.narrowed(spec.ceiling()) else {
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
        for event in evaluate::events(&r, visible).await? {
            let Some(dest) = destinations(&r, &a, cfg, spec, visible, &event, now)
                .await?
                .and_then(|mut routes| routes.remove(&identity.id))
            else {
                continue;
            };
            if !matched.insert((identity.id, rule.id.clone(), event.node.id)) {
                continue;
            }
            let scope = dest
                .thread
                .filter(|_| dest.chat)
                .or(dest.anchor)
                .unwrap_or(event.node.id);
            let key = format!("{}/{}/{}", identity.id, rule.id, scope);
            if let Some(expr) = &cfg.agent_when
                && let Some(writer) = entry
                    .actor_id
                    .as_str()
                    .strip_prefix("node:")
                    .and_then(|x| x.parse().ok())
                && evaluate::eval(&r, &a, s, now, expr, event.vars(visible, Value::Null))
                    .await
                    .ok()
                    == Some(Value::Bool(true))
            {
                if observed.insert(key.clone()) {
                    observe(state, &key, writer, entry.timestamp_ms)
                }
                if dest.chat {
                    let own_key = format!("{writer}/{}/{scope}", rule.id);
                    if observed.insert(own_key.clone()) {
                        observe(state, &own_key, writer, entry.timestamp_ms)
                    }
                }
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
                identity.id,
                &identity.credential,
                rule,
                event.node.id,
                &dest,
                spec.explicit().is_none(),
                entry.timestamp_ms,
            );
            batch.authors.insert(entry.actor_id.to_string());
            batch.request.trigger_actor = Some(entry.actor_id.to_string());
            batch.request.event_rev = entry.rev.0;
            batch.sources.push(event.node.id);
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
            .and_then(|i| {
                i.narrowed(
                    state
                        .subscriptions
                        .get(&b.request.subscription_id)
                        .filter(|d| d.def.rule.route.is_none()),
                )
            });
        let rule_active = if b.implied {
            Settings::read(&doc)?.implied.iter().any(|i| {
                i.rule.id == b.request.subscription_id && self.same_sink(&i.rule.sink, &b.sink)
            })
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
                && b.still_routed(&view, a, &Settings::read(&doc)?, &state, now)
                    .await?
            {
                recipient = view.get_node(b.subscriber).await?;
            }
        }
        let key = format!("{}/{}", b.subscriber, b.request.subscription_id);
        let breaker = b
            .loop_scope
            .or_else(|| b.request.node_ids.first().copied())
            .is_some_and(|n| {
                state
                    .alternations
                    .get(&format!("{key}/{n}"))
                    .is_some_and(|a| a.blocked_until > now)
            });
        let status = if actor.is_none() {
            "unroutable"
        } else if recipient.is_none() {
            "suppressed"
        } else if breaker {
            "breaker"
        } else if b.sink == "pull" {
            "pull"
        } else if !self.sinks.contains_key(&b.sink) {
            "unroutable"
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
        if status == "suppressed" || (status == "unroutable" && actor.is_none()) {
            state.batches.remove(id);
        } else {
            state.inbox_seq += 1;
            let batch = state.batches.get_mut(id).expect("loaded");
            batch.finalized = true;
            batch.inbox_seq = state.inbox_seq;
        }
        let receipt = state.receipt(&b, now, status);
        if status == "unroutable" {
            receipt.reason = Some(
                if actor.is_none() {
                    "credential_missing"
                } else {
                    "sink_missing"
                }
                .into(),
            )
        }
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
                .and_then(|i| {
                    i.narrowed(
                        current
                            .subscriptions
                            .get(&b.request.subscription_id)
                            .filter(|d| d.def.rule.route.is_none()),
                    )
                });
            let mut reason = None;
            let outcome = if a.is_none() {
                reason = Some("credential_missing");
                "unroutable"
            } else if let Some(a) = a
                && current.batches.contains_key(id)
            {
                let reader = k.authorized_snapshot(&a, s).await?;
                let mut allowed = reader.get_node(b.subscriber).await?.is_some();
                allowed &= b.visible(&reader).await?
                    && b.still_routed(&reader, &a, &Settings::read(&doc)?, &current, now)
                        .await?;
                if allowed {
                    let req = DeliveryRequest::new(&b.request, b.subscriber, &reader);
                    match self.sinks[&b.sink].deliver(&req).await {
                        Ok(DeliveryOutcome::Accepted(_)) => "queued_in_sink",
                        Ok(DeliveryOutcome::Skipped(skip)) => {
                            reason = Some(match skip {
                                SkipReason::RecipientUnbound => "recipient_unbound",
                                SkipReason::ProviderMissing => "provider_missing",
                                _ => "unroutable",
                            });
                            "unroutable"
                        }
                        Ok(_) => "failed",
                        Err(err) => {
                            reason = Some(match err {
                                DeliveryError::Unreachable => "unreachable",
                                DeliveryError::Rejected => "rejected",
                                DeliveryError::Timeout => "timeout",
                                _ => "unavailable",
                            });
                            "failed"
                        }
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
                state.receipt(&b, now, outcome).reason = reason.map(str::to_owned);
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
    subscriber: NodeId,
    credential: &str,
    rule: &Rule,
    node: NodeId,
    dest: &Destination,
    implied: bool,
    ts: i64,
) -> &'a mut Batch {
    let group = if dest.chat {
        node
    } else {
        dest.anchor.unwrap_or(node)
    };
    let existing = state
        .batches
        .iter()
        .find(|(_, b)| {
            !b.finalized
                && b.due > ts
                && b.request.item_count < 50
                && b.subscriber == subscriber
                && b.credential == credential
                && b.request.subscription_id == rule.id
                && b.group.or_else(|| b.request.node_ids.first().copied()) == Some(group)
        })
        .map(|(id, _)| id.clone());
    let id = existing.unwrap_or_else(|| ulid::Ulid::new().to_string());
    let b = state.batches.entry(id.clone()).or_insert_with(|| Batch {
        inbox_seq: 0,
        event_rev: Revision::ZERO,
        items: vec![],
        deleted: false,
        authors: Default::default(),
        sources: vec![],
        thread_id: dest.thread,
        group: Some(group),
        loop_scope: dest
            .thread
            .filter(|_| dest.chat)
            .or(dest.anchor)
            .or(Some(node)),
        request: {
            let mut n = Notification::new(id, s.clone(), rule.id.clone(), rule.label.clone());
            n.reply = dest.reply.clone();
            n.anchor = dest.anchor;
            n.instruction = routing::instruction(rule, &n);
            n
        },
        subscriber,
        credential: credential.to_owned(),
        sink: rule.sink.clone(),
        first: ts,
        due: ts,
        expires: ts + WEEK,
        finalized: false,
        max_per_hour: rule.max_per_hour,
        implied,
    });
    if b.sources.is_empty()
        && !b.items.is_empty()
        && let Some(old) = b.request.node_ids.first()
    {
        b.sources.resize(b.items.len(), *old);
    }
    if b.thread_id != dest.thread {
        b.thread_id = None
    }
    b.request.reply = dest.reply.clone();
    b.request.instruction = routing::instruction(rule, &b.request);
    if !b.request.node_ids.contains(&node) {
        b.request.node_ids.push(node)
    }
    b.request.item_count += 1;
    b.due = (ts + rule.coalesce_ms).min(b.first + rule.max_wait_ms);
    b
}
