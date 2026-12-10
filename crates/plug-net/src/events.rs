use super::*;
use async_trait::async_trait;
use axum::{
    extract::Query,
    response::sse::{Event, KeepAlive, Sse},
};
use plug_model::{CommittedEntry, Revision};
use plug_plugin_api::{ActorContext, HookPlugin};
use serde::Deserialize;
use std::{
    collections::HashMap,
    convert::Infallible,
    sync::{Mutex, Weak},
    time::Duration,
};
use tokio::sync::broadcast;

#[derive(Default)]
pub(super) struct BroadcastHook(Mutex<HashMap<SpaceId, Weak<broadcast::Sender<()>>>>);
impl BroadcastHook {
    fn subscribe(&self, s: &SpaceId) -> (Arc<broadcast::Sender<()>>, broadcast::Receiver<()>) {
        let mut spaces = self.0.lock().expect("subscriptions");
        spaces.retain(|_, v| v.strong_count() != 0);
        let sender = spaces.get(s).and_then(Weak::upgrade).unwrap_or_else(|| {
            let sender = Arc::new(broadcast::channel(32).0);
            spaces.insert(s.clone(), Arc::downgrade(&sender));
            sender
        });
        let receiver = sender.subscribe();
        (sender, receiver)
    }
}
#[async_trait]
impl HookPlugin for BroadcastHook {
    fn id(&self) -> &str {
        "plug.net.events"
    }
    async fn on_after_commit(&self, s: &SpaceId, _: &CommittedEntry) -> Result<(), ApiError> {
        if let Some(sender) = self
            .0
            .lock()
            .expect("subscriptions")
            .get(s)
            .and_then(Weak::upgrade)
        {
            let _ = sender.send(());
        }
        Ok(())
    }
}
#[derive(Deserialize)]
pub(super) struct After {
    after_rev: Option<Revision>,
}
async fn replay_page(
    app: &Server,
    actor: &ActorContext,
    space: &SpaceId,
    after: Revision,
) -> Result<Vec<(Revision, Option<CommittedEntry>)>, ApiError> {
    Ok(app
        .kernel
        .authorized_snapshot(actor, space)
        .await?
        .replay_positions(after, PAGE)
        .await?)
}

const PAGE: usize = 128;
pub(super) async fn stream(
    State(app): State<App>,
    Path(id): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(q): Query<After>,
    h: HeaderMap,
) -> Result<Response, HttpError> {
    let space = SpaceId::parse(id)?;
    let mut after = q.after_rev.unwrap_or_default();
    if let Some(last) = auth::one(&h, "last-event-id")? {
        after.0 = after
            .0
            .max(last.parse().map_err(|_| invalid("invalid Last-Event-ID"))?)
    }
    let assertion = auth::assertion(&h)?;
    let (actor, login) = if let Some(proof) = assertion {
        let (a, l) = app.identity(&space, peer, &h, &proof).await?;
        (a, Some(l))
    } else {
        (app.base_actor(&space, peer, &h).await?, None)
    };
    let (sub, mut rx) = app.events.subscribe(&space);
    let mut entries = replay_page(&app, &actor, &space, after).await?;
    let mut stopping = app.stopping.subscribe();
    let stream = async_stream::stream! {
        let _subscription = sub;
        let refresh = || async {
            let Some(login) = &login else {
                return app.base_actor(&space, peer, &h).await;
            };
            let presence = login.authenticate(&app, &space, peer).await?;
            if h.contains_key("authorization") || auth::has_session(&h) {
                let base = app.base_actor(&space, peer, &h).await?;
                if base.id != presence.id {
                    return Err(denied());
                }
                Ok(base)
            } else {
                Ok(presence)
            }
        };
        loop {
            if *stopping.borrow() {
                return;
            }
            let full = entries.len() == PAGE;
            for (rev, entry) in entries {
                after = rev;
                let entry = entry.unwrap_or_else(|| CommittedEntry {
                    rev, actor_id: plug_model::ActorId::system("redacted"), timestamp_ms: 0,
                    ontology_rev: 0, node_diffs: vec![], edge_diffs: vec![], redacted: true,
                });
                let event = Event::default().id(after.to_string()).event("commit");
                let Ok(event) = event.json_data(entry) else { return };
                yield Ok::<_, Infallible>(event);
            }
            if !full {
                // A lagged receiver catches up from its cursor. Periodic reads
                // also discover commits from another writer after a handover.
                tokio::select! {
                    _ = stopping.changed() => return,
                    _ = rx.recv() => {},
                    _ = tokio::time::sleep(Duration::from_secs(15)) => {},
                }
            }
            let Ok(current) = refresh().await else { return };
            if current.id != actor.id {
                return;
            }
            let Ok(page) = replay_page(&app, &current, &space, after).await else { return };
            entries = page;
        }
    };
    Ok(Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keepalive"),
        )
        .into_response())
}
