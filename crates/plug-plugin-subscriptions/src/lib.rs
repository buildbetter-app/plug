//! Expression-based subscriptions and durable reference deliveries.
mod evaluate;
mod extension;
mod identity;
mod model;
#[cfg(test)]
mod tests;
mod worker;
use async_trait::async_trait;
use model::*;
use plug_kernel::Kernel;
use plug_model::*;
use plug_plugin_api::*;
use plug_std_cel::{CelEvaluator, node_value};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use tokio::sync::Notify;

pub const ID: &str = "plug.subscriptions";
const SYSTEM: &str = "plug-subscriptions";
fn invalid(message: &str) -> ApiError {
    ApiError::new(ErrorCode::InvalidRequest, message)
}
fn denied() -> ApiError {
    ApiError::new(ErrorCode::Forbidden, "subscription access denied")
}
fn conflict() -> ApiError {
    ApiError::new(ErrorCode::WriteConflict, "subscription inputs changed")
}
fn principal(a: &ActorContext) -> Option<NodeId> {
    let id: NodeId = serde_json::from_value(a.claims.get("principal_node_id")?.clone()).ok()?;
    (a.id.as_str() == format!("node:{id}")).then_some(id)
}
async fn ontology(r: &dyn StorageReader) -> Result<Arc<OntologyDocument>, ApiError> {
    r.get_ontology_arc(r.space_meta().await?.ontology_rev)
        .await?
        .ok_or_else(|| invalid("missing ontology"))
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Notification {
    pub delivery_id: String,
    pub space_id: SpaceId,
    pub subscription_id: String,
    pub rule_label: String,
    pub item_count: usize,
    pub node_ids: Vec<NodeId>,
    pub instruction: String,
}

// Routing happens in-process through the recipient's authorized snapshot.
// Only the reference notification crosses the delivery boundary.
pub struct DeliveryRequest<'a> {
    pub notification: &'a Notification,
    pub subscriber_id: NodeId,
    pub reader: &'a plug_kernel::AuthorizedReader,
}
pub enum DeliveryOutcome {
    Delivered,
    Skipped,
}
#[async_trait]
pub trait DeliverySink: Send + Sync {
    fn id(&self) -> &str;
    async fn deliver(&self, req: &DeliveryRequest<'_>) -> Result<DeliveryOutcome, String>;
}
#[derive(Clone, Default)]
pub struct SubscriptionsPlugin {
    wake: Arc<Notify>,
    sinks: BTreeMap<String, Arc<dyn DeliverySink>>,
}
impl SubscriptionsPlugin {
    pub fn new(sinks: Vec<Arc<dyn DeliverySink>>) -> Self {
        Self {
            wake: Default::default(),
            sinks: sinks.into_iter().map(|s| (s.id().into(), s)).collect(),
        }
    }
}
#[async_trait]
impl HookPlugin for SubscriptionsPlugin {
    fn id(&self) -> &str {
        ID
    }
    async fn on_after_commit(&self, _: &SpaceId, _: &CommittedEntry) -> Result<(), ApiError> {
        self.wake.notify_one();
        Ok(())
    }
}
#[async_trait]
impl GraphPlugin for SubscriptionsPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: ID.into(),
            traits: vec![],
            default_node_types: Default::default(),
            default_edge_types: Default::default(),
            commands: [
                "subscribe",
                "unsubscribe",
                "pause",
                "resume",
                "ack",
                "checkpoint",
            ]
            .into_iter()
            .map(|s| PluginCommandSpec {
                name: s.into(),
                description: format!("Subscription {s}"),
                params_schema: json!({"type":"object"}),
            })
            .collect(),
        }
    }
    fn validate_ontology(&self, ctx: &OntologyCompileView<'_>) -> Result<(), ApiError> {
        let settings = Settings::read(ctx.ontology)?;
        let mut ids = BTreeSet::new();
        for expr in [
            settings.list_all_when,
            settings.manage_when,
            settings.agent_when,
        ]
        .into_iter()
        .flatten()
        {
            CelEvaluator.validate_expr(&expr)?;
        }
        for i in settings.implied {
            i.rule.validate()?;
            if !ids.insert(i.rule.id) {
                return Err(invalid("duplicate implied rule"));
            }
            CelEvaluator.validate_expr(&i.when)?;
            CelEvaluator.validate_expr(&i.recipients_expr)?;
        }
        Ok(())
    }
    async fn handle_command(
        &self,
        space: &SpaceId,
        actor: &ActorContext,
        cmd: &PluginCommand,
        r: &dyn StorageReader,
        now: i64,
    ) -> Result<PluginCommandPlan, ApiError> {
        let head = r.space_meta().await?.head_rev;
        let p = &cmd.params;
        let next = if cmd.name == "checkpoint" {
            if actor != &ActorContext::system(SYSTEM) {
                return Err(denied());
            }
            if p["base"] != json!(head) {
                return Err(conflict());
            }
            serde_json::from_value(p["state"].clone()).map_err(|_| invalid("invalid checkpoint"))?
        } else {
            let mut state = State::load(r, now).await?;
            let doc = ontology(r).await?;
            let cfg = Settings::read(&doc)?;
            let owner = principal(actor);
            let supplied = p
                .get("subscriber_id")
                .map(|v| serde_json::from_value::<NodeId>(v.clone()))
                .transpose()
                .map_err(|_| invalid("invalid subscriber_id"))?;
            let target = supplied
                .or(owner)
                .ok_or_else(|| invalid("subscriber_id required"))?;
            if Some(target) != owner
                && !identity::privileged(r, actor, space, &cfg, Some(target), now).await?
            {
                return Err(denied());
            }
            let id = p["id"].as_str().ok_or_else(|| invalid("id required"))?;
            match cmd.name.as_str() {
                "subscribe" => {
                    let mut value = p.clone();
                    value["subscriber_id"] = json!(target);
                    let def: Subscription = serde_json::from_value(value)
                        .map_err(|_| invalid("invalid subscription definition"))?;
                    def.rule.validate()?;
                    CelEvaluator.validate_expr(&def.expr)?;
                    if state.subscriptions.contains_key(id)
                        || cfg.implied.iter().any(|i| i.rule.id == id)
                    {
                        return Err(ApiError::new(
                            ErrorCode::AlreadyExists,
                            "subscription ID in use",
                        ));
                    }
                    if !identity::eligible(r, &doc, target, actor, now).await? {
                        return Err(invalid("inactive or unavailable subscriber"));
                    }
                    let own = Some(target) == owner;
                    state.subscriptions.insert(
                        id.into(),
                        Explicit {
                            def,
                            since: head.next(),
                            ceiling: own.then(|| actor.caveats.clone()),
                            credential: own
                                .then(|| {
                                    actor
                                        .claims
                                        .get("credential_ref")
                                        .and_then(Value::as_str)
                                        .map(str::to_owned)
                                })
                                .flatten(),
                        },
                    );
                }
                "ack" => {
                    if !state
                        .batches
                        .get(id)
                        .is_some_and(|b| b.subscriber == target && b.finalized)
                    {
                        return Err(denied());
                    }
                    let b = state.batches.remove(id).expect("checked");
                    state.receipt(&b, now, "acked");
                }
                "unsubscribe" | "pause" | "resume" => {
                    let d = state
                        .subscriptions
                        .get_mut(id)
                        .filter(|d| d.def.subscriber_id == target)
                        .ok_or_else(denied)?;
                    if cmd.name == "unsubscribe" {
                        state.subscriptions.remove(id);
                    } else {
                        d.def.paused = cmd.name == "pause";
                        d.since = head.next();
                    }
                    if cmd.name != "resume" {
                        state.batches.retain(|_, b| b.request.subscription_id != id);
                    }
                }
                _ => return Err(invalid("unknown subscription command")),
            }
            state
        };
        Ok(PluginCommandPlan {
            plugin_state_ops: vec![PluginStateOp::Set {
                plugin_id: ID.into(),
                key: b"state".to_vec(),
                value: serde_json::to_vec(&next).map_err(|_| invalid("state encoding failed"))?,
                expires_at_ms: None,
            }],
            intents: vec![PluginIntent {
                plugin_id: ID.into(),
                kind: cmd.name.clone(),
                target: None,
                payload: json!(head),
            }],
            ..Default::default()
        })
    }
    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        for i in ctx.intents {
            if i.payload != json!(ctx.reader.space_meta().await?.head_rev) {
                return Err(conflict());
            }
        }
        Ok(())
    }
}
