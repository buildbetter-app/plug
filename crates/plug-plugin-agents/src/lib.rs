//! Space-scoped graph principal bindings for agent runtime providers.
use async_trait::async_trait;
use plug_capability_api::{agents::*, notify::*};
use plug_model::{ApiError, ErrorCode, Node, NodeId, OntologyDocument};
use plug_net::{PluginExtension, PluginQueryContext, PluginRequestContext};
use plug_plugin_api::{
    Clock, ExprEvalCtx, ExprEvaluator, GraphPlugin, GraphPluginManifest, OntologyCompileView,
    SkillFragment, StorageReader, SystemClock,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
pub const ID: &str = "plug.agents";
fn invalid(msg: &str) -> ApiError {
    ApiError::new(ErrorCode::InvalidRequest, msg)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    bindings: Vec<Binding>,
    directory_when: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    node_types: Vec<String>,
    provider: ProviderId,
    id_field: String,
}
type Address = (ProviderId, RuntimeAgentId);
impl Settings {
    fn read(doc: &OntologyDocument) -> Result<Self, ApiError> {
        doc.plugins
            .get(&ID.into())
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map(Option::unwrap_or_default)
            .map_err(|_| invalid("invalid agent bindings"))
    }
    fn address(&self, node: &Node) -> Option<Address> {
        let binding = self
            .bindings
            .iter()
            .find(|b| b.node_types.iter().any(|t| t == node.node_type.as_str()))?;
        Some((
            binding.provider.clone(),
            RuntimeAgentId::new(node.fields.get(&binding.id_field)?.as_str()?).ok()?,
        ))
    }
    async fn bound_nodes(
        &self,
        r: &dyn StorageReader,
    ) -> Result<BTreeMap<NodeId, Address>, ApiError> {
        let mut nodes = BTreeMap::new();
        for ty in self.bindings.iter().flat_map(|b| &b.node_types) {
            let mut after = None;
            loop {
                let rows = r.scan_nodes(Some(&ty.as_str().into()), after, 256).await?;
                if rows.is_empty() {
                    break;
                }
                after = rows.last().map(|n| n.id);
                nodes.extend(rows.iter().filter_map(|n| Some((n.id, self.address(n)?))));
            }
        }
        Ok(nodes)
    }
}
pub struct AgentsPlugin {
    messaging: BTreeMap<ProviderId, Arc<dyn AgentMessaging>>,
    management: BTreeMap<ProviderId, Arc<dyn AgentManagement>>,
    evaluator: Option<Arc<dyn ExprEvaluator>>,
}
impl AgentsPlugin {
    pub fn new(
        messaging: Vec<Arc<dyn AgentMessaging>>,
        management: Vec<Arc<dyn AgentManagement>>,
    ) -> Self {
        Self {
            messaging: messaging
                .into_iter()
                .map(|p| (p.provider_id().clone(), p))
                .collect(),
            management: management
                .into_iter()
                .map(|p| (p.provider_id().clone(), p))
                .collect(),
            evaluator: None,
        }
    }
    pub fn with_evaluator(mut self, evaluator: Arc<dyn ExprEvaluator>) -> Self {
        self.evaluator = Some(evaluator);
        self
    }
    async fn resolve(
        &self,
        r: &dyn StorageReader,
        id: NodeId,
    ) -> Result<Option<Address>, DeliveryError> {
        let meta = r
            .space_meta()
            .await
            .map_err(|_| DeliveryError::Unavailable)?;
        let doc = r
            .get_ontology_arc(meta.ontology_rev)
            .await
            .map_err(|_| DeliveryError::Unavailable)?
            .ok_or(DeliveryError::Unavailable)?;
        let cfg = Settings::read(&doc).map_err(|_| DeliveryError::Unavailable)?;
        Ok(r.get_node(id)
            .await
            .map_err(|_| DeliveryError::Unavailable)?
            .and_then(|n| cfg.address(&n)))
    }
    fn providers(&self) -> Value {
        let ids: BTreeSet<_> = self
            .messaging
            .keys()
            .chain(self.management.keys())
            .collect();
        let rows = ids
            .into_iter()
            .map(|id| {
                let messaging = self.messaging.get(id);
                let management = self.management.get(id);
                let display_name = messaging
                    .map(|p| p.display_name())
                    .or_else(|| management.map(|p| p.display_name()));
                json!({
                    "id": id,
                    "display_name": display_name,
                    "messaging": messaging.map(|p|p.capabilities()).unwrap_or_default(),
                    "management": management.map(|p|p.capabilities()).unwrap_or_default()
                })
            })
            .collect::<Vec<_>>();
        json!({"providers":rows})
    }
}
#[async_trait]
impl NotificationSink for AgentsPlugin {
    fn ids(&self) -> &[&str] {
        &["agent", "paseo"]
    }
    async fn binding(
        &self,
        r: &dyn StorageReader,
        id: NodeId,
    ) -> Result<Option<bool>, DeliveryError> {
        Ok(Some(self.resolve(r, id).await?.is_some()))
    }
    async fn deliver(&self, req: &DeliveryRequest<'_>) -> Result<DeliveryOutcome, DeliveryError> {
        if req
            .reader
            .space_meta()
            .await
            .map_err(|_| DeliveryError::Unavailable)?
            .space_id
            != req.notification.space_id
        {
            return Err(DeliveryError::Rejected);
        }
        let Some((provider, id)) = self.resolve(req.reader, req.subscriber_id).await? else {
            return Ok(DeliveryOutcome::Skipped(SkipReason::RecipientUnbound));
        };
        let Some(provider) = self.messaging.get(&provider) else {
            return Ok(DeliveryOutcome::Skipped(SkipReason::ProviderMissing));
        };
        let n = req.notification;
        let mut text = format!(
            "{}\nSpace: {}\nSubscription: {}\nDelivery ID: {}",
            n.rule_label, n.space_id, n.subscription_id, n.delivery_id
        );
        if let Some(anchor) = n.anchor {
            text.push_str(&format!("\nAnchor: {anchor}"))
        }
        if let Some(reply) = &n.reply {
            text.push_str(&format!(
                "\nReply in Plug ({}): {}",
                reply.target, reply.node_id
            ))
        }
        for node in &n.node_ids {
            text.push_str(&format!("\nReference: {node}"))
        }
        text.push('\n');
        text.push_str(&n.instruction);
        let receipt = provider
            .send(&id, &OutboundMessage::queued(text, n.delivery_id.clone()))
            .await
            .map_err(|err| match err {
                AgentError::NotFound | AgentError::Unreachable => DeliveryError::Unreachable,
                AgentError::Timeout => DeliveryError::Timeout,
                AgentError::Rejected => DeliveryError::Rejected,
                _ => DeliveryError::Unavailable,
            })?;
        Ok(DeliveryOutcome::Accepted(receipt.accepted))
    }
}
impl GraphPlugin for AgentsPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            plugin_id: ID.into(),
            traits: vec![],
            commands: vec![],
            default_node_types: Default::default(),
            default_edge_types: Default::default(),
            skills: vec![SkillFragment::new(
                "plug.agents/directory",
                "Find runtime agents",
                "Use plug plugin query plug.agents directory to find agents available in this space. Replies belong in the Plug thread.",
            )],
        }
    }
    fn validate_ontology(&self, c: &OntologyCompileView<'_>) -> Result<(), ApiError> {
        let cfg = Settings::read(c.ontology)?;
        let mut seen = BTreeSet::new();
        for b in &cfg.bindings {
            if b.id_field.is_empty()
                || b.node_types.is_empty()
                || b.node_types.iter().any(|t| {
                    !seen.insert(t)
                        || !c
                            .ontology
                            .node_types
                            .get(&t.as_str().into())
                            .is_some_and(|ty| {
                                ty.compose
                                    .iter()
                                    .any(|t| t.trait_key.as_str() == "std.principal")
                            })
                })
            {
                return Err(invalid(
                    "agent bindings need distinct principal types and an ID field",
                ));
            }
        }
        if let (Some(eval), Some(expr)) = (&self.evaluator, cfg.directory_when) {
            eval.validate_expr(&expr)?
        }
        Ok(())
    }
}
#[async_trait]
impl PluginExtension for AgentsPlugin {
    fn plugin_id(&self) -> &str {
        ID
    }
    async fn http(&self, c: PluginRequestContext<'_>) -> Result<Value, ApiError> {
        if c.method.as_str() != "GET" {
            return Err(ApiError::new(ErrorCode::NotFound, "unknown agent route"));
        }
        let params = if let Some(ids) = c.query.get("principal_ids") {
            json!({"principal_ids":serde_json::from_str::<Vec<NodeId>>(ids).map_err(|_|invalid("invalid principal_ids"))?})
        } else {
            json!({})
        };
        self.query(PluginQueryContext {
            space_id: c.space_id,
            actor: c.actor,
            kernel: c.kernel,
            catalog: c.catalog,
            name: c.path.trim_matches('/'),
            params: &params,
        })
        .await
    }
    async fn query(&self, c: PluginQueryContext<'_>) -> Result<Value, ApiError> {
        let view = c.kernel.authorized_snapshot(c.actor, c.space_id).await?;
        if c.name == "providers" {
            return Ok(self.providers());
        }
        let meta = view.space_meta().await?;
        let doc = view
            .get_ontology_arc(meta.ontology_rev)
            .await?
            .ok_or_else(|| invalid("missing ontology"))?;
        let cfg = Settings::read(&doc)?;
        match c.name {
            "presence" => {
                let ids: Vec<NodeId> = serde_json::from_value(c.params["principal_ids"].clone())
                    .map_err(|_| invalid("principal_ids must be an array of local IDs"))?;
                if ids.len() > 256 {
                    return Err(invalid("at most 256 principals"));
                }
                let mut rows = Vec::new();
                let mut groups: BTreeMap<ProviderId, Vec<(NodeId, RuntimeAgentId)>> =
                    BTreeMap::new();
                for id in ids.into_iter().collect::<BTreeSet<_>>() {
                    if let Some(n) = view.get_node(id).await?
                        && doc.node_types.get(&n.node_type).is_some_and(|ty| {
                            ty.compose
                                .iter()
                                .any(|t| t.trait_key.as_str() == "std.principal")
                        })
                    {
                        match cfg.address(&n) {
                            Some((p, a)) => groups.entry(p).or_default().push((id, a)),
                            None => rows.push(
                                json!({"principal_id":id,"provider":null,"presence":"unbound"}),
                            ),
                        }
                    }
                }
                for (id, pairs) in groups {
                    let ids = pairs.iter().map(|(_, a)| a.clone()).collect::<Vec<_>>();
                    let mut statuses = BTreeMap::new();
                    if let Some(p) = self.messaging.get(&id) {
                        statuses.extend(p.presence(&ids).await.unwrap_or_default())
                    }
                    for (n, a) in pairs {
                        rows.push(json!({"principal_id":n,"provider":id,"presence":statuses.get(&a).unwrap_or(&Presence::Unknown)}))
                    }
                }
                Ok(json!({"presence":rows}))
            }
            "directory" => {
                let bound = cfg.bound_nodes(&view).await?;
                let allow = if let (Some(expr), Some(eval)) = (&cfg.directory_when, &self.evaluator)
                {
                    eval.eval_bool(
                        expr,
                        &ExprEvalCtx {
                            space_id: c.space_id,
                            actor: c.actor,
                            reader: &view,
                            ontology: Some(&doc),
                            vars: Default::default(),
                            now_ms: SystemClock.now_ms(),
                        },
                    )
                    .await
                    .unwrap_or(false)
                } else {
                    false
                };
                // A hidden bound principal must never be reclassified as an unbound agent.
                let occupied = if allow {
                    let raw = c.kernel.storage().snapshot(c.space_id).await?;
                    if raw.space_meta().await?.head_rev != meta.head_rev {
                        return Err(ApiError::new(ErrorCode::WriteConflict, "directory changed"));
                    }
                    cfg.bound_nodes(raw.as_ref())
                        .await?
                        .into_values()
                        .collect::<BTreeSet<_>>()
                } else {
                    BTreeSet::new()
                };
                let mut runtime = BTreeMap::new();
                for (p, g) in &self.management {
                    if !allow && !bound.values().any(|(id, _)| id == p) {
                        continue;
                    }
                    let mut filter = AgentFilter::default();
                    filter.include_archived = true;
                    for a in g.list(&filter).await.unwrap_or_default() {
                        runtime.insert((p.clone(), a.id.clone()), a);
                    }
                }
                let mut rows = Vec::new();
                let row = |principal: Option<NodeId>,
                           (provider, id): &Address,
                           info: Option<&RuntimeAgent>| {
                    json!({
                        "principal_id": principal,
                        "provider": provider,
                        "runtime_agent_id": id,
                        "name": info.map(|a|&a.name),
                        "presence": info.map(|a|&a.presence).unwrap_or(&Presence::Unknown),
                        "workspace_title": info.and_then(|a|a.workspace.as_ref()?.title.as_ref())
                    })
                };
                for (n, addr) in bound {
                    rows.push(row(Some(n), &addr, runtime.get(&addr)))
                }
                if allow {
                    for (addr, a) in &runtime {
                        if !occupied.contains(addr) {
                            rows.push(row(None, addr, Some(a)))
                        }
                    }
                }
                Ok(json!({"agents":rows}))
            }
            _ => Err(ApiError::new(ErrorCode::NotFound, "unknown agent query")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn field_name_and_node_type_both_come_from_the_space() {
        let cfg:Settings=serde_json::from_value(json!({"bindings":[{"node_types":["helper"],"provider":"demo","id_field":"runtime_handle"}]})).unwrap();
        let mut n:Node=serde_json::from_value(json!({
            "id":"helper-1","space_id":"demo","node_type":"helper","fields":{"runtime_handle":"worker-3"},
            "rev":1,"created_at_ms":0,"updated_at_ms":0,"created_by":"human"
        })).unwrap();
        let (provider, runtime) = cfg.address(&n).unwrap();
        assert_eq!(provider.as_str(), "demo");
        assert_eq!(runtime.as_str(), "worker-3");
        n.node_type = "other".into();
        assert!(cfg.address(&n).is_none());
        n.node_type = "helper".into();
        n.fields.insert("runtime_handle".into(), json!("--help"));
        assert!(cfg.address(&n).is_none());
    }
}
