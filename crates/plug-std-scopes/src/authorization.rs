use super::*;

pub struct ScopesOverlayAuthorizationPlugin {
    scopes: ScopesPlugin,
    store: Arc<dyn StorageDriver>,
    clock: Arc<dyn Clock>,
}

impl ScopesOverlayAuthorizationPlugin {
    pub fn new(scopes: ScopesPlugin, store: Arc<dyn StorageDriver>, clock: Arc<dyn Clock>) -> Self {
        Self {
            scopes,
            store,
            clock,
        }
    }

    async fn for_node(
        &self,
        view: &ScopeView<'_>,
        req: &AuthorizationRequest<'_>,
        node: &Node,
    ) -> Result<AuthorizationDecision, ApiError> {
        for scope in view.overlays(node).await? {
            for rule in &view.policy.overlays[&scope.id].forbid_rules {
                let action = req.action.action_name();
                if !rule.actions.is_empty() && !rule.actions.iter().any(|a| a == action) {
                    continue;
                }
                let (before, after) = match &req.resource {
                    AuthorizationResource::NodeMutation { before, after } => (*before, *after),
                    _ => (Some(node), Some(node)),
                };
                let fields = match &req.action {
                    AuthorizationAction::PatchNode { changed_fields } => changed_fields.as_slice(),
                    _ => &[],
                };
                let edge = match &req.resource {
                    AuthorizationResource::Edge(e) => Some(e),
                    _ => None,
                };
                let vars = [
                    ("node".into(), json!(node)),
                    ("scope".into(), json!(scope)),
                    ("action".into(), json!(action)),
                    ("actor".into(), json!(req.actor)),
                    ("changed_fields".into(), json!(fields)),
                    ("edge".into(), json!(edge)),
                    ("before".into(), json!(before)),
                    ("old_node".into(), json!(before)),
                    ("after".into(), json!(after)),
                    ("new_node".into(), json!(after)),
                ]
                .into();
                if view.predicate(&rule.when, vars).await? {
                    return Ok(AuthorizationDecision::Deny {
                        reason: format!("action forbidden by scope {}", scope.id),
                        policy_id: rule.id.as_deref().map(Into::into),
                    });
                }
            }
        }
        Ok(AuthorizationDecision::Abstain)
    }

    async fn evaluate(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        if !matches!(
            req.resource,
            AuthorizationResource::Node(_)
                | AuthorizationResource::NodeMutation { .. }
                | AuthorizationResource::Edge(_)
        ) {
            return Ok(AuthorizationDecision::Abstain);
        }
        let meta = req.reader.space_meta().await?;
        let doc = req
            .reader
            .get_ontology(meta.ontology_rev)
            .await?
            .ok_or_else(|| violation("missing scope ontology"))?;
        let policy = self.scopes.policy(&doc)?;
        if policy.overlays.values().all(|o| o.forbid_rules.is_empty()) {
            return Ok(AuthorizationDecision::Abstain);
        }
        let view = ScopeView {
            policy: &policy,
            reader: req.reader,
            doc: &doc,
            actor: req.actor,
            space: req.space_id,
            now: self.clock.now_ms(),
            eval: self.scopes.evaluator.as_deref(),
        };
        match &req.resource {
            AuthorizationResource::Node(node) => self.for_node(&view, req, node).await,
            AuthorizationResource::NodeMutation { before, after } => {
                // The staged reader may already have detached a scope edge or
                // deleted the source scope. Recheck the original ancestry too.
                if let Some(node) = before {
                    let base = self.store.snapshot(req.space_id).await?;
                    let previous = ScopeView {
                        reader: base.as_ref(),
                        ..view
                    };
                    let d = self.for_node(&previous, req, node).await?;
                    if matches!(d, AuthorizationDecision::Deny { .. }) {
                        return Ok(d);
                    }
                }
                if let Some(node) = after {
                    return self.for_node(&view, req, node).await;
                }
                Ok(AuthorizationDecision::Abstain)
            }
            AuthorizationResource::Edge(edge) => {
                let mut endpoints = vec![edge.from];
                if let Endpoint::Local(to) = edge.to {
                    endpoints.push(to);
                }
                for id in &endpoints {
                    if let Some(node) = req.reader.get_node(*id).await? {
                        let decision = self.for_node(&view, req, &node).await?;
                        if matches!(decision, AuthorizationDecision::Deny { .. }) {
                            return Ok(decision);
                        }
                    } else if req.action == AuthorizationAction::ReadEdge {
                        return Err(violation("missing local scope authorization endpoint"));
                    }
                }
                if req.action != AuthorizationAction::ReadEdge {
                    let base = self.store.snapshot(req.space_id).await?;
                    let previous = ScopeView {
                        reader: base.as_ref(),
                        ..view
                    };
                    for id in endpoints {
                        if let Some(node) = base.get_node(id).await? {
                            let decision = self.for_node(&previous, req, &node).await?;
                            if matches!(decision, AuthorizationDecision::Deny { .. }) {
                                return Ok(decision);
                            }
                        }
                    }
                }
                Ok(AuthorizationDecision::Abstain)
            }
            _ => Ok(AuthorizationDecision::Abstain),
        }
    }
}

#[async_trait]
impl AuthorizationPlugin for ScopesOverlayAuthorizationPlugin {
    fn id(&self) -> &str {
        PLUGIN_ID
    }
    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        Ok(self
            .evaluate(req)
            .await
            .unwrap_or_else(|_| AuthorizationDecision::Deny {
                reason: "scope overlay evaluation failed".into(),
                policy_id: None,
            }))
    }
}
