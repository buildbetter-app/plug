use super::*;
use std::{future::Future, pin::Pin};

pub(super) struct ScopeView<'a> {
    pub policy: &'a Policy,
    pub reader: &'a dyn StorageReader,
    pub doc: &'a OntologyDocument,
    pub actor: &'a ActorContext,
    pub space: &'a SpaceId,
    pub now: i64,
    pub eval: Option<&'a dyn ExprEvaluator>,
}

impl ScopeView<'_> {
    pub async fn predicate(
        &self,
        expr: &str,
        vars: BTreeMap<String, Value>,
    ) -> Result<bool, ApiError> {
        self.eval
            .ok_or_else(|| violation("scope evaluator unavailable"))?
            .eval_bool(
                expr,
                &ExprEvalCtx {
                    actor: self.actor,
                    space_id: self.space,
                    ontology: Some(self.doc),
                    reader: self.reader,
                    now_ms: self.now,
                    vars,
                },
            )
            .await
    }

    async fn active(&self, scope: &Node) -> Result<bool, ApiError> {
        let cfg = &self.policy.scopes[&scope.node_type];
        match &cfg.active_when {
            Some(expr) => {
                self.predicate(
                    expr,
                    [
                        ("node".into(), json!(scope)),
                        ("scope".into(), json!(scope)),
                    ]
                    .into(),
                )
                .await
            }
            None => Ok(true),
        }
    }

    fn visit<'a>(
        &'a self,
        id: NodeId,
        depth: usize,
        path: &'a mut BTreeSet<NodeId>,
        done: &'a mut BTreeMap<NodeId, (Node, usize)>,
    ) -> Pin<Box<dyn Future<Output = Result<usize, ApiError>> + Send + 'a>> {
        Box::pin(async move {
            if depth + done.get(&id).map_or(0, |(_, height)| *height) > MAX_DEPTH {
                return Err(ApiError::new(
                    ErrorCode::ClosureTooLarge,
                    "scope hierarchy exceeds 32 edges",
                ));
            }
            if let Some((_, height)) = done.get(&id) {
                return Ok(*height);
            }
            if !path.insert(id) {
                return Err(ApiError::new(
                    ErrorCode::CycleDetected,
                    "cycle in scope hierarchy",
                ));
            }
            let node = self
                .reader
                .get_node(id)
                .await?
                .ok_or_else(|| violation(format!("missing scope {id}")))?;
            let cfg = self
                .policy
                .scopes
                .get(&node.node_type)
                .ok_or_else(|| violation(format!("node {id} does not compose std.scope")))?;
            let mut height = 0;
            if let Some(kind) = &cfg.hierarchy_edge {
                for edge in self.reader.list_edges_out(id, Some(kind)).await? {
                    if !cfg.allow_nesting {
                        return Err(violation(format!("nesting disabled for scope {id}")));
                    }
                    let Endpoint::Local(parent) = edge.to else {
                        return Err(violation("scope parent must be a local node"));
                    };
                    height = height.max(1 + self.visit(parent, depth + 1, path, done).await?);
                }
            }
            path.remove(&id);
            done.insert(id, (node, height));
            Ok(height)
        })
    }

    fn membership(&self, node: &Node) -> Result<Option<NodeId>, ApiError> {
        if !self.policy.scoped.contains(&node.node_type) {
            return Ok(None);
        }
        node.fields
            .get("scope_id")
            .filter(|v| !v.is_null())
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| violation("scope_id must be a string"))?
                    .parse::<NodeId>()
                    .map_err(|_| violation("invalid scope_id"))
            })
            .transpose()
    }

    /// All active overlay owners applicable to this subject, including a scope
    /// node's own lineage and a scoped node's explicit membership.
    pub async fn overlays(&self, node: &Node) -> Result<Vec<Node>, ApiError> {
        let mut visited = BTreeMap::new();
        let mut path = BTreeSet::new();
        if let Some(id) = self.membership(node)? {
            self.visit(id, 0, &mut path, &mut visited).await?;
            if !self.active(&visited[&id].0).await? {
                return Err(violation(format!("inactive scope {id}")));
            }
        }
        if self.policy.scopes.contains_key(&node.node_type) {
            self.visit(node.id, 0, &mut path, &mut visited).await?;
        }
        let mut owners = Vec::new();
        for (id, (scope, _)) in visited {
            if self.policy.overlays.contains_key(&id) {
                if !self.policy.scopes[&scope.node_type].allow_overlay {
                    return Err(violation(format!("scope {id} disallows overlays")));
                }
                if self.active(&scope).await? {
                    owners.push(scope);
                }
            }
        }
        Ok(owners)
    }

    pub async fn validate(&self, node: &Node) -> Result<(), ApiError> {
        for scope in self.overlays(node).await? {
            if let Some(schema) = self
                .policy
                .validators
                .get(&(scope.id, node.node_type.clone()))
            {
                schema
                    .validate(&Value::Object(node.fields.clone()))
                    .map_err(|e| {
                        violation(format!("scope {} overlay on {}: {e}", scope.id, node.id))
                    })?;
            }
        }
        Ok(())
    }

    /// Reparenting changes the effective schema for existing descendants too.
    /// Follow incoming edges only when that child's type declares the edge as
    /// its hierarchy. A shared parent in a DAG is visited once.
    pub async fn validate_subtrees(&self, roots: BTreeSet<NodeId>) -> Result<(), ApiError> {
        let mut queue: Vec<_> = roots.into_iter().collect();
        let mut affected = BTreeSet::new();
        while let Some(id) = queue.pop() {
            if !affected.insert(id) {
                continue;
            }
            if let Some(scope) = self.reader.get_node(id).await? {
                self.validate(&scope).await?;
            } else if self.policy.overlays.contains_key(&id) {
                return Err(violation(format!("missing overlay owner {id}")));
            }
            for edge in self
                .reader
                .list_edges_in(&Endpoint::Local(id), None)
                .await?
            {
                if let Some(child) = self.reader.get_node(edge.from).await?
                    && self
                        .policy
                        .scopes
                        .get(&child.node_type)
                        .and_then(|cfg| cfg.hierarchy_edge.as_ref())
                        == Some(&edge.kind)
                {
                    queue.push(child.id);
                }
            }
        }
        // scope_id is a string index, whereas the ULID parser also accepts
        // lowercase spellings. Scan scoped types in pages so both spellings
        // and the kernel's uncommitted membership changes are visible.
        for ty in &self.policy.scoped {
            let mut after = None;
            loop {
                let members = self.reader.scan_nodes(Some(ty), after, 256).await?;
                for member in &members {
                    if self
                        .membership(member)?
                        .is_some_and(|id| affected.contains(&id))
                    {
                        self.validate(member).await?;
                    }
                }
                if members.len() < 256 {
                    break;
                }
                after = members.last().map(|n| n.id);
            }
        }
        Ok(())
    }

    pub async fn validate_all(&self) -> Result<(), ApiError> {
        for id in self.policy.overlays.keys() {
            let owner = self
                .reader
                .get_node(*id)
                .await?
                .ok_or_else(|| violation(format!("missing overlay owner {id}")))?;
            if !self
                .policy
                .scopes
                .get(&owner.node_type)
                .is_some_and(|c| c.allow_overlay)
            {
                return Err(violation(format!(
                    "overlay requires an opted-in scope: {id}"
                )));
            }
        }
        let mut after = None;
        loop {
            let nodes = self.reader.scan_nodes(None, after, 256).await?;
            for node in &nodes {
                self.validate(node).await?;
            }
            if nodes.len() < 256 {
                return Ok(());
            }
            after = nodes.last().map(|n| n.id);
        }
    }
}
