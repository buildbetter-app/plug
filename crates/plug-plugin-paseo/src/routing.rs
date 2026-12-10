use super::*;
use std::collections::BTreeSet;

struct Graph<'a> {
    kernel: &'a Kernel,
    actor: &'a ActorContext,
    space: &'a SpaceId,
}

impl Graph<'_> {
    async fn node(&self, id: NodeId) -> Result<Node, ApiError> {
        self.kernel.get_node(self.actor, self.space, id).await
    }
    async fn outgoing(&self, ids: &[NodeId], kind: &str) -> Result<Vec<NodeId>, ApiError> {
        let edges = self
            .kernel
            .list_edges_out_batch(self.actor, self.space, ids, Some(&kind.into()))
            .await?;
        Ok(edges
            .into_iter()
            .filter_map(|e| match e.to {
                Endpoint::Local(id) => Some(id),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect())
    }
    async fn incoming(&self, ids: &[NodeId], kind: &str) -> Result<Vec<NodeId>, ApiError> {
        let targets = ids.iter().copied().map(Endpoint::Local).collect::<Vec<_>>();
        let edges = self
            .kernel
            .list_edges_in_batch(self.actor, self.space, &targets, Some(&kind.into()))
            .await?;
        Ok(edges
            .into_iter()
            .map(|e| e.from)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect())
    }
    async fn projects(&self, target: &Node) -> Result<Vec<NodeId>, ApiError> {
        if target.node_type.as_str() == "project" {
            return Ok(vec![target.id]);
        }
        let mut projects = self.outgoing(&[target.id], "in_project").await?;
        if projects.is_empty() && target.node_type.as_str() == "task" {
            let milestones = self.outgoing(&[target.id], "in_milestone").await?;
            projects = self.outgoing(&milestones, "in_project").await?;
        }
        Ok(projects)
    }
    async fn managers(&self, projects: &[NodeId]) -> Result<Vec<(Node, Node)>, ApiError> {
        let mut found = Vec::new();
        let mut seen = HashSet::new();
        let mut level = projects.to_vec();
        while !level.is_empty() {
            level.retain(|id| seen.insert(*id));
            if seen.len() > 5000 {
                return Err(ApiError::new(
                    ErrorCode::InvalidRequest,
                    "project ancestry limit exceeded",
                ));
            }
            for &pid in &level {
                for id in self.outgoing(&[pid], "agent_manager").await? {
                    let agent = self.node(id).await?;
                    if agent.node_type.as_str() == "agent" {
                        found.push((self.node(pid).await?, agent));
                    }
                }
            }
            if !found.is_empty() {
                break;
            }
            level = self.outgoing(&level, "parent_project").await?;
        }
        Ok(found)
    }
}

struct Member {
    node: Node,
    source: &'static str,
}

impl Member {
    fn binding(&self) -> Option<CandidateBinding> {
        Some(CandidateBinding {
            source: self.source,
            agent_node: self.node.clone(),
            paseo_agent_id: field_str(&self.node, "paseo_agent_id")?.into(),
        })
    }

    fn describe(&self, live: &[PaseoAgent]) -> Value {
        let binding = self.binding();
        let mut row = json!(resolve_from_candidates(binding.as_slice(), live));
        row["agent_node_id"] = json!(self.node.id);
        row["agent_name"] = json!(field_str(&self.node, "name"));
        row["source"] = json!(self.source);
        row
    }
}

impl PaseoBridge {
    pub(super) async fn target_route(
        &self,
        kernel: &Kernel,
        actor: &ActorContext,
        space: &SpaceId,
        id: NodeId,
        project_only: bool,
    ) -> Result<Value, ApiError> {
        let g = Graph {
            kernel,
            actor,
            space,
        };
        let target = g.node(id).await?;
        let is_project = target.node_type.as_str() == "project";
        if (project_only && !is_project)
            || !matches!(target.node_type.as_str(), "project" | "milestone" | "task")
        {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "unexpected routing target type",
            ));
        }
        let projects = g.projects(&target).await?;
        let managers = g.managers(&projects).await?;
        let inherited = managers
            .first()
            .map(|(p, _)| p)
            .filter(|p| !projects.contains(&p.id));
        let mut members = Vec::new();
        let mut seen = HashSet::new();
        let mut add = |source, node: Node| {
            if node.node_type.as_str() == "agent" && seen.insert(node.id) {
                members.push(Member { source, node });
            }
        };
        if !is_project {
            for (kind, source) in [("owned_by", "task_owner"), ("assigned_to", "task_assignee")] {
                for aid in g.outgoing(&[id], kind).await? {
                    add(source, g.node(aid).await?);
                }
            }
        }
        for (_, agent) in &managers {
            add("project_coordinator", agent.clone());
        }
        for aid in g.incoming(&projects, "assigned_to").await? {
            add("project_assignee", g.node(aid).await?);
        }
        // A project can contain tasks directly or through a milestone alone.
        let direct = g.incoming(&projects, "in_project").await?;
        let nested = g.incoming(&direct, "in_milestone").await?;
        let project_items = direct.into_iter().chain(nested).collect::<Vec<_>>();
        for (kind, source) in [("owned_by", "task_owner"), ("assigned_to", "task_assignee")] {
            for aid in g.outgoing(&project_items, kind).await? {
                add(source, g.node(aid).await?);
            }
        }
        let (live, error) = match self.list_agents(false).await {
            Ok(list) => (list, None),
            Err(err) => (Vec::new(), Some(err)),
        };
        let project_agents = members
            .iter()
            .map(|m| m.describe(&live))
            .collect::<Vec<_>>();
        let bindings = members
            .iter()
            .filter_map(Member::binding)
            .collect::<Vec<_>>();
        let manager = managers.first().map(|(_, agent)| {
            Member {
                source: "project_coordinator",
                node: agent.clone(),
            }
            .describe(&live)
        });
        let mut resolution = if is_project {
            manager
                .clone()
                .unwrap_or_else(|| json!(resolve_from_candidates(&[], &live)))
        } else {
            json!(resolve_from_candidates(&bindings, &live))
        };
        resolution["inherited_from_project_id"] = json!(inherited.map(|p| p.id));
        resolution["inherited_from_project_name"] =
            json!(inherited.and_then(|p| field_str(p, "name")));
        let deliveries = if is_project {
            let targets = project_items
                .into_iter()
                .chain([id])
                .map(|tid| tid.to_string())
                .collect::<HashSet<_>>();
            self.receipts
                .lock()
                .expect("paseo receipts lock")
                .iter()
                .filter(|r| r.space_id == space.as_str() && targets.contains(&r.target_node_id))
                .take(20)
                .cloned()
                .collect()
        } else {
            self.receipts_for(space, None, Some(id.as_str()))
        };
        Ok(
            json!({"available":error.is_none(),"error":error,"target_node_id":id,"project_id":projects.first(),
            "manager":manager,"resolution":resolution,"inherited_from_project_id":inherited.map(|p|p.id),
            "inherited_from_project_name":inherited.and_then(|p|field_str(p,"name")),"project_agents":project_agents,
            "live_agents":live.iter().filter(|a|a.is_reachable()).collect::<Vec<_>>(),"deliveries":deliveries}),
        )
    }
}
