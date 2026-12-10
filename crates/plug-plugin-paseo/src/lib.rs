use async_trait::async_trait;
use plug_kernel::{Kernel, QueryRequest};
use plug_model::{ApiError, EdgeKindKey, Endpoint, ErrorCode, Node, NodeId, SpaceId, TypeKey};
use plug_net::{PluginExtension, PluginQueryContext, PluginRequestContext};
use plug_plugin_api::{ActorContext, Clock, SystemClock};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::process::Command;

pub const PLUGIN_ID: &str = "paseo.bridge";

const CACHE_TTL: Duration = Duration::from_secs(5);
const LIST_TIMEOUT: Duration = Duration::from_secs(10);
const SEND_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RECEIPTS: usize = 500;

#[derive(Clone, Debug)]
pub struct PaseoConfig {
    pub enabled: bool,
    pub bin: Option<PathBuf>,
}

impl Default for PaseoConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bin: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaseoAgent {
    pub id: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub workspace_title: Option<String>,
    #[serde(default)]
    pub background: bool,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Workspace {
    workspace_id: String,
    title: Option<String>,
    name: Option<String>,
}

fn nonempty(value: &str) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty()).then_some(value)
}

async fn list_json<T: serde::de::DeserializeOwned>(bin: &Path, args: &[&str]) -> Result<T, String> {
    let output = tokio::time::timeout(
        LIST_TIMEOUT,
        Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "timed out querying Paseo".to_string())?
    .map_err(|e| format!("failed to run Paseo CLI: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "paseo {} exited with {}",
            args.join(" "),
            output.status
        ));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("invalid JSON from paseo {}: {e}", args.join(" ")))
}

impl PaseoAgent {
    pub fn is_reachable(&self) -> bool {
        matches!(self.status.as_str(), "idle" | "running" | "initializing")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResponderResolution {
    /// "live" | "unreachable" | "unbound"
    pub status: String,
    /// "task_owner" | "task_assignee" | "obligation_creator" | "project_coordinator" | "project_assignee" | "none"
    pub source: String,
    pub agent_node_id: Option<String>,
    pub paseo_agent_id: Option<String>,
    pub agent_name: Option<String>,
    pub provider: Option<String>,
    pub paseo_status: Option<String>,
    pub workspace_id: Option<String>,
    pub workspace_title: Option<String>,
    pub cwd: Option<String>,
    pub fallback_used: bool,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliveryReceipt {
    pub id: String,
    pub space_id: String,
    pub obligation_id: Option<String>,
    pub target_node_id: String,
    pub paseo_agent_id: String,
    pub agent_name: String,
    pub event_kind: String,
    /// "sent" | "failed"
    pub status: String,
    pub delivered_at_ms: i64,
    pub message_preview: String,
    pub error: Option<String>,
}

struct CachedAgents {
    fetched_at: Instant,
    agents: Vec<PaseoAgent>,
}

pub struct PaseoBridge {
    bin: Option<PathBuf>,
    cache: tokio::sync::Mutex<Option<CachedAgents>>,
    receipts: Mutex<VecDeque<DeliveryReceipt>>,
}

impl PaseoBridge {
    pub fn new(cfg: PaseoConfig) -> Self {
        let bin = if !cfg.enabled {
            None
        } else {
            cfg.bin.or_else(discover_paseo_bin)
        };
        Self {
            bin,
            cache: tokio::sync::Mutex::new(None),
            receipts: Mutex::new(VecDeque::new()),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.bin.is_some()
    }

    pub async fn list_agents(&self, force_refresh: bool) -> Result<Vec<PaseoAgent>, String> {
        self.list_agents_for(force_refresh, None).await
    }

    async fn list_agents_for(
        &self,
        force_refresh: bool,
        delivery_target: Option<&str>,
    ) -> Result<Vec<PaseoAgent>, String> {
        let Some(bin) = &self.bin else {
            return Err("Paseo CLI not configured or not found on this host".into());
        };
        // Share one in-flight refresh across route, discovery and delivery requests.
        let mut guard = self.cache.lock().await;
        if !force_refresh
            && let Some(cached) = guard.as_ref()
            && cached.fetched_at.elapsed() < CACHE_TTL
            && delivery_target
                .is_none_or(|id| cached.agents.iter().any(|a| a.id == id && a.is_reachable()))
        {
            return Ok(cached.agents.clone());
        }
        let (agents, workspaces) = tokio::join!(
            list_json::<Vec<PaseoAgent>>(bin, &["--json", "ls"]),
            list_json::<Vec<Workspace>>(bin, &["workspace", "--json", "ls"]),
        );
        let mut agents = agents?;
        let titles: BTreeMap<_, _> = workspaces
            .unwrap_or_default()
            .into_iter()
            .filter_map(|w| {
                let title = w
                    .title
                    .as_deref()
                    .and_then(nonempty)
                    .or_else(|| w.name.as_deref().and_then(nonempty))?;
                Some((w.workspace_id, title.to_owned()))
            })
            .collect();
        for a in &mut agents {
            a.workspace_title = a
                .workspace_id
                .as_ref()
                .and_then(|id| titles.get(id).cloned())
                .or_else(|| {
                    ["workspace", "project"].iter().find_map(|key| {
                        a.labels
                            .get(*key)
                            .and_then(|v| nonempty(v))
                            .map(str::to_owned)
                    })
                })
                .or_else(|| Path::new(&a.cwd).file_name()?.to_str().map(str::to_owned));
        }
        agents.sort_by(|a, b| {
            let rank = |s: &str| match s {
                "idle" => 0,
                "running" => 1,
                "initializing" => 2,
                _ => 3,
            };
            rank(&a.status)
                .cmp(&rank(&b.status))
                .then_with(|| a.background.cmp(&b.background))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        *guard = Some(CachedAgents {
            fetched_at: Instant::now(),
            agents: agents.clone(),
        });
        Ok(agents)
    }

    pub async fn send_prompt(&self, agent_id: &str, prompt: &str) -> Result<Value, String> {
        let Some(bin) = &self.bin else {
            return Err("Paseo CLI not configured or not found on this host".into());
        };
        let mut cmd = Command::new(bin);
        cmd.args([
            "send",
            "--no-wait",
            "--behavior",
            "queue",
            "--json",
            agent_id,
            "--prompt",
            prompt,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
        let output = tokio::time::timeout(SEND_TIMEOUT, cmd.output())
            .await
            .map_err(|_| "timed out sending message to Paseo agent".to_string())?
            .map_err(|e| format!("failed to invoke Paseo CLI: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            return Err(format!("paseo send failed: {detail}"));
        }
        Ok(serde_json::from_slice(&output.stdout).unwrap_or_else(|_| json!({ "ok": true })))
    }

    pub fn record_receipt(&self, receipt: DeliveryReceipt) {
        let mut guard = self.receipts.lock().expect("paseo receipts lock");
        guard.push_front(receipt);
        while guard.len() > MAX_RECEIPTS {
            guard.pop_back();
        }
    }

    pub fn receipts_for(
        &self,
        space_id: &SpaceId,
        obligation_id: Option<&str>,
        target_node_id: Option<&str>,
    ) -> Vec<DeliveryReceipt> {
        let guard = self.receipts.lock().expect("paseo receipts lock");
        guard
            .iter()
            .filter(|r| {
                r.space_id == space_id.as_str()
                    && (obligation_id.is_some_and(|oid| r.obligation_id.as_deref() == Some(oid))
                        || target_node_id.is_some_and(|tid| r.target_node_id == tid))
            })
            .take(20)
            .cloned()
            .collect()
    }
}

fn discover_paseo_bin() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("paseo");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let local = PathBuf::from(home).join(".local/bin/paseo");
        if local.is_file() {
            return Some(local);
        }
    }
    None
}

fn field_str<'a>(node: &'a Node, key: &str) -> Option<&'a str> {
    node.fields
        .get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

struct CandidateBinding {
    source: &'static str,
    agent_node: Node,
    paseo_agent_id: String,
}

async fn collect_candidates(
    kernel: &Kernel,
    actor: &ActorContext,
    space: &SpaceId,
    obligation: &Node,
    target_id: Option<NodeId>,
) -> Vec<CandidateBinding> {
    let mut out = Vec::new();
    let mut seen_nodes = HashSet::new();

    // Helper: inspect an agent node ID and push if it carries a paseo_agent_id.
    let mut push_agent = |source: &'static str, node: Node| {
        if node.node_type.as_str() != "agent" || !seen_nodes.insert(node.id) {
            return;
        }
        if let Some(pid) = field_str(&node, "paseo_agent_id") {
            out.push(CandidateBinding {
                source,
                paseo_agent_id: pid.to_string(),
                agent_node: node,
            });
        }
    };

    if let Some(tid) = target_id {
        for (kind, source) in [("owned_by", "task_owner"), ("assigned_to", "task_assignee")] {
            if let Ok(edges) = kernel
                .list_edges_out(actor, space, tid, Some(&kind.into()))
                .await
            {
                for edge in edges {
                    if let Endpoint::Local(id) = edge.to
                        && let Ok(node) = kernel.get_node(actor, space, id).await
                    {
                        push_agent(source, node);
                    }
                }
            }
        }
    }

    // 2. Obligation creator matching an `agent` node (by actor id or principal node id).
    let creator = obligation.created_by.as_str();
    let subject = creator.rsplit(':').next().unwrap_or(creator);
    let mut cursor = None;
    while let Ok(page) = kernel
        .query_nodes(
            actor,
            space,
            QueryRequest {
                node_type: Some(TypeKey::from("agent")),
                index_name: None,
                index_prefix: Vec::new(),
                cursor,
                limit: 200,
                count_only: false,
            },
        )
        .await
    {
        for node in page.nodes {
            if node.id.as_str() == subject || field_str(&node, "paseo_agent_id") == Some(subject) {
                push_agent("obligation_creator", node);
            }
        }
        let Some(next) = page.next_cursor else { break };
        cursor = Some(next);
    }

    // 3. Target's project (and parent_project ancestors) `agent_manager` coordinator.
    if let Some(tid) = target_id
        && let Ok(proj_edges) = kernel
            .list_edges_out(actor, space, tid, Some(&EdgeKindKey::from("in_project")))
            .await
    {
        let mut visited_projects = HashSet::new();
        let mut projects = Vec::new();
        let mut queue: VecDeque<NodeId> = proj_edges
            .into_iter()
            .filter_map(|e| match e.to {
                Endpoint::Local(id) => Some(id),
                Endpoint::External(_) => None,
            })
            .collect();
        while let Some(pid) = queue.pop_front() {
            if !visited_projects.insert(pid) {
                continue;
            }
            projects.push(pid);
            if let Ok(mgr_edges) = kernel
                .list_edges_out(actor, space, pid, Some(&EdgeKindKey::from("agent_manager")))
                .await
            {
                for e in mgr_edges {
                    if let Endpoint::Local(aid) = e.to
                        && let Ok(node) = kernel.get_node(actor, space, aid).await
                    {
                        push_agent("project_coordinator", node);
                    }
                }
            }
            if let Ok(parent_edges) = kernel
                .list_edges_out(
                    actor,
                    space,
                    pid,
                    Some(&EdgeKindKey::from("parent_project")),
                )
                .await
            {
                for e in parent_edges {
                    if let Endpoint::Local(parent_id) = e.to {
                        queue.push_back(parent_id);
                    }
                }
            }
        }

        // An explicit manager anywhere in the project hierarchy takes precedence
        // over agents assigned to work on a project.
        for pid in projects {
            if let Ok(edges) = kernel
                .list_edges_in(
                    actor,
                    space,
                    &Endpoint::Local(pid),
                    Some(&"assigned_to".into()),
                )
                .await
            {
                for edge in edges {
                    if let Ok(node) = kernel.get_node(actor, space, edge.from).await {
                        push_agent("project_assignee", node);
                    }
                }
            }
        }
    }

    out
}

fn resolve_from_candidates(
    candidates: &[CandidateBinding],
    live_agents: &[PaseoAgent],
) -> ResponderResolution {
    let by_id: BTreeMap<&str, &PaseoAgent> =
        live_agents.iter().map(|a| (a.id.as_str(), a)).collect();

    if candidates.is_empty() {
        return ResponderResolution {
            status: "unbound".into(),
            source: "none".into(),
            agent_node_id: None,
            paseo_agent_id: None,
            agent_name: None,
            provider: None,
            paseo_status: None,
            workspace_id: None,
            workspace_title: None,
            cwd: None,
            fallback_used: false,
            reason: "No Paseo agent is bound to this task or project. Pick an active agent below to notify in Paseo, or record in Plug only.".into(),
        };
    }

    for (idx, cand) in candidates.iter().enumerate() {
        if let Some(live) = by_id.get(cand.paseo_agent_id.as_str())
            && live.is_reachable()
        {
            let fallback_used = idx > 0;
            let name = if !live.name.is_empty() {
                live.name.clone()
            } else {
                field_str(&cand.agent_node, "name")
                    .unwrap_or(&cand.paseo_agent_id)
                    .to_string()
            };
            let reason = if fallback_used {
                format!(
                    "Primary responder is offline; falling back to {} ({}) in Paseo.",
                    name, live.status
                )
            } else {
                format!("Will notify {} ({}) in Paseo.", name, live.status)
            };
            return ResponderResolution {
                status: "live".into(),
                source: cand.source.into(),
                agent_node_id: Some(cand.agent_node.id.to_string()),
                paseo_agent_id: Some(live.id.clone()),
                agent_name: Some(name),
                provider: Some(live.provider.clone()),
                paseo_status: Some(live.status.clone()),
                workspace_id: live.workspace_id.clone(),
                workspace_title: live.workspace_title.clone(),
                cwd: Some(live.cwd.clone()),
                fallback_used,
                reason,
            };
        }
    }

    let first = &candidates[0];
    let matched = by_id.get(first.paseo_agent_id.as_str()).copied();
    let name = matched
        .map(|m| m.name.clone())
        .filter(|n| !n.is_empty())
        .or_else(|| field_str(&first.agent_node, "name").map(str::to_string))
        .unwrap_or_else(|| first.paseo_agent_id.clone());
    let paseo_status = matched
        .map(|m| m.status.clone())
        .unwrap_or_else(|| "archived_or_missing".into());
    ResponderResolution {
        status: "unreachable".into(),
        source: first.source.into(),
        agent_node_id: Some(first.agent_node.id.to_string()),
        paseo_agent_id: Some(first.paseo_agent_id.clone()),
        agent_name: Some(name.clone()),
        provider: matched.map(|m| m.provider.clone()),
        paseo_status: Some(paseo_status.clone()),
        workspace_id: matched.and_then(|m| m.workspace_id.clone()),
        workspace_title: matched.and_then(|m| m.workspace_title.clone()),
        cwd: matched.map(|m| m.cwd.clone()),
        fallback_used: false,
        reason: format!(
            "Bound agent {name} is currently {paseo_status} in Paseo. Pick another active agent below or record in Plug only."
        ),
    }
}

#[async_trait]
impl PluginExtension for PaseoBridge {
    fn plugin_id(&self) -> &str {
        PLUGIN_ID
    }

    fn skills(
        &self,
        _ctx: &plug_net::PluginSkillContext<'_>,
    ) -> Vec<plug_plugin_api::SkillFragment> {
        let status = if self.is_configured() {
            "Live responder lookup is configured."
        } else {
            "Live responder lookup is unavailable on this host."
        };
        let body = format!(
            "{status} Use `plug plugin query paseo.bridge route --params '{{\"obligation_id\":\"ID\"}}'` to inspect the current responder. Reply in the Plug discussion or attest in Plug when eligible so the answer stays with the decision."
        );
        let mut f = plug_plugin_api::SkillFragment::new(
            "paseo.bridge/routing",
            "Route a decision to its responder",
            &body,
        );
        f.extends = Some("std.obligations/decisions".into());
        vec![f]
    }

    async fn http(&self, ctx: PluginRequestContext<'_>) -> Result<Value, ApiError> {
        let path: Vec<_> = ctx.path.split('/').collect();
        match (ctx.method.as_str(), path.as_slice()) {
            ("GET", [route @ ("project" | "target"), id]) => {
                self.target_route(
                    ctx.kernel,
                    ctx.actor,
                    ctx.space_id,
                    id.parse()?,
                    *route == "project",
                )
                .await
            }
            ("GET", ["agents"]) => Ok(self.agents().await),
            ("GET", ["route", id]) => {
                self.route_decision(ctx.kernel, ctx.actor, ctx.space_id, id.parse()?)
                    .await
            }
            ("POST", ["deliver"]) => {
                let body = serde_json::from_slice(&ctx.body).map_err(|e| {
                    ApiError::new(
                        ErrorCode::InvalidRequest,
                        format!("invalid delivery request: {e}"),
                    )
                })?;
                self.deliver(ctx.kernel, ctx.actor, ctx.space_id, body)
                    .await
            }
            _ => Err(ApiError::new(ErrorCode::NotFound, "unknown plugin route")),
        }
    }

    async fn query(&self, ctx: PluginQueryContext<'_>) -> Result<Value, ApiError> {
        match ctx.name {
            "project" | "target" => {
                let is_project = ctx.name == "project";
                let key = if is_project { "project_id" } else { "node_id" };
                let id = ctx.params[key].as_str().ok_or_else(|| {
                    ApiError::new(ErrorCode::InvalidRequest, format!("expected {key}"))
                })?;
                self.target_route(ctx.kernel, ctx.actor, ctx.space_id, id.parse()?, is_project)
                    .await
            }
            "agents" => Ok(self.agents().await),
            "route" => {
                let id = ctx.params["obligation_id"].as_str().ok_or_else(|| {
                    ApiError::new(ErrorCode::InvalidRequest, "expected obligation_id")
                })?;
                self.route_decision(ctx.kernel, ctx.actor, ctx.space_id, id.parse()?)
                    .await
            }
            _ => Err(ApiError::new(ErrorCode::NotFound, "unknown plugin query")),
        }
    }
}

impl PaseoBridge {
    async fn agents(&self) -> Value {
        match self.list_agents(false).await {
            Ok(agents) => json!({"available": true, "agents": agents}),
            Err(error) => json!({"available": false, "agents": [], "error": error}),
        }
    }

    async fn route_decision(
        &self,
        kernel: &Kernel,
        actor: &ActorContext,
        space: &SpaceId,
        obligation_id: NodeId,
    ) -> Result<Value, ApiError> {
        let obligation = kernel.get_node(actor, space, obligation_id).await?;
        let target_id =
            field_str(&obligation, "target_node_id").and_then(|s| s.parse::<NodeId>().ok());
        let candidates = collect_candidates(kernel, actor, space, &obligation, target_id).await;

        let (available, live_agents, error) = match self.list_agents(false).await {
            Ok(list) => (true, list, None),
            Err(err) => (false, Vec::new(), Some(err)),
        };
        let resolution = resolve_from_candidates(&candidates, &live_agents);
        let deliveries = self.receipts_for(
            space,
            Some(&obligation_id.to_string()),
            target_id.as_ref().map(|t| t.to_string()).as_deref(),
        );
        let active_agents: Vec<&PaseoAgent> = live_agents
            .iter()
            .filter(|a| a.is_reachable() && !a.background)
            .collect();

        Ok(json!({
            "available": available,
            "error": error,
            "resolution": resolution,
            "deliveries": deliveries,
            "live_agents": active_agents,
        }))
    }

    async fn deliver(
        &self,
        kernel: &Kernel,
        actor: &ActorContext,
        space: &SpaceId,
        body: DeliverRequest,
    ) -> Result<Value, ApiError> {
        let target_id: NodeId = body.target_node_id.parse()?;
        let target = kernel.get_node(actor, space, target_id).await?;
        if matches!(
            body.event_kind.as_str(),
            "project_message" | "agent_message"
        ) {
            if (body.event_kind == "project_message" && target.node_type.as_str() != "project")
                || body.message_text().is_none()
            {
                return Err(ApiError::new(
                    ErrorCode::InvalidRequest,
                    "expected a message and a matching target",
                ));
            }
            if let Some(id) = body.thread_id {
                let thread = kernel.get_node(actor, space, id).await?;
                let edges = kernel
                    .list_edges_out(actor, space, id, Some(&"discusses".into()))
                    .await?;
                if thread.node_type.as_str() != "thread"
                    || !edges.iter().any(|e| e.to == Endpoint::Local(target_id))
                {
                    return Err(ApiError::new(
                        ErrorCode::InvalidRequest,
                        "thread must discuss the delivery target",
                    ));
                }
            }
        }
        let target_title = field_str(&target, "title")
            .or_else(|| field_str(&target, "name"))
            .unwrap_or("Untitled");

        let live_agents = self
            .list_agents_for(false, Some(&body.paseo_agent_id))
            .await
            .map_err(|e| ApiError::new(ErrorCode::InternalError, e))?;
        let agent = live_agents
            .iter()
            .find(|a| a.id == body.paseo_agent_id)
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "Paseo agent not found"))?;
        if !agent.is_reachable() {
            return Err(ApiError::new(
                ErrorCode::PreconditionFailed,
                format!(
                    "Paseo agent '{}' is currently '{}' and cannot accept prompts",
                    agent.name, agent.status
                ),
            ));
        }

        let prompt = format_delivery_prompt(
            space,
            &actor.id.to_string(),
            &body,
            target_title,
            target.rev.0,
        );
        let now_ms = SystemClock.now_ms();
        let receipt_id = ulid::Ulid::new().to_string();
        let preview: String = prompt.chars().take(180).collect();

        let (status, error, paseo_result) = match self.send_prompt(&agent.id, &prompt).await {
            Ok(val) => ("sent".to_string(), None, Some(val)),
            Err(err) => ("failed".to_string(), Some(err), None),
        };

        let receipt = DeliveryReceipt {
            id: receipt_id,
            space_id: space.to_string(),
            obligation_id: body.obligation_id.clone(),
            target_node_id: target_id.to_string(),
            paseo_agent_id: agent.id.clone(),
            agent_name: if agent.name.is_empty() {
                agent.short_id.clone()
            } else {
                agent.name.clone()
            },
            event_kind: body.event_kind.clone(),
            status: status.clone(),
            delivered_at_ms: now_ms,
            message_preview: preview,
            error: error.clone(),
        };
        self.record_receipt(receipt.clone());

        if status == "failed" {
            return Err(ApiError::new(
                ErrorCode::InternalError,
                error.unwrap_or_else(|| "failed to deliver to Paseo agent".into()),
            )
            .with_details(json!({ "receipt": receipt })));
        }

        Ok(json!({
            "receipt": receipt,
            "paseo": paseo_result
        }))
    }
}

#[derive(Deserialize)]
struct DeliverRequest {
    paseo_agent_id: String,
    event_kind: String,
    obligation_id: Option<String>,
    target_node_id: String,
    decision_label: Option<String>,
    response: Option<Value>,
    note: Option<String>,
    question: Option<String>,
    #[serde(alias = "body")]
    message: Option<String>,
    thread_id: Option<NodeId>,
}

impl DeliverRequest {
    fn message_text(&self) -> Option<&str> {
        [&self.message, &self.question, &self.note]
            .into_iter()
            .filter_map(|v| v.as_deref().and_then(nonempty))
            .next()
    }
}

fn format_delivery_prompt(
    space: &SpaceId,
    actor_id: &str,
    req: &DeliverRequest,
    target_title: &str,
    target_rev: u64,
) -> String {
    let mut lines = Vec::new();
    match req.event_kind.as_str() {
        "project_message" | "agent_message" => {
            let kind = if req.event_kind == "project_message" {
                "Project message"
            } else {
                "Agent message"
            };
            lines.push(format!("[Plug {kind}] {actor_id} on {target_title} ({}), space {space}, revision {target_rev}", req.target_node_id));
            lines.push(req.message_text().unwrap_or_default().to_string());
            if let Some(thread) = req.thread_id {
                lines.push(format!("Reply in Plug on this thread with: plug --space {space} comment {thread} --body <reply>"));
            } else {
                lines.push(format!("Find the discussion with plug --space {space} threads {} and reply with plug --space {space} comment <thread-id> --body <reply>. If there is no thread, comment on {}.",req.target_node_id,req.target_node_id));
            }
        }
        "ask_agent" => {
            lines.push(format!(
                "[Plug Question] {actor_id} asked a question on {} (\"{}\", space {}, rev {}):",
                req.target_node_id, target_title, space, target_rev
            ));
            if let Some(oid) = &req.obligation_id {
                lines.push(format!("Obligation: {oid}"));
            }
            if let Some(q) = req.question.as_deref().filter(|s| !s.trim().is_empty()) {
                lines.push(String::new());
                lines.push(q.trim().to_string());
            }
            lines.push(String::new());
            lines.push(
                "Please reply in plain English directly on the Plug discussion thread with zero-context clarity (explain any IDs/PRs inline)."
                    .into(),
            );
        }
        _ => {
            let label = req.decision_label.as_deref().unwrap_or("Decision recorded");
            lines.push(format!(
                "[Plug Decision] {actor_id} recorded \"{label}\" on {} (\"{}\", space {}, rev {}):",
                req.target_node_id, target_title, space, target_rev
            ));
            if let Some(oid) = &req.obligation_id {
                lines.push(format!("Obligation: {oid}"));
            }
            if let Some(resp) = &req.response
                && !resp.is_null()
            {
                lines.push(format!(
                    "Structured response: {}",
                    serde_json::to_string(resp).unwrap_or_default()
                ));
            }
            if let Some(note) = req.note.as_deref().filter(|s| !s.trim().is_empty()) {
                lines.push(format!("Note: {}", note.trim()));
            }
            lines.push(String::new());
            lines.push("Please proceed according to this decision and update Plug.".into());
        }
    }
    lines.join("\n")
}

mod routing;

#[cfg(test)]
mod tests;
