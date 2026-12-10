//! Paseo CLI implementation of the optional agent capabilities.
use async_trait::async_trait;
use plug_capability_api::{agents::*, notify::Acceptance};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{process::Command, sync::Mutex};

pub struct PaseoProvider {
    id: ProviderId,
    bin: Option<PathBuf>,
    cache: Mutex<Option<(Instant, Vec<RuntimeAgent>)>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentRow {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: String,
    workspace_id: Option<String>,
    workspace_title: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkspaceRow {
    workspace_id: String,
    title: Option<String>,
    name: Option<String>,
}

fn display_label(value: String) -> Option<String> {
    let label = value.trim();
    (!label.is_empty()
        && !["/", "~/", "./", "../"]
            .iter()
            .any(|prefix| label.starts_with(prefix)))
    .then_some(value)
}
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
async fn list_json<T: serde::de::DeserializeOwned>(
    bin: &Path,
    args: &[&str],
) -> Result<T, AgentError> {
    let out = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| AgentError::Timeout)?
    .map_err(|_| AgentError::Unavailable)?;
    if !out.status.success() {
        return Err(AgentError::Unavailable);
    }
    serde_json::from_slice(&out.stdout).map_err(|_| AgentError::Unavailable)
}

impl PaseoProvider {
    pub fn new(bin: Option<PathBuf>) -> Self {
        Self {
            id: ProviderId::new("paseo").unwrap(),
            bin: bin.or_else(discover_paseo_bin),
            cache: Mutex::new(None),
        }
    }
    async fn agents(&self) -> Result<Vec<RuntimeAgent>, AgentError> {
        let mut cache = self.cache.lock().await;
        if let Some((at, rows)) = &*cache
            && at.elapsed() < Duration::from_secs(5)
        {
            return Ok(rows.clone());
        }
        let bin = self.bin.as_deref().ok_or(AgentError::Unavailable)?;
        let (rows, workspaces) = tokio::join!(
            list_json::<Vec<AgentRow>>(bin, &["--json", "ls"]),
            list_json::<Vec<WorkspaceRow>>(bin, &["workspace", "--json", "ls"])
        );
        let titles: BTreeMap<_, _> = workspaces
            .unwrap_or_default()
            .into_iter()
            .filter_map(|w| {
                Some((
                    w.workspace_id,
                    w.title
                        .and_then(display_label)
                        .or_else(|| w.name.and_then(display_label))?,
                ))
            })
            .collect();
        let observed = now_ms();
        let mut agents = Vec::new();
        for row in rows? {
            let Ok(id) = RuntimeAgentId::new(row.id) else {
                continue;
            };
            let presence = match row.status.as_str() {
                "idle" => Presence::Idle,
                "running" | "working" => Presence::Working,
                "initializing" | "starting" => Presence::Starting,
                "archived" => Presence::Archived,
                "closed" | "offline" | "stopped" | "error" => Presence::Offline,
                _ => Presence::Unknown,
            };
            let name = display_label(row.name).unwrap_or_else(|| id.as_str().to_owned());
            let mut agent = RuntimeAgent::new(id, self.id.clone(), name, presence, observed);
            if let Some(id) = row.workspace_id {
                let title = titles
                    .get(&id)
                    .cloned()
                    .or_else(|| row.workspace_title.and_then(display_label));
                agent.workspace = Some(WorkspaceRef::new(id, title));
            }
            agents.push(agent);
        }
        *cache = Some((Instant::now(), agents.clone()));
        Ok(agents)
    }
}
#[async_trait]
impl AgentMessaging for PaseoProvider {
    fn provider_id(&self) -> &ProviderId {
        &self.id
    }
    fn display_name(&self) -> &str {
        "Paseo"
    }
    fn capabilities(&self) -> MessagingCaps {
        let mut caps = MessagingCaps::default();
        caps.queue = true;
        caps
    }
    async fn send(
        &self,
        to: &RuntimeAgentId,
        msg: &OutboundMessage,
    ) -> Result<SendReceipt, AgentError> {
        if msg.mode != SendMode::Queue {
            return Err(AgentError::Unsupported);
        }
        let agent = self.inspect(to).await?;
        if !matches!(
            agent.presence,
            Presence::Idle | Presence::Working | Presence::Starting
        ) {
            return Err(AgentError::Unreachable);
        }
        let mut cmd = Command::new(self.bin.as_deref().ok_or(AgentError::Unavailable)?);
        cmd.args([
            "send",
            "--no-wait",
            "--behavior",
            "queue",
            "--json",
            to.as_str(),
            "--prompt",
            &msg.text,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
        let status = tokio::time::timeout(Duration::from_secs(15), cmd.status())
            .await
            .map_err(|_| AgentError::Timeout)?
            .map_err(|_| AgentError::Unavailable)?;
        if !status.success() {
            return Err(AgentError::Rejected);
        }
        Ok(SendReceipt::new(Acceptance::Queued, now_ms()))
    }
    async fn presence(
        &self,
        ids: &[RuntimeAgentId],
    ) -> Result<Vec<(RuntimeAgentId, Presence)>, AgentError> {
        let rows: BTreeMap<_, _> = self
            .agents()
            .await?
            .into_iter()
            .map(|a| (a.id, a.presence))
            .collect();
        Ok(ids
            .iter()
            .map(|id| {
                (
                    id.clone(),
                    rows.get(id).cloned().unwrap_or(Presence::Unknown),
                )
            })
            .collect())
    }
}
#[async_trait]
impl AgentManagement for PaseoProvider {
    fn provider_id(&self) -> &ProviderId {
        &self.id
    }
    fn display_name(&self) -> &str {
        "Paseo"
    }
    fn capabilities(&self) -> ManagementCaps {
        let mut caps = ManagementCaps::default();
        caps.list = true;
        caps.inspect = true;
        caps
    }
    async fn list(&self, filter: &AgentFilter) -> Result<Vec<RuntimeAgent>, AgentError> {
        Ok(self
            .agents()
            .await?
            .into_iter()
            .filter(|a| {
                (filter.include_archived || a.presence != Presence::Archived)
                    && filter
                        .workspace
                        .as_ref()
                        .is_none_or(|id| a.workspace.as_ref().is_some_and(|w| &w.id == id))
            })
            .collect())
    }
    async fn inspect(&self, id: &RuntimeAgentId) -> Result<RuntimeAgent, AgentError> {
        self.agents()
            .await?
            .into_iter()
            .find(|a| &a.id == id)
            .ok_or(AgentError::NotFound)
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

#[cfg(test)]
mod tests;
