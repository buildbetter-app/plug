//! Read-only capture. The raw JSON is retained alongside the typed view so even
//! unknown members, nulls, and values normalized by the mapper survive import.
use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{collections::BTreeSet, fs, io::Write, path::Path, time::Duration};

#[derive(Clone, Debug)]
pub struct Snapshot {
    bytes: Vec<u8>,
    pub(crate) raw: Value,
    pub(crate) data: Export,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Export {
    pub projects: Vec<Value>,
    pub items: Vec<Item>,
    #[serde(default)]
    pub gates: Vec<Value>,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Item {
    pub id: String,
    pub project_scope: String,
    pub title: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub status: String,
    #[serde(default)]
    pub priority: Option<i64>,
    pub description: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub comments: Vec<Value>,
    #[serde(default)]
    pub links: Vec<Link>,
    #[serde(default)]
    pub metadata: Value,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Link {
    pub from: String,
    pub to: String,
    pub kind: String,
    #[serde(flatten)]
    pub attrs: Map<String, Value>,
}

impl Snapshot {
    pub fn parse(raw: Value) -> Result<Self> {
        let bytes = serde_json::to_vec_pretty(&raw)?;
        Self::from_parts(raw, bytes)
    }

    fn from_parts(raw: Value, bytes: Vec<u8>) -> Result<Self> {
        let data = serde_json::from_value(raw.clone()).context("invalid normalized v1 snapshot")?;
        Ok(Self { raw, data, bytes })
    }

    pub fn read(path: &Path) -> Result<Self> {
        let bytes = fs::read(path)?;
        Self::from_parts(serde_json::from_slice(&bytes)?, bytes)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn json(&self) -> &Value {
        &self.raw
    }

    /// Publish complete bytes atomically. A frozen export must never be clobbered.
    pub fn freeze(&self, path: &Path) -> Result<()> {
        let mut tmp = tempfile::NamedTempFile::new_in(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
        tmp.write_all(self.bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(path)?;
        Ok(())
    }
}

pub(crate) fn project_key(scope: &str) -> Result<&str> {
    let key = scope.strip_prefix("project/").unwrap_or(scope);
    ensure!(
        !key.is_empty() && !key.contains('/') && !key.chars().any(char::is_whitespace),
        "invalid project scope {scope:?}"
    );
    Ok(key)
}

pub(crate) fn project_scope(project: &Value) -> Result<&str> {
    project
        .as_str()
        .or_else(|| {
            ["scope", "project_scope", "key", "id"]
                .iter()
                .find_map(|k| project.get(k)?.as_str())
        })
        .context("project needs a scope or key")
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
struct Pin {
    incarnation: String,
    revision: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    as_of: Pin,
    items: Vec<Value>,
    next_cursor: Option<String>,
}

// No caller-supplied method or arbitrary RPC transport is exposed.
enum Read {
    View,
    History,
}
impl Read {
    fn name(&self) -> &'static str {
        match self {
            Self::View => "view.run",
            Self::History => "history.get",
        }
    }
}

pub struct HttpSource {
    client: Client,
    server: String,
    console: String,
    token: Option<String>,
}

impl HttpSource {
    pub fn new(server: &str, console: &str, token: Option<String>) -> Result<Self> {
        let client = Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(45))
            .build()?;
        let base = server.trim_end_matches('/');
        let server = if base.ends_with("/rpc/v1") {
            base.to_owned()
        } else {
            format!("{base}/rpc/v1")
        };
        Ok(Self {
            client,
            server,
            console: console.trim_end_matches('/').to_owned(),
            token,
        })
    }

    async fn rpc(&self, method: Read, mut params: Value, scope: &str) -> Result<Value> {
        params["_meta"] = json!({"scope":{"type":"project","id":scope}});
        let mut request = self
            .client
            .post(&self.server)
            .header("Plug-RPC", "1")
            .json(&json!({
                "jsonrpc":"2.0","id":"migration-read","method":method.name(),"params":params
            }));
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let envelope: Value = request.send().await?.error_for_status()?.json().await?;
        ensure!(
            envelope["jsonrpc"] == "2.0" && envelope["id"] == "migration-read",
            "invalid {} response envelope",
            method.name()
        );
        if let Some(err) = envelope.get("error") {
            bail!("{} ({scope}): {}", method.name(), err);
        }
        envelope
            .get("result")
            .cloned()
            .context("missing RPC result")
    }

    pub async fn capture(&self, scopes: &[String]) -> Result<Snapshot> {
        let projects = if scopes.is_empty() {
            let health: Value = self
                .client
                .get(format!("{}/api/health", self.console))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            ensure!(health["ok"] == true, "v1 console unhealthy");
            health["projects"]
                .as_array()
                .context("health missing projects")?
                .clone()
        } else {
            scopes.iter().map(|s| json!(s)).collect()
        };
        let mut pin: Option<Pin> = None;
        let mut items = vec![];
        let mut seen = BTreeSet::new();
        let mut project_keys = BTreeSet::new();
        for project in &projects {
            let key = project_key(project_scope(project)?)?;
            ensure!(project_keys.insert(key), "duplicate project {key}");
            let mut cursors = BTreeSet::new();
            let mut params = json!({"definition": {
                "filter": {}, "fields": ["status","labels","fields","metadata"],
                "sort": ["id"], "budgetTokens": 8000
            }});
            loop {
                if let Some(p) = &pin {
                    params["asOf"] = json!(p);
                }
                let page: Page =
                    serde_json::from_value(self.rpc(Read::View, params.clone(), key).await?)?;
                ensure!(
                    !page.as_of.incarnation.is_empty()
                        && pin.as_ref().is_none_or(|p| *p == page.as_of),
                    "v1 snapshot revision changed"
                );
                pin = Some(page.as_of);
                for row in page.items {
                    let id = row["id"].as_str().context("view row missing id")?;
                    ensure!(
                        !id.is_empty() && seen.insert(id.to_owned()),
                        "duplicate or empty v1 id {id}"
                    );
                    let detail = self
                        .rpc(Read::History, json!({"ref":{"id":id},"asOf":pin}), key)
                        .await?;
                    let rev = detail["revision"]
                        .as_u64()
                        .context("history missing revision")?;
                    ensure!(
                        detail["ref"]["id"] == id
                            && detail["ref"].get("branch").is_none_or(|b| b == 0)
                            && rev > 0
                            && rev <= pin.as_ref().unwrap().revision
                            && row.get("revision").is_none_or(|v| v.as_u64() == Some(rev))
                            && detail["deleted"] != true
                            && detail["body"].is_object()
                            && detail["body"].get("id").is_none_or(|v| v == id)
                            && detail["body"]
                                .get("revision")
                                .is_none_or(|v| v.as_u64() == Some(rev)),
                        "history identity/revision mismatch for {id}"
                    );
                    items.push(
                        normalize(key, row, detail)
                            .with_context(|| format!("reading project/{key}"))?,
                    );
                }
                let Some(next) = page.next_cursor.filter(|c| !c.is_empty()) else {
                    break;
                };
                ensure!(cursors.insert(next.clone()), "v1 view cursor repeated");
                params["cursor"] = json!(next);
            }
        }
        Snapshot::parse(json!({"projects":projects,"items":items,"asOf":pin}))
    }
}

fn local_ref(v: &Value) -> Option<&str> {
    if v.get("branch").is_some_and(|b| b != 0)
        || v.get("targetKind").is_some_and(|k| k != "local")
        || v["external"] == true
        || v["exists"] == true
    {
        return None;
    }
    v.as_str().or_else(|| v["id"].as_str())
}

fn normalize(project: &str, row: Value, detail: Value) -> Result<Value> {
    let body = &detail["body"];
    let fields = body
        .get("fields")
        .or(row.get("fields"))
        .unwrap_or(&Value::Null);
    let metadata = body
        .get("metadata")
        .or(row.get("metadata"))
        .unwrap_or(&Value::Null);
    let source = &metadata["beads.source_fields"];
    let id = row["id"].as_str().context("missing id")?;
    let mut links = vec![];
    let mut omitted = vec![];
    for l in array_or_empty(&body["links"])? {
        let from = l.get("from").map_or(Some(id), local_ref);
        if let (Some(from), Some(to), Some(kind)) = (from, local_ref(&l["to"]), l["kind"].as_str())
            && l["external"] != true
            && l.get("targetKind").is_none_or(|v| v == "local")
        {
            // In stored v1 history an outgoing blocks link points TO the
            // blocker. The normalized graph names the blocker as the source.
            let (from, to) = if kind == "blocks" {
                (to, from)
            } else {
                (from, to)
            };
            links.push(json!({"from":from,"to":to,"kind":kind}));
        } else {
            omitted.push(l);
        }
    }
    if let Some(parent) = local_ref(&body["parent"]) {
        links.push(json!({"from":id,"to":parent,"kind":"parent-child"}));
    }
    let kind = source["issue_type"]
        .as_str()
        .or(body["type"].as_str())
        .or(row["type"].as_str())
        .context("missing type")?;
    let get = |k: &str| {
        fields
            .get(k)
            .or_else(|| body.get(k))
            .or_else(|| row.get(k))
            .or_else(|| source.get(k))
    };
    Ok(json!({
        "id": id,
        "project_scope": format!("project/{project}"),
        "type": kind,
        "title": get("title").or(body.get("name")),
        "status": body.get("status").or(row.get("status")).or(get("status")),
        "priority": get("priority"),
        "description": get("description"),
        "labels": get("labels").filter(|v| !v.is_null()).cloned().unwrap_or(json!([])),
        "assignee": get("assignee"),
        "requires_human_approval": get("requires_human_approval").or(get("human_approval")).or(get("human_approval_required")),
        "policy_key": get("policy_key"),
        "metadata": metadata,
        "comments": array_or_empty(&body["comments"])?,
        "links": links,
        "unmapped_links": omitted,
        "v1_view": row,
        "v1_history": detail,
    }))
}

fn array_or_empty(v: &Value) -> Result<&[Value]> {
    if v.is_null() {
        Ok(&[])
    } else {
        v.as_array().map(Vec::as_slice).context("expected v1 array")
    }
}
