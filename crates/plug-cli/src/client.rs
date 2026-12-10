use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use plug_model::{ApiError, Digest, SpaceId};
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode, Url, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("{0}")]
    Input(String),
    #[error("invalid server response: {0}")]
    Protocol(String),
    #[error(transparent)]
    Transport(#[from] reqwest::Error),
    #[error("HTTP {0}")]
    Http(StatusCode),
    #[error("{0}")]
    Api(Box<ApiError>),
    #[error("JSON-RPC {code}: {message}")]
    Rpc { code: i64, message: String },
}

pub type Result<T> = std::result::Result<T, ClientError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobReceipt {
    pub digest: Digest,
    pub size_bytes: u64,
}

/// The cursor is opaque and must be returned to the server unchanged.
#[derive(Debug, Default, Serialize)]
pub struct NodeQuery<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index_prefix: Option<&'a [u8]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count_only: Option<bool>,
}

pub(crate) fn without_nulls(mut object: Value) -> Value {
    if let Some(map) = object.as_object_mut() {
        map.retain(|_, v| !v.is_null());
    }
    object
}

#[derive(Clone)]
pub struct PlugClient {
    http: Client,
    base: Url,
    space: SpaceId,
    token: Option<String>,
    key: Option<String>,
    ids: Arc<AtomicU64>,
}

impl PlugClient {
    pub fn new(server: &str, space: &str, token: Option<String>) -> Result<Self> {
        let base = Url::parse(server).map_err(|e| ClientError::Input(e.to_string()))?;
        if !matches!(base.scheme(), "http" | "https")
            || !base.has_host()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(ClientError::Input(
                "expected an HTTP(S) server URL without a query or fragment".into(),
            ));
        }
        let space = SpaceId::parse(space).map_err(|e| ClientError::Input(e.message))?;
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            http,
            base,
            space,
            token,
            key: None,
            ids: Arc::new(AtomicU64::new(1)),
        })
    }

    pub fn with_idempotency_key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    /// Derive stable, separate keys for writes that share a command method.
    pub fn for_step(&self, step: &str) -> Self {
        let mut client = self.clone();
        client.key = self.key.as_ref().map(|key| {
            Digest::of_bytes(&serde_json::to_vec(&(key, step)).expect("string tuple")).to_string()
        });
        client
    }

    fn space_url(&self, resource: &str) -> Url {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .expect("validated HTTP URL")
            .pop_if_empty()
            .extend(["v1", "spaces", self.space.as_str(), resource]);
        url
    }

    fn request(&self, method: Method, url: Url) -> RequestBuilder {
        let mut req = self.http.request(method, url).header("Plug-RPC", "1");
        if let Some(token) = &self.token {
            req = req.bearer_auth(token);
        }
        if let Some(key) = &self.key {
            req = req.header("Idempotency-Key", key);
        }
        req
    }

    /// The same request ID and body are reused on every retry.
    pub async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        let safe = matches!(
            method,
            "space.meta"
                | "plugin.query"
                | "space.ontology"
                | "auth.whoami"
                | "node.get"
                | "node.query"
                | "node.actions"
                | "edge.list"
                | "history.list"
                | "rail.plan"
                | "crdt.snapshot"
                | "lease.get"
                | "lease.list"
                | "lease.for_commit"
        ) || params["idempotency_key"].is_string();
        let envelope = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        let response = self
            .exchange(
                self.request(Method::POST, self.space_url("rpc"))
                    .json(&envelope),
                safe,
                Some(id),
            )
            .await?;
        match response {
            Reply::Json(value) => Ok(value),
            Reply::Http(_) => unreachable!(),
        }
    }

    async fn exchange(
        &self,
        req: RequestBuilder,
        safe: bool,
        rpc_id: Option<u64>,
    ) -> Result<Reply> {
        let mut backoff_ms = 50;
        for attempt in 1..=3 {
            let response = req
                .try_clone()
                .ok_or_else(|| ClientError::Input("request cannot be replayed".into()))?
                .send()
                .await?;
            let status = response.status();
            let outcome = if rpc_id.is_some() || !status.is_success() {
                decode(status, &response.bytes().await?, rpc_id).map(Reply::Json)
            } else {
                Ok(Reply::Http(response))
            };
            let transient = matches!(&outcome, Err(ClientError::Api(error)) if error.retryable);
            if attempt == 3
                || !(safe || self.key.is_some())
                || !(transient || status == StatusCode::SERVICE_UNAVAILABLE)
            {
                return outcome;
            }
            let wait = match outcome {
                Err(ClientError::Api(error)) => error.retry_after_ms.unwrap_or(backoff_ms),
                _ => backoff_ms,
            };
            tokio::time::sleep(Duration::from_millis(wait.clamp(backoff_ms, 2000))).await;
            backoff_ms *= 2;
        }
        unreachable!()
    }

    async fn http(&self, req: RequestBuilder, read: bool) -> Result<Response> {
        match self.exchange(req, read, None).await? {
            Reply::Http(r) => Ok(r),
            Reply::Json(_) => unreachable!(),
        }
    }

    /// Resolve an omitted CLI space only when the credential identifies exactly one choice.
    pub async fn select_only_space(&mut self) -> Result<()> {
        #[derive(Deserialize)]
        struct Space {
            space_id: SpaceId,
        }
        #[derive(Deserialize)]
        struct Discovery {
            spaces: Vec<Space>,
        }

        let mut url = self.base.clone();
        url.path_segments_mut()
            .unwrap()
            .pop_if_empty()
            .extend(["v1", "spaces"]);
        let result: Discovery = self
            .http(self.request(Method::GET, url), true)
            .await?
            .json()
            .await?;
        let [space] = result.spaces.as_slice() else {
            return Err(ClientError::Input(
                "Select a space with --space or PLUG_SPACE".into(),
            ));
        };
        self.space = space.space_id.clone();
        Ok(())
    }

    pub async fn health(&self) -> Result<Value> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .unwrap()
            .pop_if_empty()
            .push("healthz");
        Ok(self
            .http(self.request(Method::GET, url), true)
            .await?
            .json()
            .await?)
    }

    pub async fn upload_blob(&self, data: impl Into<Bytes>) -> Result<BlobReceipt> {
        let req = self
            .request(Method::POST, self.space_url("blobs"))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(data.into());
        Ok(self.http(req, false).await?.json().await?)
    }

    pub async fn download_blob(&self, digest: Digest) -> Result<Bytes> {
        let mut url = self.space_url("blobs");
        url.path_segments_mut().unwrap().push(&digest.to_hex());
        Ok(self
            .http(self.request(Method::GET, url), true)
            .await?
            .bytes()
            .await?)
    }

    pub async fn events(&self, after_rev: u64) -> Result<Events> {
        let mut url = self.space_url("events");
        url.query_pairs_mut()
            .append_pair("after_rev", &after_rev.to_string());
        let req = self
            .request(Method::GET, url)
            .header(header::ACCEPT, "text/event-stream");
        let response = self.http(req, true).await?;
        if response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            != Some("text/event-stream")
        {
            return Err(ClientError::Protocol("expected text/event-stream".into()));
        }
        Ok(Events {
            response,
            pending: Bytes::new(),
            frame: Vec::new(),
            line_start: 0,
        })
    }

    pub async fn space_create(&self, ontology: Value, bootstrap: Option<Value>) -> Result<Value> {
        self.rpc(
            "space.create",
            without_nulls(json!({"space_id":self.space,"ontology":ontology,"bootstrap":bootstrap})),
        )
        .await
    }
    pub async fn space_meta(&self) -> Result<Value> {
        self.rpc("space.meta", json!({})).await
    }
    pub async fn space_ontology(&self, version: Option<u64>) -> Result<Value> {
        self.rpc("space.ontology", without_nulls(json!({"version":version})))
            .await
    }
    pub async fn whoami(&self) -> Result<Value> {
        self.rpc("auth.whoami", json!({})).await
    }
    pub async fn node_get(&self, node_id: &str) -> Result<Value> {
        self.rpc("node.get", json!({"node_id":node_id})).await
    }
    pub async fn node_query(&self, query: NodeQuery<'_>) -> Result<Value> {
        self.rpc("node.query", json!(query)).await
    }
    pub async fn node_actions(&self, node_id: &str) -> Result<Value> {
        self.rpc("node.actions", json!({"node_id":node_id})).await
    }
    pub async fn edge_list(
        &self,
        node_id: &str,
        direction: &str,
        kind: Option<&str>,
    ) -> Result<Value> {
        self.rpc(
            "edge.list",
            without_nulls(json!({"node_id":node_id,"direction":direction,"kind":kind})),
        )
        .await
    }
    pub async fn tx_apply(&self, changeset: Value, dry_run: bool) -> Result<Value> {
        self.rpc("tx.apply", json!({"changeset":changeset,"dry_run":dry_run}))
            .await
    }
    pub async fn plugins(&self) -> Result<Value> {
        let req = self.request(Method::GET, self.space_url("plugins"));
        Ok(self.http(req, true).await?.json().await?)
    }

    pub async fn plugin_query(&self, plugin_id: &str, name: &str, params: Value) -> Result<Value> {
        self.rpc(
            "plugin.query",
            json!({"plugin_id":plugin_id,"name":name,"params":params}),
        )
        .await
    }

    pub async fn plugin_command(
        &self,
        plugin_id: &str,
        name: &str,
        params: Value,
        dry_run: bool,
    ) -> Result<Value> {
        self.rpc(
            "plugin.command",
            json!({"plugin_id":plugin_id,"name":name,"params":params,"dry_run":dry_run}),
        )
        .await
    }
    pub async fn history_list(&self, after_rev: u64, limit: usize) -> Result<Value> {
        self.rpc("history.list", json!({"after_rev":after_rev,"limit":limit}))
            .await
    }
    pub async fn rail_plan(&self, candidate_ontology: Value) -> Result<Value> {
        self.rpc(
            "rail.plan",
            json!({"candidate_ontology":candidate_ontology}),
        )
        .await
    }
    pub async fn rail_apply(&self, plan: Value) -> Result<Value> {
        self.rpc("rail.apply", json!({"plan":plan})).await
    }
    pub async fn crdt_snapshot(&self, node_id: &str, field: &str) -> Result<Value> {
        self.rpc("crdt.snapshot", json!({"node_id":node_id,"field":field}))
            .await
    }
    pub async fn lease_get(&self, node_id: &str) -> Result<Value> {
        self.rpc("lease.get", json!({"node_id":node_id})).await
    }
    pub async fn lease_list(&self) -> Result<Value> {
        self.rpc("lease.list", json!({})).await
    }
    pub async fn lease_for_commit(&self, commit: Value) -> Result<Value> {
        self.rpc("lease.for_commit", json!({"commit":commit})).await
    }
    pub async fn api_key_mint(
        &self,
        actor_id: &str,
        principal_node_id: Option<&str>,
        caveats: Option<Value>,
    ) -> Result<Value> {
        self.rpc("auth.api_key.mint", without_nulls(json!({"actor_id":actor_id,"principal_node_id":principal_node_id,"caveats":caveats}))).await
    }
    pub async fn api_key_revoke(&self, prefix: &str) -> Result<Value> {
        self.rpc("auth.api_key.revoke", json!({"prefix":prefix}))
            .await
    }
}

enum Reply {
    Json(Value),
    Http(Response),
}

fn decode(status: StatusCode, bytes: &[u8], id: Option<u64>) -> Result<Value> {
    let body: Value = serde_json::from_slice(bytes).map_err(|e| {
        if status.is_success() {
            ClientError::Protocol(e.to_string())
        } else {
            ClientError::Http(status)
        }
    })?;
    if id.is_some()
        && (status.is_success() || body.get("jsonrpc").is_some())
        && (body["jsonrpc"] != "2.0"
            || body["id"].as_u64() != id
            || (body.get("result").is_some() && body.get("error").is_some()))
    {
        return Err(ClientError::Protocol(
            "invalid JSON-RPC envelope or mismatched response ID".into(),
        ));
    }
    if let Some(error) = body.get("error") {
        if let Ok(api) = serde_json::from_value(error["data"].clone()) {
            return Err(ClientError::Api(Box::new(api)));
        }
        if let Ok(api) = serde_json::from_value(error.clone()) {
            return Err(ClientError::Api(Box::new(api)));
        }
        if let (Some(code), Some(message)) = (error["code"].as_i64(), error["message"].as_str()) {
            return Err(ClientError::Rpc {
                code,
                message: message.into(),
            });
        }
    }
    if !status.is_success() {
        return Err(match serde_json::from_value(body) {
            Ok(api) => ClientError::Api(Box::new(api)),
            Err(_) => ClientError::Http(status),
        });
    }
    body.get("result")
        .cloned()
        .ok_or_else(|| ClientError::Protocol("missing JSON-RPC result".into()))
}

/// Incremental, bounded SSE decoder. Keeps partial UTF-8 and partial lines across HTTP chunks.
pub struct Events {
    response: Response,
    pending: Bytes,
    frame: Vec<u8>,
    line_start: usize,
}

impl Events {
    pub async fn next_commit(&mut self) -> Result<Option<Value>> {
        loop {
            if self.pending.is_empty() {
                let Some(chunk) = self.response.chunk().await? else {
                    if !self.frame.is_empty() {
                        return Err(ClientError::Protocol("incomplete SSE event".into()));
                    }
                    return Ok(None);
                };
                self.pending = chunk;
                continue;
            }
            let length = self
                .pending
                .iter()
                .position(|b| *b == b'\n')
                .map_or(self.pending.len(), |i| i + 1);
            if self.frame.len() + length > 16 * 1024 * 1024 {
                return Err(ClientError::Protocol("SSE event exceeds 16 MiB".into()));
            }
            self.frame.extend_from_slice(&self.pending.split_to(length));
            if self.frame.last() != Some(&b'\n') {
                continue;
            }
            let empty_line = matches!(&self.frame[self.line_start..], b"\n" | b"\r\n");
            self.line_start = self.frame.len();
            if empty_line {
                let event = parse_event(&self.frame)?;
                self.frame.clear();
                self.line_start = 0;
                if event.is_some() {
                    return Ok(event);
                }
            }
        }
    }
}

fn parse_event(frame: &[u8]) -> Result<Option<Value>> {
    let text = std::str::from_utf8(frame).map_err(|e| ClientError::Protocol(e.to_string()))?;
    let mut kind = "";
    let mut data = Vec::new();
    for line in text.lines() {
        if let Some((name, value)) = line.split_once(':') {
            let value = value.strip_prefix(' ').unwrap_or(value);
            match name {
                "event" => kind = value,
                "data" => data.push(value),
                _ => {}
            }
        }
    }
    if kind != "commit" {
        return Ok(None);
    }
    serde_json::from_str(&data.join("\n"))
        .map(Some)
        .map_err(|e| ClientError::Protocol(e.to_string()))
}
