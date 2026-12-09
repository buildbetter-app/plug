use crate::PLUGIN_ID;
use plug_kernel::Kernel;
use plug_model::{
    ApiError, Digest, EdgeKindKey, Endpoint, ErrorCode, Node, NodeId, OntologyDocument, SpaceId,
};
use plug_plugin_api::ActorContext;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    sync::Mutex,
    time::Duration,
};

fn default_timeout_ms() -> u64 {
    20_000
}
fn default_fail_open() -> bool {
    true
}

#[derive(Clone, Deserialize)]
pub struct OpenAiEndpointConfig {
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
}

impl fmt::Debug for OpenAiEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiEndpointConfig")
            .field("base_url", &self.base_url)
            .field("api_key", &"[REDACTED]")
            .field("model", &self.model)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GuardMode {
    #[default]
    Enforce,
    Warn,
    Disabled,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WritingRubric {
    pub id: String,
    pub title: String,
    /// Obligation policy keys this rubric applies to (e.g. ["human_decision"]).
    #[serde(default)]
    pub policy_keys: Vec<String>,
    /// Optional node types this rubric also checks on create/patch (e.g. ["task"]).
    #[serde(default)]
    pub node_types: Vec<String>,
    /// Natural-language criteria evaluated by the decision endpoint.
    pub criteria: Vec<String>,
    /// Concise guidance proactively shown to agents before writing.
    #[serde(default)]
    pub proactive_guidance: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct LlmPolicyConfig {
    /// Shorthand single OpenAI-compatible endpoint used as default for both decision and feedback.
    #[serde(default)]
    pub endpoint: Option<OpenAiEndpointConfig>,
    /// Stage 1: Decision / criteria gate endpoint (OpenAI-compatible).
    #[serde(default)]
    pub decision_endpoint: Option<OpenAiEndpointConfig>,
    /// Stage 2: Feedback & explanation LLM endpoint (e.g. Haiku / Luna, OpenAI-compatible).
    #[serde(default)]
    pub feedback_endpoint: Option<OpenAiEndpointConfig>,
    #[serde(default)]
    pub mode: GuardMode,
    #[serde(default = "default_fail_open")]
    pub fail_open: bool,
    #[serde(default)]
    pub rubrics: Vec<WritingRubric>,
}

impl Default for LlmPolicyConfig {
    fn default() -> Self {
        Self {
            endpoint: None,
            decision_endpoint: None,
            feedback_endpoint: None,
            mode: GuardMode::Enforce,
            fail_open: true,
            rubrics: Vec::new(),
        }
    }
}

impl LlmPolicyConfig {
    pub fn effective_decision_endpoint(&self) -> Option<&OpenAiEndpointConfig> {
        self.decision_endpoint
            .as_ref()
            .or(self.endpoint.as_ref())
            .or(self.feedback_endpoint.as_ref())
    }

    pub fn effective_feedback_endpoint(&self) -> Option<&OpenAiEndpointConfig> {
        self.feedback_endpoint
            .as_ref()
            .or(self.endpoint.as_ref())
            .or(self.decision_endpoint.as_ref())
    }

    pub fn is_configured(&self) -> bool {
        self.effective_decision_endpoint().is_some()
    }
}

pub fn default_rubrics() -> Vec<WritingRubric> {
    vec![WritingRubric {
        id: "human_decision_clarity".into(),
        title: "Zero-Context Executive Decision Brief".into(),
        policy_keys: vec!["human_decision".into()],
        node_types: Vec::new(),
        criteria: vec![
            "Plain-English zero-context summary: Opens with 2-3 clear sentences explaining what this is about and why it needs a decision right now, written for a busy manager juggling many projects who has zero prior context on this thread.".into(),
            "No unexplained IDs or jargon: Never relies on unexplained raw ticket IDs, PR numbers, commit SHAs, internal task IDs, or branch names. Any identifier referenced must be explained inline in plain English or separated into a references list.".into(),
            "Clear options and stakes: Explicitly states the concrete options (or what happens if approved vs. rejected/deferred), the tradeoffs, and a clear recommendation when applicable.".into(),
        ],
        proactive_guidance: "Write for a busy engineering manager with zero context on this thread. Lead with 2-3 plain-English sentences: (1) what is happening, (2) why a decision is needed now, and (3) what changes depending on the choice. Explain every ticket/PR/SHA in plain English or put raw identifiers at the bottom under References. Provide structured response_schema options when choosing between alternatives.".into(),
    }]
}

pub fn effective_rubrics(
    config: &LlmPolicyConfig,
    ontology: Option<&OntologyDocument>,
) -> Vec<WritingRubric> {
    if let Some(ont) = ontology
        && let Some(plugin_cfg) = ont.plugins.get(&plug_model::PluginId::from(PLUGIN_ID))
        && let Some(val) = plugin_cfg.get("rubrics")
        && let Ok(parsed) = serde_json::from_value::<Vec<WritingRubric>>(val.clone())
        && !parsed.is_empty()
    {
        return parsed;
    }
    if !config.rubrics.is_empty() {
        return config.rubrics.clone();
    }
    default_rubrics()
}

pub fn render_proactive_markdown(rubrics: &[WritingRubric], mode: GuardMode) -> String {
    let mut lines = Vec::new();
    lines.push("# Plug Writing Policy Guide".to_string());
    lines.push(String::new());
    lines.push(format!(
        "Enforcement mode: `{}`",
        match mode {
            GuardMode::Enforce => "enforce",
            GuardMode::Warn => "warn",
            GuardMode::Disabled => "disabled",
        }
    ));
    lines.push(String::new());
    for r in rubrics {
        lines.push(format!("## {} (`{}`)", r.title, r.id));
        if !r.policy_keys.is_empty() {
            lines.push(format!(
                "- Applies to obligation policies: {}",
                r.policy_keys
                    .iter()
                    .map(|k| format!("`{k}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !r.node_types.is_empty() {
            lines.push(format!(
                "- Applies to node types: {}",
                r.node_types
                    .iter()
                    .map(|k| format!("`{k}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !r.proactive_guidance.trim().is_empty() {
            lines.push(String::new());
            lines.push(r.proactive_guidance.trim().to_string());
        }
        lines.push(String::new());
        lines.push("Checked criteria:".to_string());
        for (i, c) in r.criteria.iter().enumerate() {
            lines.push(format!("{}. {}", i + 1, c));
        }
        lines.push(String::new());
    }
    lines.join("\n")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecisionExplanation {
    pub summary: String,
    #[serde(default)]
    pub why_now: String,
    #[serde(default)]
    pub options: Vec<ExplainedOption>,
    #[serde(default)]
    pub recommendation: String,
    #[serde(default)]
    pub references_decoded: Vec<DecodedReference>,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub cached: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExplainedOption {
    pub label: String,
    #[serde(default)]
    pub tradeoff: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecodedReference {
    pub ref_id: String,
    pub meaning: String,
}

pub struct LlmService {
    pub config: LlmPolicyConfig,
    http: reqwest::Client,
    explain_cache: Mutex<HashMap<String, DecisionExplanation>>,
}

impl LlmService {
    pub fn new(config: LlmPolicyConfig) -> Result<Self, ApiError> {
        let http = reqwest::Client::builder()
            .user_agent("plugd/2.0.0")
            .build()
            .map_err(|e| {
                ApiError::new(ErrorCode::InternalError, format!("HTTP client error: {e}"))
            })?;
        Ok(Self {
            config,
            http,
            explain_cache: Mutex::new(HashMap::new()),
        })
    }

    pub async fn chat_json(
        &self,
        endpoint: &OpenAiEndpointConfig,
        system_prompt: &str,
        user_prompt: &str,
    ) -> Result<Value, String> {
        let url = format!(
            "{}/chat/completions",
            endpoint.base_url.trim_end_matches('/')
        );
        let timeout = Duration::from_millis(endpoint.timeout_ms.max(1_000));

        let body_with_format = json!({
            "model": endpoint.model,
            "temperature": 0.1,
            "response_format": { "type": "json_object" },
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": user_prompt }
            ]
        });

        let (status, text) = self
            .post_chat(&url, endpoint, &body_with_format, timeout)
            .await?;

        // Some OpenAI-compatible servers don't accept response_format=json_object; retry once without it.
        let text = if status == reqwest::StatusCode::BAD_REQUEST
            || status == reqwest::StatusCode::UNPROCESSABLE_ENTITY
        {
            let body_plain = json!({
                "model": endpoint.model,
                "temperature": 0.1,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ]
            });
            let (status2, text2) = self.post_chat(&url, endpoint, &body_plain, timeout).await?;
            if !status2.is_success() {
                return Err(format!(
                    "LLM endpoint returned HTTP {}: {}",
                    status2.as_u16(),
                    truncate(&text2, 240)
                ));
            }
            text2
        } else if !status.is_success() {
            return Err(format!(
                "LLM endpoint returned HTTP {}: {}",
                status.as_u16(),
                truncate(&text, 240)
            ));
        } else {
            text
        };

        let envelope: Value = serde_json::from_str(&text)
            .map_err(|e| format!("LLM endpoint returned non-JSON envelope: {e}"))?;
        let content = extract_message_content(&envelope)
            .ok_or_else(|| "LLM response missing choices[0].message.content".to_string())?;
        parse_embedded_json(&content)
    }

    async fn post_chat(
        &self,
        url: &str,
        endpoint: &OpenAiEndpointConfig,
        body: &Value,
        timeout: Duration,
    ) -> Result<(reqwest::StatusCode, String), String> {
        let mut req = self
            .http
            .post(url)
            .timeout(timeout)
            .header("Content-Type", "application/json")
            .json(body);
        if !endpoint.api_key.trim().is_empty() {
            req = req.header(
                "Authorization",
                format!("Bearer {}", endpoint.api_key.trim()),
            );
        }
        for (k, v) in &endpoint.extra_headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("failed to call LLM endpoint: {e}"))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| format!("failed reading LLM response body: {e}"))?;
        Ok((status, text))
    }

    pub fn get_cached_explanation(&self, key: &str) -> Option<DecisionExplanation> {
        self.explain_cache
            .lock()
            .expect("explain cache")
            .get(key)
            .cloned()
    }

    pub fn put_cached_explanation(&self, key: String, val: DecisionExplanation) {
        let mut guard = self.explain_cache.lock().expect("explain cache");
        if guard.len() > 256 {
            guard.clear();
        }
        guard.insert(key, val);
    }
}

fn truncate(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}

fn extract_message_content(envelope: &Value) -> Option<String> {
    let msg = envelope
        .get("choices")?
        .as_array()?
        .first()?
        .get("message")?;
    if let Some(s) = msg.get("content").and_then(|v| v.as_str()) {
        return Some(s.to_string());
    }
    // Support OpenAI content-part arrays [{type:"text", text:"..."}]
    if let Some(parts) = msg.get("content").and_then(|v| v.as_array()) {
        let joined = parts
            .iter()
            .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
            .collect::<Vec<_>>()
            .join("\n");
        if !joined.is_empty() {
            return Some(joined);
        }
    }
    None
}

pub fn parse_embedded_json(raw: &str) -> Result<Value, String> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Ok(v);
    }
    // Strip ```json ... ``` fence if present.
    if let Some(start) = trimmed.find('{')
        && let Some(end) = trimmed.rfind('}')
        && end > start
        && let Ok(v) = serde_json::from_str::<Value>(&trimmed[start..=end])
    {
        return Ok(v);
    }
    Err(format!(
        "could not parse JSON object from LLM response: {}",
        truncate(trimmed, 200)
    ))
}

impl LlmService {
    pub(super) async fn explain_decision(
        &self,
        kernel: &Kernel,
        actor: &ActorContext,
        space: &SpaceId,
        obligation_id: NodeId,
        refresh: bool,
    ) -> Result<Value, ApiError> {
        let endpoint = self
        .config
        .effective_feedback_endpoint()
        .ok_or_else(|| {
            ApiError::new(
                ErrorCode::PreconditionFailed,
                "No LLM endpoint configured on plugd. Set PLUG_LLM_BASE_URL, PLUG_LLM_API_KEY, and PLUG_LLM_MODEL (or --llm-config) to enable Explain.",
            )
        })?
        .clone();

        let obligation = kernel.get_node(actor, space, obligation_id).await?;
        let target_id = obligation
            .fields
            .get("target_node_id")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<NodeId>().ok());
        let target = match target_id {
            Some(tid) => kernel.get_node(actor, space, tid).await.ok(),
            None => None,
        };

        // Gather project lineage, blockers, and recent thread comments.
        let mut project_path = Vec::new();
        let mut blockers = Vec::new();
        let mut blocks = Vec::new();
        let mut comments = Vec::new();

        if let Some(t) = &target {
            // Project chain
            if let Ok(edges) = kernel
                .list_edges_out(actor, space, t.id, Some(&EdgeKindKey::from("in_project")))
                .await
            {
                let mut cur = edges.into_iter().find_map(|e| match e.to {
                    Endpoint::Local(id) => Some(id),
                    _ => None,
                });
                let mut seen = HashSet::new();
                while let Some(pid) = cur {
                    if !seen.insert(pid) {
                        break;
                    }
                    if let Ok(pnode) = kernel.get_node(actor, space, pid).await {
                        if let Some(name) = pnode.fields.get("name").and_then(|v| v.as_str()) {
                            project_path.push(name.to_string());
                        }
                        cur = kernel
                            .list_edges_out(
                                actor,
                                space,
                                pid,
                                Some(&EdgeKindKey::from("parent_project")),
                            )
                            .await
                            .ok()
                            .and_then(|es| {
                                es.into_iter().find_map(|e| match e.to {
                                    Endpoint::Local(id) => Some(id),
                                    _ => None,
                                })
                            });
                    } else {
                        break;
                    }
                }
                project_path.reverse();
            }

            // Blocking relationships
            let target_ep = Endpoint::Local(t.id);
            if let Ok(in_b) = kernel
                .list_edges_in(actor, space, &target_ep, Some(&EdgeKindKey::from("blocks")))
                .await
            {
                for e in in_b.into_iter().take(6) {
                    if let Ok(n) = kernel.get_node(actor, space, e.from).await {
                        blockers.push(node_summary(&n));
                    }
                }
            }
            if let Ok(out_b) = kernel
                .list_edges_out(actor, space, t.id, Some(&EdgeKindKey::from("blocks")))
                .await
            {
                for e in out_b.into_iter().take(6) {
                    if let Endpoint::Local(id) = e.to
                        && let Ok(n) = kernel.get_node(actor, space, id).await
                    {
                        blocks.push(node_summary(&n));
                    }
                }
            }

            // Discussion threads & comments
            if let Ok(threads) = kernel
                .list_edges_in(
                    actor,
                    space,
                    &target_ep,
                    Some(&EdgeKindKey::from("discusses")),
                )
                .await
            {
                for te in threads.into_iter().take(5) {
                    let thread_ep = Endpoint::Local(te.from);
                    if let Ok(comment_edges) = kernel
                        .list_edges_in(
                            actor,
                            space,
                            &thread_ep,
                            Some(&EdgeKindKey::from("in_thread")),
                        )
                        .await
                    {
                        for ce in comment_edges {
                            if let Ok(c) = kernel.get_node(actor, space, ce.from).await {
                                if let Some(body) = c.fields.get("body").and_then(|v| v.as_str()) {
                                    comments.push((
                                        c.created_at_ms,
                                        c.created_by.to_string(),
                                        body.to_string(),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        comments.sort_by_key(|c| c.0);
        let recent_comments: Vec<Value> = comments
            .into_iter()
            .rev()
            .take(8)
            .rev()
            .map(|(_, author, text)| json!({ "author": author, "body": truncate(&text, 1200) }))
            .collect();

        let context_payload = json!({
            "project_path": project_path,
            "obligation": {
                "id": obligation.id.to_string(),
                "policy_key": obligation.fields.get("policy_key"),
                "status": obligation.fields.get("status"),
                "prompt": obligation.fields.get("prompt"),
                "response_schema": obligation.fields.get("response_schema"),
            },
            "target_task": target.as_ref().map(|t| json!({
                "id": t.id.to_string(),
                "type": t.node_type.as_str(),
                "title": t.fields.get("title").or_else(|| t.fields.get("name")),
                "state": t.fields.get("state"),
                "priority": t.fields.get("priority"),
                "description": t.fields.get("description").and_then(|v| v.as_str()).map(|s| truncate(s, 3000)),
            })),
            "blocked_by": blockers,
            "blocks": blocks,
            "recent_comments": recent_comments,
        });

        // Graph visibility and related nodes may change independently of the obligation revision.
        let cache_key = format!(
            "{space}:{}",
            Digest::of_bytes(context_payload.to_string().as_bytes())
        );
        if !refresh && let Some(mut cached) = self.get_cached_explanation(&cache_key) {
            cached.cached = true;
            return Ok(json!(cached));
        }

        let system_prompt = "\
You are briefing a busy engineering manager who is juggling 15+ projects and has ZERO prior context on this specific decision.\n\
Translate raw engineering notes, ticket IDs, PR numbers, commit SHAs, and agent jargon into crystal-clear plain English.\n\
Return ONLY a valid JSON object with these keys:\n\
- \"summary\": string (2-3 plain-English sentences: what this is and what decision is being asked)\n\
- \"why_now\": string (1-2 plain-English sentences: why it matters now and what is blocked or at risk)\n\
- \"options\": array of {\"label\": string, \"tradeoff\": string} (concrete choices and what happens under each; empty array if simple approve/reject)\n\
- \"recommendation\": string (1 concise sentence if a recommendation is clear from the context, otherwise empty string)\n\
- \"references_decoded\": array of {\"ref_id\": string, \"meaning\": string} (decode any ticket IDs, PR numbers, SHAs, or task IDs mentioned in the context into plain English)";

        let user_prompt = format!(
            "Summarize this Plug decision for a manager with zero prior context:\n\n{}",
            serde_json::to_string_pretty(&context_payload).unwrap_or_default()
        );

        let raw = self
            .chat_json(&endpoint, system_prompt, &user_prompt)
            .await
            .map_err(|e| ApiError::new(ErrorCode::InternalError, e))?;

        let explanation = DecisionExplanation {
            summary: raw
                .get("summary")
                .and_then(|v| v.as_str())
                .unwrap_or("Unable to generate summary.")
                .to_string(),
            why_now: raw
                .get("why_now")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            options: raw
                .get("options")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default(),
            recommendation: raw
                .get("recommendation")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            references_decoded: raw
                .get("references_decoded")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default(),
            model: endpoint.model.clone(),
            cached: false,
        };

        self.put_cached_explanation(cache_key, explanation.clone());
        Ok(json!(explanation))
    }

    pub(super) async fn policy_guide_payload(&self, kernel: &Kernel, space: &SpaceId) -> Value {
        let ont = match kernel.storage().snapshot(space).await {
            Ok(r) => match r.space_meta().await {
                Ok(meta) => r.get_ontology(meta.ontology_rev).await.ok().flatten(),
                Err(_) => None,
            },
            Err(_) => None,
        };
        let rubrics = effective_rubrics(&self.config, ont.as_ref());
        let markdown = render_proactive_markdown(&rubrics, self.config.mode);
        json!({
            "space_id": space.as_str(),
            "mode": self.config.mode,
            "fail_open": self.config.fail_open,
            "configured": self.config.is_configured(),
            "decision_model": self.config.effective_decision_endpoint().map(|e| e.model.as_str()),
            "feedback_model": self.config.effective_feedback_endpoint().map(|e| e.model.as_str()),
            "rubrics": rubrics,
            "markdown": markdown,
        })
    }
}

fn node_summary(n: &Node) -> Value {
    json!({
        "id": n.id.to_string(),
        "type": n.node_type.as_str(),
        "title": n.fields.get("title").or_else(|| n.fields.get("name")),
        "state": n.fields.get("state"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ontology_rubrics_override_config_and_endpoint_credentials_are_redacted() {
        let config: LlmPolicyConfig = serde_json::from_value(json!({
            "endpoint": {"model":"shared", "base_url":"http://localhost", "api_key":"private-test-value",
                         "extra_headers":{"X-Auth":"private-header-value"}}
        })).unwrap();
        assert!(config.fail_open);
        assert_eq!(
            config.effective_decision_endpoint().unwrap().model,
            "shared"
        );
        assert_eq!(
            config.effective_feedback_endpoint().unwrap().model,
            "shared"
        );
        let debug = format!("{config:?}");
        assert!(!debug.contains("private-test-value") && !debug.contains("private-header-value"));
        let doc: OntologyDocument = serde_json::from_value(json!({
            "format":"plug.ontology/2", "version":1, "plugins": {
                "editorial.guard": { "rubrics": [{"id":"custom","title":"Custom","criteria":["State the impact"]}] }
            }
        })).unwrap();
        assert_eq!(effective_rubrics(&config, Some(&doc))[0].id, "custom");
        assert_eq!(
            effective_rubrics(&config, None)[0].id,
            "human_decision_clarity"
        );
    }
}
