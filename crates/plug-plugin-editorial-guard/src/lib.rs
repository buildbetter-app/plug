mod llm;
use async_trait::async_trait;
pub use llm::{GuardMode, LlmPolicyConfig, OpenAiEndpointConfig, WritingRubric};
use llm::{LlmService, effective_rubrics};
use plug_model::ErrorCode;
use plug_model::{ActorId, ApiError, Digest, NodeId, SpaceId};
use plug_net::{PluginExtension, PluginQueryContext, PluginRequestContext};
use plug_plugin_api::{
    AuthorizationAction, AuthorizationDecision, AuthorizationPlugin, AuthorizationRequest,
    AuthorizationResource, Clock, StorageReader, SystemClock,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    sync::Mutex,
};

pub const PLUGIN_ID: &str = "editorial.guard";
const MAX_PASS_CACHE: usize = 512;
const MAX_REJECTIONS: usize = 50;

#[derive(Clone, serde::Serialize)]
struct Rejection {
    target_id: NodeId,
    actor_id: ActorId,
    rubric: String,
    summary: &'static str,
    at_ms: i64,
}

/// Out-of-lock (`is_in_process_safe() == false`) natural-language policy enforcement plugin.
///
/// Pipeline:
/// 1. Runs outside the Commit Sequencer lock via `precheck_external_authorization` and
///    `invoke_plugin_command` authorization.
/// 2. Evaluates targeted writes against natural-language criteria using the configured
///    **decision endpoint**.
/// 3. When a candidate fails the rubric, calls the **feedback LLM** (e.g. a
///    small fast model like Haiku or Luna) to generate sharp, actionable rewrite feedback
///    for the writing agent.
pub struct EditorialGuardPlugin {
    llm: LlmService,
    pass_cache: Mutex<HashSet<String>>,
    rejections: Mutex<BTreeMap<SpaceId, VecDeque<Rejection>>>,
}

impl EditorialGuardPlugin {
    pub fn new(config: LlmPolicyConfig) -> Result<Self, ApiError> {
        Ok(Self {
            llm: LlmService::new(config)?,
            pass_cache: Mutex::new(HashSet::new()),
            rejections: Mutex::default(),
        })
    }

    fn deny(
        &self,
        req: &AuthorizationRequest<'_>,
        candidate: &EvaluationCandidate,
        summary: &'static str,
        reason: String,
    ) -> AuthorizationDecision {
        if let Some(target_id) = candidate.target_id {
            let id = &candidate.rubric.id;
            // Rubric titles, prompts, criteria, feedback and endpoint errors are all free text.
            let rubric = if !id.is_empty()
                && id.len() <= 64
                && id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            {
                id.clone()
            } else {
                "custom".to_string()
            };
            let entry = Rejection {
                target_id,
                actor_id: req.actor.id.clone(),
                rubric,
                summary,
                at_ms: SystemClock.now_ms(),
            };
            let mut history = self.rejections.lock().expect("editorial rejection history");
            let entries = history.entry(req.space_id.clone()).or_default();
            if entries.len() == MAX_REJECTIONS {
                entries.pop_front();
            }
            entries.push_back(entry);
        }
        AuthorizationDecision::Deny {
            reason,
            policy_id: Some(PLUGIN_ID.into()),
        }
    }

    async fn recent_rejections(&self, ctx: PluginQueryContext<'_>) -> Result<Value, ApiError> {
        if !ctx.params.as_object().is_some_and(|p| p.is_empty()) {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "rejections takes no parameters",
            ));
        }
        let reader = ctx
            .kernel
            .authorized_snapshot(ctx.actor, ctx.space_id)
            .await?;
        let candidates: Vec<_> = self
            .rejections
            .lock()
            .expect("editorial rejection history")
            .get(ctx.space_id)
            .into_iter()
            .flat_map(|entries| entries.iter().rev().cloned())
            .collect();
        let mut visible = Vec::new();
        for entry in candidates {
            if reader.get_node(entry.target_id).await?.is_some() {
                visible.push(entry);
            }
        }
        Ok(json!({"rejections":visible}))
    }

    fn is_cached_pass(&self, key: &str) -> bool {
        self.pass_cache
            .lock()
            .expect("editorial pass cache")
            .contains(key)
    }

    fn remember_pass(&self, key: String) {
        let mut guard = self.pass_cache.lock().expect("editorial pass cache");
        if guard.len() >= MAX_PASS_CACHE {
            guard.clear();
        }
        guard.insert(key);
    }
}

struct EvaluationCandidate {
    target_id: Option<NodeId>,
    rubric: WritingRubric,
    subject_kind: String,
    payload: Value,
    /// Immediate deterministic failure before calling the decision endpoint (e.g. missing prompt).
    deterministic_failures: Vec<String>,
}

async fn extract_candidate(
    req: &AuthorizationRequest<'_>,
    rubrics: &[WritingRubric],
) -> Option<EvaluationCandidate> {
    match (&req.action, &req.resource) {
        (
            AuthorizationAction::PluginCommand { plugin_id, command },
            AuthorizationResource::CommandPayload(params),
        ) if plugin_id.as_str() == "std.obligations"
            && matches!(command.as_str(), "obligation.open" | "obligation.new_epoch") =>
        {
            // A revision belongs to the stored obligation's target even if the request
            // contains unexpected extra fields (authorization runs before command decoding).
            let (policy_key, target_node_id) = if command == "obligation.new_epoch" {
                let oid = params.get("obligation_id")?.as_str()?.parse().ok()?;
                let ob = req.reader.get_node(oid).await.ok()??;
                if ob.node_type.as_str() != "_obligation" {
                    return None;
                }
                (
                    ob.fields
                        .get("policy_key")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    ob.fields
                        .get("target_node_id")
                        .and_then(Value::as_str)
                        .and_then(|id| id.parse().ok()),
                )
            } else {
                (
                    params
                        .get("policy_key")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    params
                        .get("target_id")
                        .and_then(Value::as_str)
                        .and_then(|id| id.parse().ok()),
                )
            };

            let pk = policy_key?;
            let rubric = rubrics
                .iter()
                .find(|r| r.policy_keys.iter().any(|k| k == &pk))?
                .clone();

            let prompt_text = params
                .get("prompt")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();

            let mut deterministic_failures = Vec::new();
            if prompt_text.len() < 20 {
                deterministic_failures.push(
                    "Decision brief `prompt` is missing or too short (< 20 chars) to give a busy manager zero-context clarity."
                        .into(),
                );
            }

            let target_context = match target_node_id {
                Some(tid) => req.reader.get_node(tid).await.ok().flatten().map(|n| {
                    json!({
                        "id": n.id.to_string(),
                        "type": n.node_type.as_str(),
                        "title": n.fields.get("title").or_else(|| n.fields.get("name")),
                        "description": n.fields.get("description"),
                    })
                }),
                None => None,
            };

            Some(EvaluationCandidate {
                rubric,
                target_id: target_node_id,
                subject_kind: format!("obligation.{command} (policy_key={pk})"),
                payload: json!({
                    "command": command.as_str(),
                    "policy_key": pk,
                    "prompt": prompt_text,
                    "response_schema": params.get("response_schema"),
                    "target_node": target_context,
                }),
                deterministic_failures,
            })
        }
        (
            AuthorizationAction::CreateNode | AuthorizationAction::PatchNode { .. },
            AuthorizationResource::NodeMutation {
                after: Some(node), ..
            },
        ) => {
            let rubric = rubrics
                .iter()
                .find(|r| r.node_types.iter().any(|t| t == node.node_type.as_str()))?
                .clone();
            Some(EvaluationCandidate {
                rubric,
                target_id: Some(node.id),
                subject_kind: format!("{} node ({})", req.action.action_name(), node.node_type),
                payload: json!({
                    "node_type": node.node_type.as_str(),
                    "fields": node.fields,
                }),
                deterministic_failures: Vec::new(),
            })
        }
        _ => None,
    }
}

#[async_trait]
impl AuthorizationPlugin for EditorialGuardPlugin {
    fn id(&self) -> &str {
        PLUGIN_ID
    }

    /// Runs OUTSIDE the Commit Sequencer write lock so LLM calls never block other commits.
    fn is_in_process_safe(&self) -> bool {
        false
    }

    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        if self.llm.config.mode == GuardMode::Disabled {
            return Ok(AuthorizationDecision::Abstain);
        }
        // Skip internal kernel/bootstrap/migration actors and read-only ops.
        if req.actor.authentication_plugin == "kernel.system"
            || matches!(
                req.actor.id.as_str(),
                "system:plug-migrate-v1" | "system:bootstrap-admin" | "system:presence-issuer"
            )
        {
            return Ok(AuthorizationDecision::Abstain);
        }
        if matches!(
            req.action,
            AuthorizationAction::ReadNode
                | AuthorizationAction::ReadEdge
                | AuthorizationAction::ReadBlob
                | AuthorizationAction::DeleteNode
                | AuthorizationAction::LinkEdge
                | AuthorizationAction::PatchEdge
                | AuthorizationAction::UnlinkEdge
                | AuthorizationAction::RailPlan
                | AuthorizationAction::RailApply
                | AuthorizationAction::HistoryRedact
                | AuthorizationAction::SpaceAdmin
        ) {
            return Ok(AuthorizationDecision::Abstain);
        }

        let Some(decision_ep) = self.llm.config.effective_decision_endpoint() else {
            return Ok(AuthorizationDecision::Abstain);
        };

        let ont = match req.reader.space_meta().await {
            Ok(meta) => req
                .reader
                .get_ontology(meta.ontology_rev)
                .await
                .ok()
                .flatten(),
            Err(_) => None,
        };
        let rubrics = effective_rubrics(&self.llm.config, ont.as_ref());
        let Some(candidate) = extract_candidate(req, &rubrics).await else {
            return Ok(AuthorizationDecision::Abstain);
        };

        let cache_input = json!({
            "space": req.space_id,
            "rubric": candidate.rubric,
            "payload": candidate.payload,
        });
        let cache_key = Digest::of_bytes(
            serde_json::to_vec(&cache_input)
                .unwrap_or_default()
                .as_slice(),
        )
        .to_string();
        if candidate.deterministic_failures.is_empty() && self.is_cached_pass(&cache_key) {
            return Ok(AuthorizationDecision::Abstain);
        }

        // Stage 1: Evaluate against criteria using the decision endpoint (or deterministic failure).
        let failed_criteria: Vec<String> = if !candidate.deterministic_failures.is_empty() {
            candidate.deterministic_failures.clone()
        } else {
            let criteria_list = candidate
                .rubric
                .criteria
                .iter()
                .enumerate()
                .map(|(i, c)| format!("{}. {}", i + 1, c))
                .collect::<Vec<_>>()
                .join("\n");

            let decision_system = "\
You are a strict policy compliance decision gate for an engineering management system.\n\
Evaluate the proposed write against EVERY numbered criterion below.\n\
Return ONLY a JSON object:\n\
{\n\
  \"pass\": boolean,\n\
  \"failed_criteria\": [\"concise statement of each violated criterion\"],\n\
  \"score\": number (0.0 to 1.0)\n\
}\n\
Set pass=true ONLY if every criterion is satisfied. Do not invent extra criteria beyond the numbered list.";

            let decision_user = format!(
                "Rubric: {}\nCriteria:\n{}\n\nProposed write ({}):\n{}",
                candidate.rubric.title,
                criteria_list,
                candidate.subject_kind,
                serde_json::to_string_pretty(&candidate.payload).unwrap_or_default()
            );

            match self
                .llm
                .chat_json(decision_ep, decision_system, &decision_user)
                .await
            {
                Ok(verdict) => {
                    let passed = verdict
                        .get("pass")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if passed {
                        self.remember_pass(cache_key);
                        return Ok(AuthorizationDecision::Abstain);
                    }
                    let mut failed: Vec<String> = verdict
                        .get("failed_criteria")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(str::trim))
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    if failed.is_empty() {
                        failed.push(format!(
                            "Did not satisfy writing policy '{}'.",
                            candidate.rubric.title
                        ));
                    }
                    failed
                }
                Err(err) => {
                    eprintln!(
                        "plug editorial_guard: decision endpoint error (fail_open={}): {err}",
                        self.llm.config.fail_open
                    );
                    if self.llm.config.fail_open || self.llm.config.mode == GuardMode::Warn {
                        return Ok(AuthorizationDecision::Abstain);
                    }
                    return Ok(self.deny(
                        req,
                        &candidate,
                        "Writing policy service unavailable",
                        format!("Writing policy decision gate unavailable: {err}"),
                    ));
                }
            }
        };

        // Stage 2: Decision failed -> call the feedback LLM (e.g. Haiku / Luna) for actionable rewrite feedback.
        let feedback_text = if let Some(feedback_ep) = self.llm.config.effective_feedback_endpoint()
        {
            let fb_system = "\
You are a concise writing coach giving immediate, actionable fix instructions to an AI coding agent whose Plug write was rejected.\n\
Return ONLY a JSON object:\n\
{\n\
  \"feedback\": \"2-4 direct, actionable sentences explaining specifically what was confusing or missing and how to fix it\",\n\
  \"rewrite_hint\": \"short 1-2 sentence template or opening example showing the right zero-context style\"\n\
}";
            let fb_user = format!(
                "Policy: {}\nProactive guidance: {}\n\nFailed criteria:\n- {}\n\nRejected write:\n{}",
                candidate.rubric.title,
                candidate.rubric.proactive_guidance,
                failed_criteria.join("\n- "),
                serde_json::to_string_pretty(&candidate.payload).unwrap_or_default()
            );
            match self.llm.chat_json(feedback_ep, fb_system, &fb_user).await {
                Ok(fb) => {
                    let main = fb
                        .get("feedback")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    let hint = fb
                        .get("rewrite_hint")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    match (main.is_empty(), hint.is_empty()) {
                        (false, false) => format!("{main}\n\nSuggested opening: {hint}"),
                        (false, true) => main.to_string(),
                        (true, false) => format!("Suggested opening: {hint}"),
                        (true, true) => candidate.rubric.proactive_guidance.clone(),
                    }
                }
                Err(err) => {
                    eprintln!("plug editorial_guard: feedback LLM error: {err}");
                    candidate.rubric.proactive_guidance.clone()
                }
            }
        } else {
            candidate.rubric.proactive_guidance.clone()
        };

        let reason = format!(
            "Writing policy '{}' failed:\n- {}\n\nFeedback: {}\n\nFetch active writing rules anytime via GET /v1/spaces/{}/plugins/{PLUGIN_ID}/guide.",
            candidate.rubric.title,
            failed_criteria.join("\n- "),
            feedback_text,
            req.space_id
        );

        match self.llm.config.mode {
            GuardMode::Enforce => {
                Ok(self.deny(req, &candidate, "Writing rubric was not met", reason))
            }
            GuardMode::Warn => {
                eprintln!(
                    "plug editorial_guard [warn] space={} actor={}: {}",
                    req.space_id, req.actor.id, reason
                );
                Ok(AuthorizationDecision::Abstain)
            }
            GuardMode::Disabled => Ok(AuthorizationDecision::Abstain),
        }
    }
}

#[derive(serde::Deserialize, Default)]
struct ExplainRequest {
    #[serde(default)]
    refresh: bool,
}

#[async_trait]
impl PluginExtension for EditorialGuardPlugin {
    fn plugin_id(&self) -> &str {
        PLUGIN_ID
    }

    fn skills(
        &self,
        ctx: &plug_net::PluginSkillContext<'_>,
    ) -> Vec<plug_plugin_api::SkillFragment> {
        let rubrics = llm::effective_rubrics(&self.llm.config, Some(ctx.ontology));
        let body = format!(
            "Before drafting or revising a human decision, fetch `plug plugin query editorial.guard guide`. This space has {} writing rubrics and uses {:?} mode.",
            rubrics.len(),
            self.llm.config.mode
        );
        let mut f = plug_plugin_api::SkillFragment::new(
            "editorial.guard/writing",
            "Read the writing guide",
            &body,
        );
        f.extends = Some("std.obligations/decisions".into());
        vec![f]
    }

    async fn http(&self, ctx: PluginRequestContext<'_>) -> Result<Value, ApiError> {
        let path: Vec<_> = ctx.path.split('/').collect();
        match (ctx.method.as_str(), path.as_slice()) {
            ("GET", ["guide"]) => Ok(self
                .llm
                .policy_guide_payload(ctx.kernel, ctx.space_id)
                .await),
            ("POST", ["explain", id]) => {
                let body: ExplainRequest = if ctx.body.is_empty() {
                    ExplainRequest::default()
                } else {
                    serde_json::from_slice(&ctx.body).map_err(|e| {
                        ApiError::new(
                            ErrorCode::InvalidRequest,
                            format!("invalid explain request: {e}"),
                        )
                    })?
                };
                self.llm
                    .explain_decision(
                        ctx.kernel,
                        ctx.actor,
                        ctx.space_id,
                        id.parse()?,
                        body.refresh,
                    )
                    .await
            }
            _ => Err(ApiError::new(ErrorCode::NotFound, "unknown plugin route")),
        }
    }

    async fn query(&self, ctx: PluginQueryContext<'_>) -> Result<Value, ApiError> {
        match ctx.name {
            "rejections" => self.recent_rejections(ctx).await,
            "guide" => Ok(self
                .llm
                .policy_guide_payload(ctx.kernel, ctx.space_id)
                .await),
            _ => Err(ApiError::new(ErrorCode::NotFound, "unknown plugin query")),
        }
    }
}

#[cfg(test)]
mod rejection_tests;
