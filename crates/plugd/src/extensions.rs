use super::Failure;
use plug_net::Config;
use plug_plugin_editorial_guard::{
    EditorialGuardPlugin, GuardMode, LlmPolicyConfig, OpenAiEndpointConfig,
};
use plug_plugin_paseo::{PaseoBridge, PaseoConfig};
use std::{collections::BTreeMap, fs, path::PathBuf, sync::Arc};

use plug_plugin_api::StorageReader;
use plug_plugin_subscriptions::{
    DeliveryOutcome, DeliveryRequest, DeliverySink, SubscriptionsPlugin,
};

struct PaseoDeliverySink(Arc<PaseoBridge>);
#[async_trait::async_trait]
impl DeliverySink for PaseoDeliverySink {
    fn id(&self) -> &str {
        "paseo"
    }
    async fn deliver(&self, req: &DeliveryRequest<'_>) -> Result<DeliveryOutcome, String> {
        let node = req
            .reader
            .get_node(req.subscriber_id)
            .await
            .map_err(|_| "recipient unavailable")?;
        let Some(id) = node
            .as_ref()
            .filter(|n| n.node_type.as_str() == "agent")
            .and_then(|n| n.fields.get("paseo_agent_id"))
            .and_then(|v| v.as_str())
            .filter(|id| {
                !id.is_empty()
                    && !id.starts_with('-')
                    && id.len() <= 128
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            })
        else {
            return Ok(DeliveryOutcome::Skipped);
        };
        let prompt = serde_json::to_string(req.notification).map_err(|_| "invalid notification")?;
        self.0
            .send_prompt(id, &prompt)
            .await
            .map_err(|_| "delivery failed".to_string())?;
        Ok(DeliveryOutcome::Delivered)
    }
}

#[derive(clap::Args)]
pub(super) struct ExtensionOptions {
    /// Disable the per-space skill catalog.
    #[arg(long, env = "PLUG_NO_SKILLS")]
    no_skills: bool,
    /// Path to Paseo CLI binary (auto-discovered on PATH / ~/.local/bin/paseo when omitted).
    #[arg(long, env = "PLUG_PASEO_BIN")]
    paseo_bin: Option<PathBuf>,
    /// Disable Paseo live agent routing and delivery bridge.
    #[arg(long, env = "PLUG_NO_PASEO")]
    no_paseo: bool,
    /// Disable expression-based subscriptions and their delivery worker.
    #[arg(long, env = "PLUG_NO_SUBSCRIPTIONS")]
    no_subscriptions: bool,
    /// Omit the editorial guard and its HTTP and query endpoints.
    #[arg(long, env = "PLUG_NO_EDITORIAL_GUARD")]
    no_editorial_guard: bool,
    /// JSON config file for OpenAI-compatible decision/feedback LLM policy endpoints.
    #[arg(long, env = "PLUG_LLM_CONFIG")]
    llm_config: Option<PathBuf>,
    /// Shorthand OpenAI-compatible base URL (used for both decision & feedback if overrides omitted).
    #[arg(long, env = "PLUG_LLM_BASE_URL")]
    llm_base_url: Option<String>,
    /// Shorthand OpenAI-compatible API key.
    #[arg(long, env = "PLUG_LLM_API_KEY", hide_env_values = true)]
    llm_api_key: Option<String>,
    /// Shorthand model ID for the OpenAI-compatible endpoint.
    #[arg(long, env = "PLUG_LLM_MODEL")]
    llm_model: Option<String>,
    /// Dedicated Stage-1 Decision/Judge OpenAI-compatible base URL.
    #[arg(long, env = "PLUG_DECISION_BASE_URL")]
    decision_base_url: Option<String>,
    /// Dedicated Stage-1 Decision/Judge API key.
    #[arg(long, env = "PLUG_DECISION_API_KEY", hide_env_values = true)]
    decision_api_key: Option<String>,
    /// Dedicated Stage-1 Decision/Judge model ID.
    #[arg(long, env = "PLUG_DECISION_MODEL")]
    decision_model: Option<String>,
    /// Dedicated Stage-2 Feedback/Explain LLM OpenAI-compatible base URL (e.g. Haiku / Luna).
    #[arg(long, env = "PLUG_FEEDBACK_BASE_URL")]
    feedback_base_url: Option<String>,
    /// Dedicated Stage-2 Feedback/Explain LLM API key.
    #[arg(long, env = "PLUG_FEEDBACK_API_KEY", hide_env_values = true)]
    feedback_api_key: Option<String>,
    /// Dedicated Stage-2 Feedback/Explain LLM model ID.
    #[arg(long, env = "PLUG_FEEDBACK_MODEL")]
    feedback_model: Option<String>,
    /// Policy enforcement mode: enforce (default), warn, or disabled.
    #[arg(long, env = "PLUG_POLICY_MODE")]
    policy_mode: Option<String>,
    /// Whether to fail open if the decision endpoint is unreachable (default true).
    #[arg(long, env = "PLUG_POLICY_FAIL_OPEN")]
    policy_fail_open: Option<bool>,
}
impl ExtensionOptions {
    pub(super) fn mount(self, cfg: &mut Config) -> Result<(), Failure> {
        if !self.no_skills {
            cfg.plugin_extensions
                .push(Arc::new(plug_plugin_skills::SkillsExtension));
        }
        let mut sinks: Vec<Arc<dyn DeliverySink>> = vec![];
        if !self.no_paseo {
            let bridge = Arc::new(PaseoBridge::new(PaseoConfig {
                bin: self.paseo_bin,
                ..Default::default()
            }));
            sinks.push(Arc::new(PaseoDeliverySink(bridge.clone())));
            cfg.plugin_extensions.push(bridge);
        }
        if !self.no_subscriptions {
            let plugin = Arc::new(SubscriptionsPlugin::new(sinks));
            cfg.extra_graph_plugins.push(plugin.clone());
            cfg.extra_hook_plugins.push(plugin.clone());
            cfg.plugin_extensions.push(plugin);
        }
        if self.no_editorial_guard {
            return Ok(());
        }
        let mut llm_cfg = if let Some(path) = self.llm_config {
            serde_json::from_reader(fs::File::open(path)?)?
        } else {
            LlmPolicyConfig::default()
        };
        if let (Some(base_url), Some(model)) = (self.llm_base_url, self.llm_model) {
            llm_cfg.endpoint = Some(OpenAiEndpointConfig {
                base_url,
                api_key: self.llm_api_key.unwrap_or_default(),
                model,
                timeout_ms: 20_000,
                extra_headers: BTreeMap::new(),
            });
        }
        if let (Some(base_url), Some(model)) = (self.decision_base_url, self.decision_model) {
            llm_cfg.decision_endpoint = Some(OpenAiEndpointConfig {
                base_url,
                api_key: self.decision_api_key.unwrap_or_default(),
                model,
                timeout_ms: 20_000,
                extra_headers: BTreeMap::new(),
            });
        }
        if let (Some(base_url), Some(model)) = (self.feedback_base_url, self.feedback_model) {
            llm_cfg.feedback_endpoint = Some(OpenAiEndpointConfig {
                base_url,
                api_key: self.feedback_api_key.unwrap_or_default(),
                model,
                timeout_ms: 20_000,
                extra_headers: BTreeMap::new(),
            });
        }
        if let Some(mode) = self.policy_mode {
            llm_cfg.mode = match mode.to_ascii_lowercase().as_str() {
                "enforce" => GuardMode::Enforce,
                "warn" => GuardMode::Warn,
                "disabled" | "off" => GuardMode::Disabled,
                other => return Err(format!("invalid PLUG_POLICY_MODE '{other}'").into()),
            };
        }
        if let Some(fo) = self.policy_fail_open {
            llm_cfg.fail_open = fo;
        }
        let guard = Arc::new(EditorialGuardPlugin::new(llm_cfg)?);
        cfg.extra_authorization_plugins.push(guard.clone());
        cfg.plugin_extensions.push(guard);
        Ok(())
    }
}
