//! `std.ids`: Pluggable, per-space and per-node-type canonical `NodeId` generator.
//!
//! Spaces configure `ontology.plugins["std.ids"]` with a `space_prefix`,
//! `separator`, optional `default_scheme`, and per-`node_type` overrides:
//!
//! ```json
//! {
//!   "space_prefix": "bb",
//!   "separator": "-",
//!   "types": {
//!     "task":      { "prefix": "task", "scheme": "auto_increment" },
//!     "project":   { "prefix": "proj", "scheme": "auto_increment" },
//!     "milestone": { "prefix": "mile", "scheme": "auto_increment" }
//!   }
//! }
//! ```
//!
//! Built-in pluggable [`IdScheme`] implementations:
//! - `auto_increment`: atomic per-counter sequence stored in `plugin_state` inside
//!   the Commit Sequencer transaction (zero gaps on rollback/dry-run).
//! - `random_hex`: CSPRNG lowercase hex suffix with collision check against the overlay.
//! - `ulid`: optionally prefixed ULID.
//! - `custom`: CEL expression evaluated via the injected [`ExprEvaluator`], with
//!   optional `seq` counter, `hex8`, `ulid`, `prefix`, `separator`, `node_type`,
//!   `space_id`, and `fields`.
//!
//! Hosts can also register arbitrary Rust [`IdScheme`] implementations via
//! [`IdsPlugin::with_scheme`].

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use async_trait::async_trait;
use plug_model::{ApiError, ErrorCode, MAX_NODE_ID_LEN, NodeId, OntologyDocument, PluginId};
use plug_plugin_api::{
    ExprEvalCtx, ExprEvaluator, GraphPlugin, GraphPluginManifest, NodeIdAllocationCtx,
    OntologyCompileView,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ulid::Ulid;

pub const PLUGIN_ID: &str = "std.ids";

fn violation(msg: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::OntologyViolation, msg)
}

fn validate_segment(label: &str, value: &str, allow_empty: bool) -> Result<(), ApiError> {
    if value.is_empty() {
        if allow_empty {
            return Ok(());
        }
        return Err(violation(format!("{label} must not be empty")));
    }
    if value.len() > 32 {
        return Err(violation(format!("{label} '{value}' exceeds 32 characters")));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(violation(format!(
            "{label} '{value}' may only contain [a-zA-Z0-9._-]"
        )));
    }
    Ok(())
}

fn join_prefix(space_prefix: &str, type_prefix: &str, sep: &str) -> String {
    match (space_prefix.is_empty(), type_prefix.is_empty()) {
        (true, true) => String::new(),
        (false, true) => space_prefix.to_string(),
        (true, false) => type_prefix.to_string(),
        (false, false) => format!("{space_prefix}{sep}{type_prefix}"),
    }
}

pub fn format_prefixed_id(prefix: &str, separator: &str, suffix: &str) -> Result<NodeId, ApiError> {
    let raw = if prefix.is_empty() {
        suffix.to_string()
    } else {
        format!("{prefix}{separator}{suffix}")
    };
    if raw.len() > MAX_NODE_ID_LEN {
        return Err(violation(format!(
            "generated node_id '{raw}' exceeds maximum length of {MAX_NODE_ID_LEN}"
        )));
    }
    NodeId::parse(&raw)
}

async fn next_sequence(
    ctx: &mut NodeIdAllocationCtx<'_>,
    counter_bucket: &str,
    start: u64,
) -> Result<u64, ApiError> {
    let key = format!("seq:{counter_bucket}").into_bytes();
    let current = match ctx.get_plugin_state(&key).await? {
        Some(bytes) if bytes.len() == 8 => {
            let arr: [u8; 8] = bytes.try_into().expect("8 bytes");
            Some(u64::from_be_bytes(arr))
        }
        Some(_) => {
            return Err(ApiError::new(
                ErrorCode::InternalError,
                format!("corrupt std.ids sequence state for '{counter_bucket}'"),
            ));
        }
        None => None,
    };
    let next = match current {
        Some(prev) => prev
            .checked_add(1)
            .ok_or_else(|| ApiError::new(ErrorCode::InternalError, "sequence overflow"))?,
        None => start,
    };
    ctx.set_plugin_state(key, next.to_be_bytes().to_vec(), None);
    Ok(next)
}

fn random_hex_string(hex_len: usize) -> Result<String, ApiError> {
    let byte_len = hex_len.div_ceil(2);
    let mut buf = vec![0u8; byte_len];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| ApiError::new(ErrorCode::InternalError, "CSPRNG failure"))?;
    let mut encoded = hex::encode(buf);
    encoded.truncate(hex_len);
    Ok(encoded)
}

/// Pluggable node ID generation scheme registered with [`IdsPlugin`].
#[async_trait]
pub trait IdScheme: Send + Sync {
    /// Scheme identifier referenced from `ontology.plugins["std.ids"]` (e.g. `"auto_increment"`).
    fn name(&self) -> &str;

    /// Validate scheme-specific `config` JSON at ontology compile time.
    fn validate_config(&self, config: &Value) -> Result<(), ApiError> {
        let _ = config;
        Ok(())
    }

    /// Generate a collision-free [`NodeId`] using the combined `prefix`, `separator`,
    /// scheme `config`, and transaction-local [`NodeIdAllocationCtx`].
    async fn generate(
        &self,
        prefix: &str,
        separator: &str,
        config: &Value,
        ctx: &mut NodeIdAllocationCtx<'_>,
    ) -> Result<NodeId, ApiError>;
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AutoIncrementConfig {
    #[serde(default = "default_start")]
    start: u64,
    #[serde(default)]
    pad: usize,
    #[serde(default)]
    counter: Option<String>,
}

fn default_start() -> u64 {
    1
}

/// Atomic monotonic counter scheme (`"auto_increment"`).
pub struct AutoIncrementScheme;

#[async_trait]
impl IdScheme for AutoIncrementScheme {
    fn name(&self) -> &str {
        "auto_increment"
    }

    fn validate_config(&self, config: &Value) -> Result<(), ApiError> {
        if config.is_null() {
            return Ok(());
        }
        let cfg: AutoIncrementConfig =
            serde_json::from_value(config.clone()).map_err(|e| violation(e.to_string()))?;
        if cfg.pad > 16 {
            return Err(violation("auto_increment.pad must be <= 16"));
        }
        if let Some(ref c) = cfg.counter {
            validate_segment("auto_increment.counter", c, false)?;
        }
        Ok(())
    }

    async fn generate(
        &self,
        prefix: &str,
        separator: &str,
        config: &Value,
        ctx: &mut NodeIdAllocationCtx<'_>,
    ) -> Result<NodeId, ApiError> {
        let cfg: AutoIncrementConfig = if config.is_null() {
            AutoIncrementConfig {
                start: 1,
                pad: 0,
                counter: None,
            }
        } else {
            serde_json::from_value(config.clone()).map_err(|e| violation(e.to_string()))?
        };
        let bucket = cfg.counter.as_deref().unwrap_or(ctx.node_type.as_str());
        for _ in 0..64 {
            let n = next_sequence(ctx, bucket, cfg.start).await?;
            let suffix = if cfg.pad > 0 {
                format!("{n:0width$}", width = cfg.pad)
            } else {
                n.to_string()
            };
            let candidate = format_prefixed_id(prefix, separator, &suffix)?;
            if !ctx.node_exists(candidate).await? {
                return Ok(candidate);
            }
        }
        Err(ApiError::new(
            ErrorCode::AlreadyExists,
            format!("auto_increment could not find an unused node_id for prefix '{prefix}'"),
        ))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RandomHexConfig {
    #[serde(default = "default_hex_length")]
    length: usize,
}

fn default_hex_length() -> usize {
    8
}

/// Cryptographically random lowercase hexadecimal scheme (`"random_hex"`).
pub struct RandomHexScheme;

#[async_trait]
impl IdScheme for RandomHexScheme {
    fn name(&self) -> &str {
        "random_hex"
    }

    fn validate_config(&self, config: &Value) -> Result<(), ApiError> {
        if config.is_null() {
            return Ok(());
        }
        let cfg: RandomHexConfig =
            serde_json::from_value(config.clone()).map_err(|e| violation(e.to_string()))?;
        if !(4..=32).contains(&cfg.length) {
            return Err(violation("random_hex.length must be between 4 and 32"));
        }
        Ok(())
    }

    async fn generate(
        &self,
        prefix: &str,
        separator: &str,
        config: &Value,
        ctx: &mut NodeIdAllocationCtx<'_>,
    ) -> Result<NodeId, ApiError> {
        let cfg: RandomHexConfig = if config.is_null() {
            RandomHexConfig {
                length: default_hex_length(),
            }
        } else {
            serde_json::from_value(config.clone()).map_err(|e| violation(e.to_string()))?
        };
        for _ in 0..16 {
            let suffix = random_hex_string(cfg.length)?;
            let candidate = format_prefixed_id(prefix, separator, &suffix)?;
            if !ctx.node_exists(candidate).await? {
                return Ok(candidate);
            }
        }
        Err(ApiError::new(
            ErrorCode::AlreadyExists,
            format!("random_hex exhausted collision retries for prefix '{prefix}'"),
        ))
    }
}

/// ULID scheme (`"ulid"`), optionally prefixed.
pub struct UlidScheme;

#[async_trait]
impl IdScheme for UlidScheme {
    fn name(&self) -> &str {
        "ulid"
    }

    async fn generate(
        &self,
        prefix: &str,
        separator: &str,
        _config: &Value,
        ctx: &mut NodeIdAllocationCtx<'_>,
    ) -> Result<NodeId, ApiError> {
        for _ in 0..8 {
            let candidate = format_prefixed_id(prefix, separator, &Ulid::new().to_string())?;
            if !ctx.node_exists(candidate).await? {
                return Ok(candidate);
            }
        }
        Err(ApiError::new(
            ErrorCode::AlreadyExists,
            "ulid generator encountered repeated collision",
        ))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CustomExprConfig {
    expr: String,
    #[serde(default)]
    use_sequence: bool,
    #[serde(default = "default_start")]
    start: u64,
    #[serde(default)]
    counter: Option<String>,
}

/// Expression-driven custom scheme (`"custom"`), backed by the Space's [`ExprEvaluator`].
pub struct CustomExprScheme {
    evaluator: Option<Arc<dyn ExprEvaluator>>,
}

impl CustomExprScheme {
    pub fn new(evaluator: Option<Arc<dyn ExprEvaluator>>) -> Self {
        Self { evaluator }
    }
}

#[async_trait]
impl IdScheme for CustomExprScheme {
    fn name(&self) -> &str {
        "custom"
    }

    fn validate_config(&self, config: &Value) -> Result<(), ApiError> {
        let cfg: CustomExprConfig =
            serde_json::from_value(config.clone()).map_err(|e| violation(e.to_string()))?;
        if cfg.expr.trim().is_empty() {
            return Err(violation("custom scheme requires a non-empty 'expr'"));
        }
        if let Some(ref c) = cfg.counter {
            validate_segment("custom.counter", c, false)?;
        }
        let eval = self.evaluator.as_ref().ok_or_else(|| {
            violation("custom ID scheme requires an ExprEvaluator wired into IdsPlugin")
        })?;
        eval.validate_expr(&cfg.expr)
    }

    async fn generate(
        &self,
        prefix: &str,
        separator: &str,
        config: &Value,
        ctx: &mut NodeIdAllocationCtx<'_>,
    ) -> Result<NodeId, ApiError> {
        let cfg: CustomExprConfig =
            serde_json::from_value(config.clone()).map_err(|e| violation(e.to_string()))?;
        let eval = self.evaluator.as_ref().ok_or_else(|| {
            violation("custom ID scheme requires an ExprEvaluator wired into IdsPlugin")
        })?;
        let seq_val = if cfg.use_sequence || cfg.expr.contains("seq") {
            let bucket = cfg.counter.as_deref().unwrap_or(ctx.node_type.as_str());
            Some(next_sequence(ctx, bucket, cfg.start).await?)
        } else {
            None
        };
        let mut vars = BTreeMap::new();
        vars.insert("prefix".into(), json!(prefix));
        vars.insert("separator".into(), json!(separator));
        vars.insert("node_type".into(), json!(ctx.node_type.as_str()));
        vars.insert("fields".into(), Value::Object(ctx.fields.clone()));
        vars.insert("ulid".into(), json!(Ulid::new().to_string()));
        vars.insert("hex8".into(), json!(random_hex_string(8)?));
        if let Some(seq) = seq_val {
            vars.insert("seq".into(), json!(seq));
        }
        let eval_ctx = ExprEvalCtx {
            space_id: ctx.space_id,
            actor: ctx.actor,
            now_ms: ctx.now_ms,
            ontology: Some(ctx.ontology),
            reader: ctx.reader,
            vars,
        };
        let value = eval.eval_value(&cfg.expr, &eval_ctx).await?;
        let raw = value.as_str().ok_or_else(|| {
            violation(format!(
                "custom ID expression '{}' must return a string, got {value}",
                cfg.expr
            ))
        })?;
        NodeId::parse(raw)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TypeIdConfig {
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub space_prefix: Option<String>,
    #[serde(default)]
    pub separator: Option<String>,
    #[serde(default)]
    pub scheme: Option<String>,
    #[serde(default)]
    pub config: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdsConfig {
    #[serde(default)]
    pub space_prefix: String,
    #[serde(default = "default_separator")]
    pub separator: String,
    #[serde(default)]
    pub default_scheme: Option<String>,
    #[serde(default)]
    pub default_config: Value,
    #[serde(default)]
    pub include_system_types: bool,
    #[serde(default)]
    pub types: BTreeMap<String, TypeIdConfig>,
}

fn default_separator() -> String {
    "-".to_string()
}

fn parse_config(doc: &OntologyDocument) -> Result<Option<IdsConfig>, ApiError> {
    let Some(raw) = doc.plugins.get(&PluginId::from(PLUGIN_ID)) else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let cfg: IdsConfig = serde_json::from_value(raw.clone())
        .map_err(|e| violation(format!("invalid std.ids plugin config: {e}")))?;
    Ok(Some(cfg))
}

/// Standard GraphPlugin (`std.ids`) supporting per-space & per-node-type prefixes
/// and pluggable [`IdScheme`] generators.
pub struct IdsPlugin {
    schemes: HashMap<String, Arc<dyn IdScheme>>,
}

impl IdsPlugin {
    pub fn new(evaluator: Option<Arc<dyn ExprEvaluator>>) -> Self {
        let mut plugin = Self {
            schemes: HashMap::new(),
        };
        plugin.register_scheme(Arc::new(AutoIncrementScheme));
        plugin.register_scheme(Arc::new(RandomHexScheme));
        plugin.register_scheme(Arc::new(UlidScheme));
        plugin.register_scheme(Arc::new(CustomExprScheme::new(evaluator)));
        plugin
    }

    pub fn register_scheme(&mut self, scheme: Arc<dyn IdScheme>) {
        self.schemes.insert(scheme.name().to_string(), scheme);
    }

    pub fn with_scheme(mut self, scheme: Arc<dyn IdScheme>) -> Self {
        self.register_scheme(scheme);
        self
    }

    fn resolve_scheme(&self, name: &str) -> Result<&Arc<dyn IdScheme>, ApiError> {
        self.schemes.get(name).ok_or_else(|| {
            violation(format!(
                "unknown std.ids scheme '{name}' (registered: {})",
                {
                    let mut names: Vec<&str> = self.schemes.keys().map(String::as_str).collect();
                    names.sort_unstable();
                    names.join(", ")
                }
            ))
        })
    }
}

#[async_trait]
impl GraphPlugin for IdsPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: PluginId::from(PLUGIN_ID),
            traits: Vec::new(),
            default_node_types: BTreeMap::new(),
            default_edge_types: BTreeMap::new(),
            commands: Vec::new(),
        }
    }

    fn validate_ontology(&self, ctx: &OntologyCompileView<'_>) -> Result<(), ApiError> {
        let Some(cfg) = parse_config(ctx.ontology)? else {
            return Ok(());
        };
        validate_segment("std.ids.space_prefix", &cfg.space_prefix, true)?;
        validate_segment("std.ids.separator", &cfg.separator, true)?;
        if let Some(ref scheme_name) = cfg.default_scheme {
            let scheme = self.resolve_scheme(scheme_name)?;
            scheme.validate_config(&cfg.default_config)?;
        }
        for (ty, tcfg) in &cfg.types {
            if let Some(ref p) = tcfg.prefix {
                validate_segment(&format!("std.ids.types.{ty}.prefix"), p, true)?;
            }
            if let Some(ref sp) = tcfg.space_prefix {
                validate_segment(&format!("std.ids.types.{ty}.space_prefix"), sp, true)?;
            }
            if let Some(ref sep) = tcfg.separator {
                validate_segment(&format!("std.ids.types.{ty}.separator"), sep, true)?;
            }
            let scheme_name = tcfg
                .scheme
                .as_deref()
                .or(cfg.default_scheme.as_deref())
                .ok_or_else(|| {
                    violation(format!(
                        "std.ids.types.{ty} must set 'scheme' or configure 'default_scheme'"
                    ))
                })?;
            let scheme = self.resolve_scheme(scheme_name)?;
            let effective_cfg = if tcfg.config.is_null() {
                &cfg.default_config
            } else {
                &tcfg.config
            };
            scheme.validate_config(effective_cfg)?;
        }
        Ok(())
    }

    async fn allocate_node_id(
        &self,
        ctx: &mut NodeIdAllocationCtx<'_>,
    ) -> Result<Option<NodeId>, ApiError> {
        let Some(cfg) = parse_config(ctx.ontology)? else {
            return Ok(None);
        };
        let ty = ctx.node_type.as_str();
        if let Some(tcfg) = cfg.types.get(ty) {
            let scheme_name = tcfg
                .scheme
                .as_deref()
                .or(cfg.default_scheme.as_deref())
                .ok_or_else(|| violation(format!("std.ids.types.{ty} missing scheme")))?;
            let scheme = self.resolve_scheme(scheme_name)?;
            let space_prefix = tcfg
                .space_prefix
                .as_deref()
                .unwrap_or(cfg.space_prefix.as_str());
            let type_prefix = tcfg.prefix.as_deref().unwrap_or(ty);
            let sep = tcfg.separator.as_deref().unwrap_or(cfg.separator.as_str());
            let full_prefix = join_prefix(space_prefix, type_prefix, sep);
            let effective_cfg = if tcfg.config.is_null() {
                &cfg.default_config
            } else {
                &tcfg.config
            };
            let id = scheme
                .generate(&full_prefix, sep, effective_cfg, ctx)
                .await?;
            return Ok(Some(id));
        }

        if let Some(ref scheme_name) = cfg.default_scheme {
            if ty.starts_with('_') && !cfg.include_system_types {
                return Ok(None);
            }
            let scheme = self.resolve_scheme(scheme_name)?;
            let full_prefix = join_prefix(&cfg.space_prefix, ty, &cfg.separator);
            let id = scheme
                .generate(&full_prefix, &cfg.separator, &cfg.default_config, ctx)
                .await?;
            return Ok(Some(id));
        }

        Ok(None)
    }
}
