//! Standard credential verifiers. Register the API-key plugin and presence service
//! as graph plugins as well when using their sequenced management commands.
//! Install/revoke commands use the host's command authorization policy.
//! The presence service issues a browser challenge via `issue` and accepts a
//! serialized `PresenceAssertion` in the `x-plug-webauthn` request header.
mod api_key;
mod loopback;
mod oidc;
mod presence;

pub use api_key::*;
pub use loopback::*;
pub use oidc::*;
pub use presence::*;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use plug_model::{ApiError, ErrorCode, PluginId};
use plug_plugin_api::{AuthenticationRequest, GraphPluginManifest, PluginCommandSpec};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;

fn invalid() -> ApiError {
    ApiError::new(ErrorCode::Unauthenticated, "invalid or expired credential")
}

fn bearer(req: &AuthenticationRequest) -> Option<&str> {
    req.bearer_token
        .as_deref()
        .map(|s| s.strip_prefix("Bearer ").unwrap_or(s))
}

fn random_string<const N: usize>() -> Result<String, ApiError> {
    let mut buf = [0u8; N];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| ApiError::new(ErrorCode::InternalError, "OS random source unavailable"))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

fn command_manifest(id: &str, commands: &[(&str, &str, Value)]) -> GraphPluginManifest {
    GraphPluginManifest {
        skills: Vec::new(),
        plugin_id: PluginId::from(id),
        traits: vec![],
        default_node_types: Default::default(),
        default_edge_types: Default::default(),
        commands: commands
            .iter()
            .map(|(name, description, schema)| PluginCommandSpec {
                name: (*name).into(),
                description: (*description).into(),
                params_schema: schema.clone(),
            })
            .collect(),
    }
}

fn params<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, ApiError> {
    serde_json::from_value(value.clone()).map_err(|_| {
        ApiError::new(
            ErrorCode::InvalidRequest,
            "invalid plugin command parameters",
        )
    })
}

fn encoded<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(value).map_err(|e| ApiError::new(ErrorCode::InternalError, e.to_string()))
}
