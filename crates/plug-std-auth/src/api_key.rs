use async_trait::async_trait;
use plug_kernel::Kernel;
use plug_model::*;
use plug_plugin_api::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use subtle::ConstantTimeEq;

use super::*;

const STATE: &str = "std.authentication.api_key";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRecord {
    prefix: String,
    hash: [u8; 32],
    actor_id: ActorId,
    caveats: TokenCaveats,
}

pub struct ApiKeyAuthPlugin {
    store: Arc<dyn StorageDriver>,
    clock: Arc<dyn Clock>,
}

impl ApiKeyAuthPlugin {
    pub fn new(store: Arc<dyn StorageDriver>, clock: Arc<dyn Clock>) -> Self {
        Self { store, clock }
    }

    /// Only the BLAKE3 digest of the 256-bit random secret enters the command.
    pub async fn mint(
        &self,
        kernel: &Kernel,
        admin: &ActorContext,
        space: &SpaceId,
        actor_id: ActorId,
        caveats: TokenCaveats,
    ) -> Result<String, ApiError> {
        let prefix = random_string::<12>()?;
        let secret = random_string::<32>()?;
        let record = KeyRecord {
            prefix: prefix.clone(),
            hash: *blake3::hash(secret.as_bytes()).as_bytes(),
            actor_id,
            caveats,
        };
        kernel
            .invoke_plugin_command(
                admin,
                space,
                PluginCommand {
                    plugin_id: STATE.into(),
                    name: "install_key".into(),
                    params: json!(record),
                },
                None,
                false,
            )
            .await?;
        Ok(format!("{prefix}.{secret}"))
    }

    pub async fn revoke(
        &self,
        kernel: &Kernel,
        admin: &ActorContext,
        space: &SpaceId,
        prefix: &str,
    ) -> Result<(), ApiError> {
        kernel
            .invoke_plugin_command(
                admin,
                space,
                PluginCommand {
                    plugin_id: STATE.into(),
                    name: "revoke_key".into(),
                    params: json!({"prefix":prefix}),
                },
                None,
                false,
            )
            .await?;
        Ok(())
    }
}

#[async_trait]
impl GraphPlugin for ApiKeyAuthPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        command_manifest(
            STATE,
            &[
                (
                    "install_key",
                    "Install an API key digest and caveats",
                    json!({"type":"object","required":["prefix","hash","actor_id","caveats"],"properties":{"prefix":{"type":"string"},"hash":{"type":"array","minItems":32,"maxItems":32,"items":{"type":"integer","minimum":0,"maximum":255}},"actor_id":{"type":"string"},"caveats":{"type":"object"}},"additionalProperties":false}),
                ),
                (
                    "revoke_key",
                    "Revoke an API key by prefix",
                    json!({"type":"object","required":["prefix"],"properties":{"prefix":{"type":"string"}},"additionalProperties":false}),
                ),
            ],
        )
    }

    async fn handle_command(
        &self,
        _: &SpaceId,
        _: &ActorContext,
        cmd: &PluginCommand,
        _: &dyn StorageReader,
        _: i64,
    ) -> Result<PluginCommandPlan, ApiError> {
        let op = match cmd.name.as_str() {
            "install_key" => {
                let rec: KeyRecord = params(&cmd.params)?;
                ActorId::new(rec.actor_id.as_str())?;
                if rec.prefix.is_empty() || rec.prefix.len() > 128 || rec.prefix.contains('.') {
                    return Err(ApiError::new(
                        ErrorCode::InvalidRequest,
                        "invalid key prefix",
                    ));
                }
                PluginStateOp::Set {
                    plugin_id: STATE.into(),
                    key: rec.prefix.as_bytes().to_vec(),
                    value: encoded(&rec)?,
                    expires_at_ms: rec.caveats.expires_at_ms,
                }
            }
            "revoke_key" => PluginStateOp::Delete {
                plugin_id: STATE.into(),
                key: cmd.params["prefix"]
                    .as_str()
                    .ok_or_else(|| ApiError::new(ErrorCode::InvalidRequest, "expected prefix"))?
                    .as_bytes()
                    .to_vec(),
            },
            _ => {
                return Err(ApiError::new(
                    ErrorCode::InvalidRequest,
                    "unknown API key command",
                ));
            }
        };
        Ok(PluginCommandPlan {
            plugin_state_ops: vec![op],
            ..Default::default()
        })
    }
}

#[async_trait]
impl AuthenticationPlugin for ApiKeyAuthPlugin {
    fn id(&self) -> &str {
        "builtin.api_key"
    }
    async fn authenticate(
        &self,
        req: &AuthenticationRequest,
    ) -> Result<AuthenticationOutcome, ApiError> {
        let Some((prefix, secret)) = bearer(req)
            .and_then(|s| s.split_once('.'))
            .filter(|(_, s)| !s.contains('.'))
        else {
            return Ok(AuthenticationOutcome::Abstain);
        };
        let reader = self.store.snapshot(&req.space_id).await?;
        let now = self.clock.now_ms();
        let row = reader
            .get_plugin_state(&STATE.into(), prefix.as_bytes(), now)
            .await?;
        let record: Option<KeyRecord> = row
            .map(|r| serde_json::from_slice(&r))
            .transpose()
            .map_err(|_| invalid())?;
        let actual = blake3::hash(secret.as_bytes());
        let expected = record.as_ref().map_or([0; 32], |r| r.hash);
        let valid = bool::from(expected.ct_eq(actual.as_bytes()));
        Ok(match record {
            Some(r)
                if valid
                    && r.caveats.expires_at_ms.is_none_or(|e| now < e)
                    && r.caveats
                        .allowed_spaces
                        .as_ref()
                        .is_none_or(|s| s.contains(&req.space_id)) =>
            {
                AuthenticationOutcome::Authenticated(ActorContext {
                    id: r.actor_id,
                    authentication_plugin: self.id().into(),
                    caveats: r.caveats,
                    claims: Default::default(),
                })
            }
            _ => AuthenticationOutcome::Rejected(invalid()),
        })
    }
}
