use super::*;
use async_trait::async_trait;
use plug_kernel::Kernel;
use plug_model::*;
use plug_plugin_api::*;
use ring::{digest, hmac, signature};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};

pub const PRESENCE_HEADER: &str = "x-plug-webauthn";
pub const PRESENCE_ID: &str = "builtin.webauthn_presence";
const STATE: &str = "std.authentication.webauthn_presence";
const MAX_TTL_MS: i64 = 300_000;

/// Trusted registration data. ES256 keys are uncompressed SEC1 points and
/// Ed25519 keys are raw 32-byte public keys. Credential IDs are base64url.
#[derive(Clone)]
pub enum PasskeyPublicKey {
    Ed25519(Vec<u8>),
    Es256(Vec<u8>),
}
pub struct RegisteredPasskey {
    pub actor_id: ActorId,
    pub public_key: PasskeyPublicKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresenceChallenge {
    pub space_id: SpaceId,
    pub incarnation: Incarnation,
    pub credential_id: String,
    pub target_digest: Digest,
    pub nonce: String,
    pub expires_at_ms: i64,
}

impl PresenceChallenge {
    /// Supply these bytes to navigator.credentials.get as publicKey.challenge.
    pub fn bytes(&self) -> Result<Vec<u8>, ApiError> {
        encoded(self)
    }
}

/// All three response buffers are base64url without padding. The exact
/// clientDataJSON bytes enter the signature check.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresenceAssertion {
    pub challenge: PresenceChallenge,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    ceremony: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: bool,
    top_origin: Option<String>,
}

#[derive(Serialize, Deserialize)]
enum NonceState {
    Pending(PresenceChallenge),
    Verified {
        challenge: PresenceChallenge,
        actor_id: ActorId,
        ontology_rev: u64,
    },
}

// The command is callable through the graph API, so only the issuer may
// choose the nonce and expiry. Pending challenges survive service restarts.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuedChallenge {
    challenge: PresenceChallenge,
    tag: String,
}

pub struct WebAuthnPresenceService {
    // The host can wire both plugin chains with Arc::new_cyclic around Kernel.
    kernel: Weak<Kernel>,
    store: Arc<dyn StorageDriver>,
    clock: Arc<dyn Clock>,
    issuance_key: hmac::Key,
    rp_id: String,
    origin: String,
    credentials: BTreeMap<(SpaceId, String), RegisteredPasskey>,
}

impl WebAuthnPresenceService {
    pub fn new(
        kernel: Weak<Kernel>,
        store: Arc<dyn StorageDriver>,
        clock: Arc<dyn Clock>,
        rp_id: String,
        origin: String,
        credentials: BTreeMap<(SpaceId, String), RegisteredPasskey>,
    ) -> Result<Self, ApiError> {
        let uri: http::Uri = origin
            .parse()
            .map_err(|_| ApiError::new(ErrorCode::InvalidRequest, "invalid WebAuthn origin"))?;
        let host = uri.host().unwrap_or_default();
        if rp_id.is_empty()
            || !(host == rp_id || host.ends_with(&format!(".{rp_id}")))
            || !(uri.scheme_str() == Some("https")
                || (uri.scheme_str() == Some("http") && host == "localhost"))
            || uri.path() != "/"
            || uri.query().is_some()
            || origin.contains('@')
            || origin.ends_with('/')
        {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "invalid WebAuthn origin or RP ID",
            ));
        }
        Ok(Self {
            issuance_key: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()).map_err(
                |_| ApiError::new(ErrorCode::InternalError, "OS random source unavailable"),
            )?,
            kernel,
            store,
            clock,
            rp_id,
            origin,
            credentials,
        })
    }

    fn kernel(&self) -> Result<Arc<Kernel>, ApiError> {
        self.kernel.upgrade().ok_or_else(|| {
            ApiError::new(
                ErrorCode::AuthenticationUnavailable,
                "presence sequencer unavailable",
            )
        })
    }

    fn key(&self, challenge: &PresenceChallenge) -> Result<&RegisteredPasskey, ApiError> {
        self.credentials
            .get(&(challenge.space_id.clone(), challenge.credential_id.clone()))
            .ok_or_else(invalid)
    }

    pub async fn issue(
        &self,
        actor: &ActorContext,
        space: &SpaceId,
        credential_id: &str,
        target_digest: Digest,
        ttl_ms: i64,
    ) -> Result<PresenceChallenge, ApiError> {
        if !(1..=MAX_TTL_MS).contains(&ttl_ms) {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "presence TTL must be 1..=300000 ms",
            ));
        }
        let meta = self.store.snapshot(space).await?.space_meta().await?;
        let challenge = PresenceChallenge {
            space_id: space.clone(),
            incarnation: meta.incarnation,
            credential_id: credential_id.to_owned(),
            target_digest,
            nonce: random_string::<32>()?,
            expires_at_ms: self
                .clock
                .now_ms()
                .checked_add(ttl_ms)
                .ok_or_else(invalid)?,
        };
        self.key(&challenge)?;
        let tag = hmac::sign(&self.issuance_key, &challenge.bytes()?);
        let issued = IssuedChallenge {
            challenge: challenge.clone(),
            tag: URL_SAFE_NO_PAD.encode(tag.as_ref()),
        };
        self.kernel()?
            .invoke_plugin_command(
                actor,
                space,
                PluginCommand {
                    plugin_id: STATE.into(),
                    name: "issue".into(),
                    params: json!(issued),
                },
                None,
                false,
            )
            .await?;
        Ok(challenge)
    }

    fn verify_signature(&self, a: &PresenceAssertion) -> Result<ActorContext, ApiError> {
        let key = self.key(&a.challenge)?;
        let decode = |s: &str| URL_SAFE_NO_PAD.decode(s).map_err(|_| invalid());
        let client_bytes = decode(&a.client_data_json)?;
        let client: ClientData = serde_json::from_slice(&client_bytes).map_err(|_| invalid())?;
        if client.ceremony != "webauthn.get"
            || client.origin != self.origin
            || client.cross_origin
            || client.top_origin.is_some()
            || client.challenge != URL_SAFE_NO_PAD.encode(a.challenge.bytes()?)
        {
            return Err(invalid());
        }
        let mut signed = decode(&a.authenticator_data)?;
        // authenticatorData = rpIdHash || flags || signCount [|| extensions].
        if signed.len() < 37
            || signed[..32] != *digest::digest(&digest::SHA256, self.rp_id.as_bytes()).as_ref()
            || signed[32] & 1 == 0
        {
            return Err(invalid());
        }
        signed.extend_from_slice(digest::digest(&digest::SHA256, &client_bytes).as_ref());
        let public_key = match &key.public_key {
            PasskeyPublicKey::Ed25519(pk) => {
                signature::UnparsedPublicKey::new(&signature::ED25519, pk)
            }
            PasskeyPublicKey::Es256(pk) => {
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, pk)
            }
        };
        public_key
            .verify(&signed, &decode(&a.signature)?)
            .map_err(|_| invalid())?;
        Ok(ActorContext {
            id: key.actor_id.clone(),
            authentication_plugin: PRESENCE_ID.into(),
            claims: serde_json::Map::from_iter([(
                "presence_nonce".into(),
                json!(a.challenge.nonce),
            )]),
            caveats: TokenCaveats {
                allowed_spaces: Some(vec![a.challenge.space_id.clone()]),
                expires_at_ms: Some(a.challenge.expires_at_ms),
                ..Default::default()
            },
        })
    }

    /// Verify the assertion, then replace the pending challenge with a private
    /// receipt in the Space's Commit Sequencer before returning the actor.
    pub async fn verify(
        &self,
        space: &SpaceId,
        assertion: &PresenceAssertion,
    ) -> Result<ActorContext, ApiError> {
        if &assertion.challenge.space_id != space
            || self.clock.now_ms() >= assertion.challenge.expires_at_ms
        {
            return Err(invalid());
        }
        let actor = self.verify_signature(assertion)?;
        self.kernel()?
            .invoke_plugin_command(
                &actor,
                space,
                PluginCommand {
                    plugin_id: STATE.into(),
                    name: "consume".into(),
                    params: json!(assertion),
                },
                None,
                false,
            )
            .await?;
        Ok(actor)
    }
}

#[async_trait]
impl AuthenticationPlugin for WebAuthnPresenceService {
    fn id(&self) -> &str {
        PRESENCE_ID
    }
    async fn authenticate(
        &self,
        req: &AuthenticationRequest,
    ) -> Result<AuthenticationOutcome, ApiError> {
        let mut headers = req
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(PRESENCE_HEADER));
        let Some((_, raw)) = headers.next() else {
            return Ok(AuthenticationOutcome::Abstain);
        };
        if headers.next().is_some() || raw.len() > 65536 {
            return Ok(AuthenticationOutcome::Rejected(invalid()));
        }
        let Ok(assertion) = serde_json::from_str(raw) else {
            return Ok(AuthenticationOutcome::Rejected(invalid()));
        };
        Ok(match self.verify(&req.space_id, &assertion).await {
            Ok(a) => AuthenticationOutcome::Authenticated(a),
            Err(e) => AuthenticationOutcome::Rejected(e),
        })
    }
}

#[async_trait]
impl GraphPlugin for WebAuthnPresenceService {
    fn manifest(&self) -> GraphPluginManifest {
        command_manifest(
            STATE,
            &[
                (
                    "issue",
                    "Record a service-issued single-use passkey challenge",
                    json!({"type":"object","required":["challenge","tag"],"properties":{"challenge":{"type":"object"},"tag":{"type":"string"}},"additionalProperties":false}),
                ),
                (
                    "consume",
                    "Verify and consume a passkey assertion",
                    json!({"type":"object","required":["challenge","client_data_json","authenticator_data","signature"]}),
                ),
            ],
        )
    }

    async fn handle_command(
        &self,
        _: &SpaceId,
        _: &ActorContext,
        cmd: &PluginCommand,
        reader: &dyn StorageReader,
        _: i64,
    ) -> Result<PluginCommandPlan, ApiError> {
        let state = match cmd.name.as_str() {
            "issue" => {
                let issued: IssuedChallenge = params(&cmd.params)?;
                let tag = URL_SAFE_NO_PAD.decode(issued.tag).map_err(|_| invalid())?;
                hmac::verify(&self.issuance_key, &issued.challenge.bytes()?, &tag)
                    .map_err(|_| invalid())?;
                NonceState::Pending(issued.challenge)
            }
            "consume" => {
                let assertion: PresenceAssertion = params(&cmd.params)?;
                let actor = self.verify_signature(&assertion)?;
                NonceState::Verified {
                    challenge: assertion.challenge,
                    actor_id: actor.id,
                    ontology_rev: reader.space_meta().await?.ontology_rev,
                }
            }
            _ => {
                return Err(ApiError::new(
                    ErrorCode::InvalidRequest,
                    "unknown presence command",
                ));
            }
        };
        let challenge = match &state {
            NonceState::Pending(c) | NonceState::Verified { challenge: c, .. } => c,
        };
        Ok(PluginCommandPlan {
            plugin_state_ops: vec![PluginStateOp::Set {
                plugin_id: STATE.into(),
                key: challenge.nonce.as_bytes().to_vec(),
                value: encoded(&state)?,
                expires_at_ms: Some(challenge.expires_at_ms),
            }],
            // Only verified state is lowered to an intent. Under the sequencer
            // lock we compare its predecessor before the single write commits.
            intents: vec![PluginIntent {
                plugin_id: STATE.into(),
                kind: cmd.name.clone(),
                target: None,
                payload: json!(state),
            }],
            ..Default::default()
        })
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        for intent in ctx.intents {
            let state: NonceState = params(&intent.payload)?;
            let meta = ctx.reader.space_meta().await?;
            let (challenge, consuming) = match state {
                NonceState::Pending(c) => (c, false),
                NonceState::Verified {
                    challenge,
                    ontology_rev,
                    ..
                } if ontology_rev == meta.ontology_rev => (challenge, true),
                _ => return Err(invalid()),
            };
            self.key(&challenge)?;
            if challenge.space_id != *ctx.space_id
                || challenge.incarnation != meta.incarnation
                || challenge.expires_at_ms <= ctx.now_ms
                || challenge.expires_at_ms > ctx.now_ms.saturating_add(MAX_TTL_MS)
                || URL_SAFE_NO_PAD
                    .decode(&challenge.nonce)
                    .map_or(true, |bytes| bytes.len() != 32)
            {
                return Err(invalid());
            }
            let existing = ctx
                .reader
                .get_plugin_state(&STATE.into(), challenge.nonce.as_bytes(), ctx.now_ms)
                .await?;
            if consuming {
                let pending =
                    existing.and_then(|bytes| serde_json::from_slice::<NonceState>(&bytes).ok());
                if !matches!(pending, Some(NonceState::Pending(issued)) if issued == challenge) {
                    return Err(invalid());
                }
            } else if existing.is_some() {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

/// Validate a sequenced receipt against the exact operation and current
/// ontology generation. A successful rail.apply advances that generation.
pub async fn verified_rail_actor(
    reader: &dyn StorageReader,
    space: &SpaceId,
    nonce: &str,
    target: Digest,
    base_rev: u64,
    now: i64,
) -> Result<ActorId, ApiError> {
    let row = reader
        .get_plugin_state(&STATE.into(), nonce.as_bytes(), now)
        .await?
        .ok_or_else(invalid)?;
    let state: NonceState = serde_json::from_slice(&row).map_err(|_| invalid())?;
    let meta = reader.space_meta().await?;
    match state {
        NonceState::Verified {
            challenge: c,
            actor_id,
            ontology_rev,
        } if c.space_id == *space
            && c.incarnation == meta.incarnation
            && c.nonce == nonce
            && c.target_digest == target
            && c.expires_at_ms > now
            && ontology_rev == base_rev =>
        {
            Ok(actor_id)
        }
        _ => Err(invalid()),
    }
}
