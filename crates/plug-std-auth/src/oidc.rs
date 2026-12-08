use async_trait::async_trait;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use plug_model::{ActorId, ApiError, ErrorCode};
use plug_plugin_api::*;
use serde_json::{Map, Value};
use std::sync::Arc;

/// One trusted issuer, audience, key and pinned algorithm per verifier.
pub struct OidcJwtAuthPlugin {
    key: DecodingKey,
    validation: Validation,
    clock: Arc<dyn Clock>,
}

impl OidcJwtAuthPlugin {
    pub fn new(
        issuer: &str,
        audience: &str,
        algorithm: Algorithm,
        key: DecodingKey,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ApiError> {
        if issuer.is_empty()
            || issuer.contains('|')
            || audience.is_empty()
            || !matches!(
                algorithm,
                Algorithm::HS256 | Algorithm::RS256 | Algorithm::EdDSA
            )
        {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "unsupported OIDC verifier configuration",
            ));
        }
        let mut validation = Validation::new(algorithm);
        validation.set_issuer(&[issuer]);
        validation.set_audience(&[audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        // NumericDate validation uses the host clock below.
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.leeway = 0;
        Ok(Self {
            key,
            validation,
            clock,
        })
    }

    fn verify(&self, token: &str) -> Result<ActorContext, ApiError> {
        let claims = decode::<Map<String, Value>>(token, &self.key, &self.validation)
            .map_err(|_| super::invalid())?
            .claims;
        let exp = claims
            .get("exp")
            .and_then(Value::as_i64)
            .and_then(|t| t.checked_mul(1000))
            .ok_or_else(super::invalid)?;
        let now = self.clock.now_ms();
        if exp <= now {
            return Err(super::invalid());
        }
        if let Some(nbf) = claims.get("nbf")
            && nbf
                .as_i64()
                .and_then(|t| t.checked_mul(1000))
                .is_none_or(|t| t > now)
        {
            return Err(super::invalid());
        }
        let iss = claims
            .get("iss")
            .and_then(Value::as_str)
            .ok_or_else(super::invalid)?;
        let sub = claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(super::invalid)?;
        Ok(ActorContext {
            id: ActorId::new(format!("oidc:{iss}|{sub}")).map_err(|_| super::invalid())?,
            authentication_plugin: self.id().into(),
            claims,
            caveats: TokenCaveats {
                expires_at_ms: Some(exp),
                ..Default::default()
            },
        })
    }
}

#[async_trait]
impl AuthenticationPlugin for OidcJwtAuthPlugin {
    fn id(&self) -> &str {
        "builtin.oidc"
    }
    async fn authenticate(
        &self,
        req: &AuthenticationRequest,
    ) -> Result<AuthenticationOutcome, ApiError> {
        let Some(token) = super::bearer(req).filter(|t| t.split('.').count() == 3) else {
            return Ok(AuthenticationOutcome::Abstain);
        };
        Ok(match self.verify(token) {
            Ok(actor) => AuthenticationOutcome::Authenticated(actor),
            Err(err) => AuthenticationOutcome::Rejected(err),
        })
    }
}
