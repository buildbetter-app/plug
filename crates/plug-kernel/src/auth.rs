use std::sync::Arc;

use async_trait::async_trait;
use plug_model::{ApiError, Edge, ErrorCode, Node, NodeId, SpaceId};
use plug_plugin_api::{
    ActorContext, AuthenticationOutcome, AuthenticationPlugin, AuthenticationRequest,
    AuthorizationAction, AuthorizationDecision, AuthorizationPlugin, AuthorizationRequest,
    AuthorizationResource, StorageReader,
};

/// Simple AuthorizationPlugin that allows every request (for embedded / test usage).
pub struct AllowAllAuthorization;

#[async_trait]
impl AuthorizationPlugin for AllowAllAuthorization {
    fn id(&self) -> &str {
        "builtin.allow_all"
    }

    async fn authorize(
        &self,
        _req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        Ok(AuthorizationDecision::Allow)
    }
}

/// Simple AuthenticationPlugin that authenticates requests with a fixed ActorContext.
pub struct StaticAuthentication {
    pub actor: ActorContext,
}

#[async_trait]
impl AuthenticationPlugin for StaticAuthentication {
    fn id(&self) -> &str {
        "builtin.static"
    }

    async fn authenticate(
        &self,
        _req: &AuthenticationRequest,
    ) -> Result<AuthenticationOutcome, ApiError> {
        Ok(AuthenticationOutcome::Authenticated(self.actor.clone()))
    }
}

pub async fn run_authentication_chain(
    plugins: &[Arc<dyn AuthenticationPlugin>],
    req: &AuthenticationRequest,
    now_ms: i64,
) -> Result<ActorContext, ApiError> {
    for plugin in plugins {
        match plugin.authenticate(req).await? {
            AuthenticationOutcome::Abstain => continue,
            AuthenticationOutcome::Rejected(err) => return Err(err),
            AuthenticationOutcome::Authenticated(actor) => {
                enforce_actor_caveats(&actor, &req.space_id, now_ms)?;
                return Ok(actor);
            }
        }
    }
    Err(ApiError::new(
        ErrorCode::Unauthenticated,
        "no AuthenticationPlugin accepted the supplied credentials",
    ))
}

pub fn enforce_actor_caveats(
    actor: &ActorContext,
    space_id: &SpaceId,
    now_ms: i64,
) -> Result<(), ApiError> {
    if let Some(exp) = actor.caveats.expires_at_ms
        && exp <= now_ms
    {
        return Err(ApiError::new(
            ErrorCode::TokenExpired,
            "authentication credential has expired",
        ));
    }
    if let Some(spaces) = &actor.caveats.allowed_spaces
        && !spaces.contains(space_id)
    {
        return Err(ApiError::new(
            ErrorCode::Forbidden,
            format!("credential is not permitted to access space '{space_id}'"),
        ));
    }
    Ok(())
}

pub async fn run_authorization_chain(
    plugins: &[Arc<dyn AuthorizationPlugin>],
    space_id: &SpaceId,
    actor: &ActorContext,
    action: AuthorizationAction,
    resource: AuthorizationResource<'_>,
    reader: &dyn StorageReader,
    now_ms: i64,
    in_process_only: bool,
) -> Result<(), ApiError> {
    let req = AuthorizationRequest {
        space_id,
        actor,
        action,
        resource,
        reader,
    };

    let phase = if in_process_only {
        AuthorizationPhase::InProcess
    } else {
        AuthorizationPhase::All
    };
    authorize_phase(plugins, &req, now_ms, phase).await
}

pub(crate) enum AuthorizationPhase {
    All,
    ExternalPrecheck,
    InProcess,
}

pub(crate) async fn authorize_phase(
    plugins: &[Arc<dyn AuthorizationPlugin>],
    req: &AuthorizationRequest<'_>,
    now_ms: i64,
    phase: AuthorizationPhase,
) -> Result<(), ApiError> {
    enforce_actor_caveats(req.actor, req.space_id, now_ms)?;

    if let Some(allowed_actions) = &req.actor.caveats.allowed_actions {
        let name = req.action.action_name();
        if !allowed_actions.iter().any(|a| a.as_str() == name) {
            return Err(ApiError::new(
                ErrorCode::Forbidden,
                format!("token caveats forbid action '{name}'"),
            ));
        }
    }

    if let Some(allowed_targets) = &req.actor.caveats.allowed_targets {
        let target_id: Option<NodeId> = match &req.resource {
            AuthorizationResource::Node(n) => Some(n.id),
            AuthorizationResource::NodeMutation { before, after } => {
                after.or(*before).map(|n| n.id)
            }
            AuthorizationResource::Edge(e) => Some(e.from),
            _ => None,
        };
        if let Some(id) = target_id
            && !allowed_targets.contains(&id)
        {
            return Err(ApiError::new(
                ErrorCode::Forbidden,
                format!("token caveats forbid access to target node {id}"),
            ));
        }
    }

    let mut any_allow = false;
    let mut has_in_process = false;

    for plugin in plugins {
        let in_process = plugin.is_in_process_safe();
        has_in_process |= in_process;
        let selected = match phase {
            AuthorizationPhase::All => true,
            AuthorizationPhase::ExternalPrecheck => !in_process,
            AuthorizationPhase::InProcess => in_process,
        };
        if !selected {
            continue;
        }
        match plugin.authorize(req).await? {
            AuthorizationDecision::Deny { reason, policy_id } => {
                let mut err = ApiError::new(ErrorCode::Forbidden, reason);
                if let Some(pid) = policy_id {
                    err = err.with_details(serde_json::json!({ "policy_id": pid }));
                }
                return Err(err);
            }
            AuthorizationDecision::Allow => {
                any_allow = true;
            }
            AuthorizationDecision::Abstain => {}
        }
    }

    // A mixed chain defers the positive grant to the in-process resource check.
    // An external-only chain must have granted the op during its precheck.
    let grant_in_other_phase = match phase {
        AuthorizationPhase::All => false,
        AuthorizationPhase::ExternalPrecheck => has_in_process,
        AuthorizationPhase::InProcess => !has_in_process && !plugins.is_empty(),
    };
    if any_allow || grant_in_other_phase {
        Ok(())
    } else {
        Err(ApiError::new(
            ErrorCode::Forbidden,
            "default-deny: no AuthorizationPlugin permitted this operation",
        ))
    }
}

pub async fn filter_authorized_read_nodes(
    plugins: &[Arc<dyn AuthorizationPlugin>],
    space_id: &SpaceId,
    actor: &ActorContext,
    nodes: &[Node],
    reader: &dyn StorageReader,
    now_ms: i64,
) -> Result<Vec<bool>, ApiError> {
    if nodes.is_empty() {
        return Ok(Vec::new());
    }
    if enforce_actor_caveats(actor, space_id, now_ms).is_err() {
        return Ok(vec![false; nodes.len()]);
    }
    if let Some(allowed_actions) = &actor.caveats.allowed_actions
        && !allowed_actions
            .iter()
            .any(|a| a.as_str() == AuthorizationAction::ReadNode.action_name())
    {
        return Ok(vec![false; nodes.len()]);
    }
    let mut allowed = vec![false; nodes.len()];
    let mut denied = vec![false; nodes.len()];
    if let Some(allowed_targets) = &actor.caveats.allowed_targets {
        for (i, n) in nodes.iter().enumerate() {
            if !allowed_targets.contains(&n.id) {
                denied[i] = true;
            }
        }
    }
    for plugin in plugins {
        let decisions = plugin
            .authorize_read_nodes_batch(space_id, actor, nodes, reader)
            .await?;
        for (i, dec) in decisions.into_iter().enumerate() {
            match dec {
                AuthorizationDecision::Deny { .. } => denied[i] = true,
                AuthorizationDecision::Allow => allowed[i] = true,
                AuthorizationDecision::Abstain => {}
            }
        }
    }
    Ok(allowed
        .into_iter()
        .zip(denied)
        .map(|(a, d)| a && !d)
        .collect())
}

pub async fn filter_authorized_read_edges(
    plugins: &[Arc<dyn AuthorizationPlugin>],
    space_id: &SpaceId,
    actor: &ActorContext,
    edges: &[Edge],
    reader: &dyn StorageReader,
    now_ms: i64,
) -> Result<Vec<bool>, ApiError> {
    if edges.is_empty() {
        return Ok(Vec::new());
    }
    if enforce_actor_caveats(actor, space_id, now_ms).is_err() {
        return Ok(vec![false; edges.len()]);
    }
    if let Some(allowed_actions) = &actor.caveats.allowed_actions
        && !allowed_actions
            .iter()
            .any(|a| a.as_str() == AuthorizationAction::ReadEdge.action_name())
    {
        return Ok(vec![false; edges.len()]);
    }
    let mut allowed = vec![false; edges.len()];
    let mut denied = vec![false; edges.len()];
    if let Some(allowed_targets) = &actor.caveats.allowed_targets {
        for (i, e) in edges.iter().enumerate() {
            if !allowed_targets.contains(&e.from) {
                denied[i] = true;
            }
        }
    }
    for plugin in plugins {
        let decisions = plugin
            .authorize_read_edges_batch(space_id, actor, edges, reader)
            .await?;
        for (i, dec) in decisions.into_iter().enumerate() {
            match dec {
                AuthorizationDecision::Deny { .. } => denied[i] = true,
                AuthorizationDecision::Allow => allowed[i] = true,
                AuthorizationDecision::Abstain => {}
            }
        }
    }
    Ok(allowed
        .into_iter()
        .zip(denied)
        .map(|(a, d)| a && !d)
        .collect())
}
