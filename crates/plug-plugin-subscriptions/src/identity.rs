//! Background delivery uses durable, still-bound standard API credentials. A
//! transient login (e.g. interactive presence) cannot authorize a future wake.
use super::*;
use plug_kernel::auth::enforce_actor_caveats;
#[derive(Deserialize)]
struct Credential {
    actor_id: ActorId,
    caveats: TokenCaveats,
}
pub struct Identity {
    pub id: NodeId,
    pub credential: String,
    pub actor: ActorContext,
}
pub async fn identities(
    r: &dyn StorageReader,
    doc: &OntologyDocument,
    space: &SpaceId,
    now: i64,
) -> Result<Vec<Identity>, ApiError> {
    let mut result = Vec::new();
    for (prefix, row) in r
        .scan_plugin_state(
            &"std.authentication.api_key".into(),
            b"",
            now,
            i64::MAX as usize,
        )
        .await?
    {
        if prefix.starts_with(b"~") {
            continue;
        }
        let key: Credential =
            serde_json::from_slice(&row).map_err(|_| invalid("invalid credential record"))?;
        let binding = serde_json::to_vec(&("credential", "builtin.api_key", &key.actor_id))
            .expect("string tuple");
        let Some(value) = r
            .get_plugin_state(&"std.principals".into(), &binding, now)
            .await?
        else {
            continue;
        };
        let id: NodeId =
            serde_json::from_slice(&value).map_err(|_| invalid("invalid principal binding"))?;
        let Some(node) = r.get_node(id).await? else {
            continue;
        };
        let credential = Digest::of_bytes(&prefix).to_string();
        let mut actor = ActorContext {
            id: key.actor_id,
            authentication_plugin: "builtin.api_key".into(),
            caveats: key.caveats,
            claims: Default::default(),
        };
        if enforce_actor_caveats(&actor, space, now).is_ok()
            && eligible(r, doc, id, &actor, now).await?
        {
            // active_when, like the principal authentication decorator, runs on
            // the verified credential subject before projecting graph claims.
            let config = principal_config(doc, &node).expect("eligible principal");
            actor.id = ActorId::new(format!("node:{id}"))?;
            actor.claims.insert("principal_node_id".into(), json!(id));
            actor
                .claims
                .insert("principal_type".into(), json!(node.node_type));
            actor.claims.insert(
                "human_presence_capable".into(),
                json!(config["human_presence_capable"].as_bool().unwrap_or(false)),
            );
            actor
                .claims
                .insert("credential_ref".into(), json!(credential));
            result.push(Identity {
                id,
                credential,
                actor,
            });
        }
    }
    Ok(result)
}
fn principal_config<'a>(doc: &'a OntologyDocument, node: &Node) -> Option<&'a Value> {
    doc.node_types
        .get(&node.node_type)?
        .compose
        .iter()
        .find(|t| t.trait_key.as_str() == "std.principal")
        .map(|t| &t.config)
}
pub async fn eligible(
    r: &dyn StorageReader,
    doc: &OntologyDocument,
    id: NodeId,
    actor: &ActorContext,
    now: i64,
) -> Result<bool, ApiError> {
    let Some(node) = r.get_node(id).await? else {
        return Ok(false);
    };
    let Some(config) = principal_config(doc, &node) else {
        return Ok(false);
    };
    if config["authenticatable"] != true {
        return Ok(false);
    }
    let Some(expr) = config.get("active_when") else {
        return Ok(true);
    };
    let ctx = ExprEvalCtx {
        space_id: &node.space_id,
        actor,
        now_ms: now,
        reader: r,
        ontology: Some(doc),
        vars: [("node".into(), json!(node))].into(),
    };
    Ok(CelEvaluator
        .eval_bool(
            expr.as_str()
                .ok_or_else(|| invalid("invalid active_when"))?,
            &ctx,
        )
        .await
        .unwrap_or(false))
}
pub async fn privileged(
    r: &dyn StorageReader,
    a: &ActorContext,
    s: &SpaceId,
    cfg: &Settings,
    target: Option<NodeId>,
    now: i64,
) -> Result<bool, ApiError> {
    if a.claims.get("admin") == Some(&Value::Bool(true))
        && matches!(
            a.authentication_plugin.as_str(),
            "kernel.system" | "plug.net.bootstrap"
        )
    {
        return Ok(true);
    }
    let Some(expr) = (if target.is_some() {
        &cfg.manage_when
    } else {
        &cfg.list_all_when
    }) else {
        return Ok(false);
    };
    Ok(evaluate::eval(
        r,
        a,
        s,
        now,
        expr,
        [("subscriber_id".into(), json!(target))].into(),
    )
    .await
    .ok()
        == Some(Value::Bool(true)))
}
fn intersect<T: Clone + PartialEq>(a: &Option<Vec<T>>, b: &Option<Vec<T>>) -> Option<Vec<T>> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.iter().filter(|x| b.contains(x)).cloned().collect()),
        (a, b) => a.clone().or_else(|| b.clone()),
    }
}
impl Identity {
    pub fn narrowed(&self, sub: Option<&Explicit>) -> Option<ActorContext> {
        let mut a = self.actor.clone();
        if let Some(sub) = sub {
            if sub
                .credential
                .as_ref()
                .is_some_and(|c| c != &self.credential)
            {
                return None;
            }
            if let Some(c) = &sub.ceiling {
                a.caveats.allowed_actions =
                    intersect(&a.caveats.allowed_actions, &c.allowed_actions);
                a.caveats.allowed_targets =
                    intersect(&a.caveats.allowed_targets, &c.allowed_targets);
                a.caveats.allowed_spaces = intersect(&a.caveats.allowed_spaces, &c.allowed_spaces);
                a.caveats.expires_at_ms = a
                    .caveats
                    .expires_at_ms
                    .into_iter()
                    .chain(c.expires_at_ms)
                    .min();
            }
        }
        Some(a)
    }
}
