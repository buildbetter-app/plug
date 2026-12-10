use super::*;
use plug_model::{OntologyDocument, TypeKey};
use plug_plugin_api::ExprEvalCtx;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Mode {
    MustBeSatisfied,
    NoneUnanswered,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Requirement {
    id: String,
    policy_key: String,
    node_types: BTreeSet<TypeKey>,
    mode: Mode,
    applies_when: Option<String>,
    enforced_when: String,
    #[serde(default = "guard_by_default")]
    reclassify_requires_eligible: bool,
}
fn guard_by_default() -> bool {
    true
}

fn requirements(doc: &OntologyDocument) -> Result<Vec<Requirement>, ApiError> {
    doc.plugins
        .get(&PLUGIN_ID.into())
        .and_then(|config| config.get("requirements"))
        .map(Vec::deserialize)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(|e| invariant(format!("invalid obligation requirements: {e}")))
}

fn evaluator(e: Option<&dyn ExprEvaluator>) -> Result<&dyn ExprEvaluator, ApiError> {
    e.ok_or_else(|| invariant("obligation requirements need an expression evaluator"))
}

pub(super) fn validate(
    doc: &OntologyDocument,
    eval: Option<&dyn ExprEvaluator>,
) -> Result<(), ApiError> {
    let mut ids = BTreeSet::new();
    for r in requirements(doc)? {
        if !installed(doc) {
            return Err(invariant("requirements need the obligation record binding"));
        }
        if r.id.trim().is_empty() || !ids.insert(r.id) {
            return Err(invariant("requirement ids must be nonempty and unique"));
        }
        if r.node_types.is_empty()
            || !r
                .node_types
                .iter()
                .all(|ty| doc.node_types.contains_key(ty))
        {
            return Err(invariant("requirement node_types must name declared types"));
        }
        policy(doc, &r.policy_key)?;
        let eval = evaluator(eval)?;
        for expr in r.applies_when.iter().chain([&r.enforced_when]) {
            eval.validate_expr(expr)?;
        }
    }
    Ok(())
}

fn bindings<'a>(ctx: &'a ValidationPhaseCtx<'_>, node: &Node) -> ExprEvalCtx<'a> {
    ExprEvalCtx {
        reader: ctx.reader,
        ontology: Some(ctx.ontology),
        space_id: ctx.space_id,
        actor: ctx.actor,
        now_ms: ctx.now_ms,
        vars: BTreeMap::from([(
            "node".into(),
            json!({"id":node.id,"type":node.node_type,"fields":node.fields,"rev":node.rev,"created_by":node.created_by}),
        )]),
    }
}

async fn applies(
    r: &Requirement,
    eval: &dyn ExprEvaluator,
    ctx: &ExprEvalCtx<'_>,
) -> Result<bool, ApiError> {
    match &r.applies_when {
        Some(expr) => eval.eval_bool(expr, ctx).await,
        None => Ok(true),
    }
}

async fn authorize_correction(
    ctx: &ValidationPhaseCtx<'_>,
    target: NodeId,
    key: &str,
) -> Result<(), ApiError> {
    if ctx.actor.authentication_plugin == "kernel.system"
        && ctx.actor.claims.get("admin") == Some(&Value::Bool(true))
    {
        return Ok(());
    }
    if !presence(ctx.actor)
        && ctx.actor.claims.get("human_presence_capable") != Some(&Value::Bool(true))
    {
        return Err(ApiError::new(
            ErrorCode::Forbidden,
            "reclassifying an unresolved obligation requires an eligible human",
        ));
    }
    let p = policy(ctx.ontology, key)?;
    policy::eligible_identity(ctx.reader, ctx.ontology, ctx.actor, &p, target).await?;
    Ok(())
}

pub(super) async fn check(
    ctx: &ValidationPhaseCtx<'_>,
    eval: Option<&dyn ExprEvaluator>,
) -> Result<(), ApiError> {
    for r in requirements(ctx.ontology)? {
        let eval = evaluator(eval)?;
        for diff in ctx
            .node_diffs
            .iter()
            .filter(|d| r.node_types.contains(&d.node_type))
        {
            let (Some(before), Some(after)) = (&diff.before, &diff.after) else {
                continue;
            };
            let before = bindings(ctx, before);
            let after = bindings(ctx, after);
            let was_applicable = applies(&r, eval, &before).await?;
            if !applies(&r, eval, &after).await? {
                if was_applicable
                    && r.reclassify_requires_eligible
                    && !obligation_satisfied(ctx.reader, diff.node_id, &r.policy_key).await?
                {
                    authorize_correction(ctx, diff.node_id, &r.policy_key).await?;
                }
                continue;
            }
            if !eval.eval_bool(&r.enforced_when, &after).await?
                || (was_applicable && eval.eval_bool(&r.enforced_when, &before).await?)
            {
                continue;
            }
            if !gate_met(ctx.reader, diff.node_id, &r.policy_key, r.mode).await? {
                return Err(ApiError::new(
                    ErrorCode::PreconditionFailed,
                    format!("obligation requirement '{}' is unmet", r.id),
                ));
            }
        }
    }
    Ok(())
}
