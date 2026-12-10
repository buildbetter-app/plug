use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, mpsc as std_mpsc};

use async_trait::async_trait;
use cel::common::types::{CelBool, DYN_TYPE, LIST_TYPE};
use cel::{Context, Env, Program, RuntimeOptions, Value};
use plug_model::{ApiError, ErrorCode};
use plug_plugin_api::{ExprEvalCtx, ExprEvaluator, StorageReader};
use serde_json::Value as Json;
use tokio::sync::{Semaphore, mpsc, oneshot};

use crate::helpers::{self, HELPERS};
use crate::violation;

static ENV: LazyLock<Arc<Env>> = LazyLock::new(|| {
    let mut env = Env::stdlib();
    env.set_options(RuntimeOptions::default().with_max_iterations(10_000));
    // The architecture's field-level ACL spelling, alongside CEL's 'field in list'.
    env.add_member_overload(
        "contains",
        "plug_list_contains",
        LIST_TYPE,
        vec![DYN_TYPE],
        |args| {
            let found = args[0]
                .as_container()
                .expect("declared list receiver")
                .contains(args[1].as_ref())?;
            Ok(cel::common::value::CowVal::owned(CelBool::from(found)))
        },
    )
    .expect("unique list overload");
    Arc::new(env)
});

pub(crate) struct Expression {
    pub program: Program,
    uses_reader: bool,
    pub(crate) uses_resource: bool,
    pub(crate) uses_node: bool,
    pub(crate) uses_edge: bool,
}

const RESOURCE_VARS: [&str; 9] = [
    "blob_digest",
    "node",
    "old_node",
    "new_node",
    "before",
    "after",
    "edge",
    "command",
    "changed_fields",
];

// Cache immutable programs only. Space data, actors, clocks and results are per evaluation.
static PROGRAMS: Mutex<VecDeque<(String, Arc<Expression>)>> = Mutex::new(VecDeque::new());

pub(crate) fn compile(source: &str) -> Result<Arc<Expression>, ApiError> {
    {
        let cache = PROGRAMS.lock().expect("program cache lock");
        if let Some((_, expression)) = cache.iter().rev().find(|(key, _)| key == source) {
            return Ok(expression.clone());
        }
    }
    let program = ENV.compile(source).map_err(violation)?;
    let references = program.references();
    let uses_reader = HELPERS.iter().any(|name| references.has_function(name));
    let uses_resource = RESOURCE_VARS
        .iter()
        .any(|name| references.has_variable(name));
    let uses_node = references.has_variable("node");
    let uses_edge = references.has_variable("edge");
    let expression = Arc::new(Expression {
        program,
        uses_reader,
        uses_resource,
        uses_node,
        uses_edge,
    });
    let mut cache = PROGRAMS.lock().expect("program cache lock");
    if cache.len() >= 128 {
        cache.pop_front();
    }
    cache.push_back((source.into(), expression.clone()));
    Ok(expression)
}

// serde_json serializes positive integers as u64, but CEL arithmetic is typed:
// ordinary JSON integers must support arithmetic with ordinary (signed) CEL literals.
pub(crate) fn from_json(value: &Json) -> Value {
    match value {
        Json::Null => Value::Null,
        Json::Bool(v) => (*v).into(),
        Json::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.into()
            } else if let Some(u) = n.as_u64() {
                u.into()
            } else {
                n.as_f64().expect("JSON number").into()
            }
        }
        Json::String(s) => s.clone().into(),
        Json::Array(a) => Value::List(Arc::new(a.iter().map(from_json).collect())),
        Json::Object(o) => o
            .iter()
            .map(|(k, v)| (k.clone(), from_json(v)))
            .collect::<HashMap<_, _>>()
            .into(),
    }
}

// A lossy conversion to null would delete a computed field. Reject values
// without a JSON representation, including ambiguous non-string map keys.
fn to_json(value: &Value) -> Result<Json, ApiError> {
    match value {
        Value::Map(map) => {
            let mut object = serde_json::Map::new();
            for (key, item) in map.map.iter() {
                let cel::objects::Key::String(key) = key else {
                    return Err(violation("JSON object keys must be strings"));
                };
                object.insert(key.to_string(), to_json(item)?);
            }
            Ok(Json::Object(object))
        }
        Value::List(items) => items
            .iter()
            .map(to_json)
            .collect::<Result<Vec<_>, _>>()
            .map(Json::Array),
        Value::Float(f) if !f.is_finite() => Err(violation("non-finite JSON number")),
        Value::Opaque(_) => Err(violation("opaque CEL value cannot be stored as JSON")),
        _ => value.json().map_err(violation),
    }
}

/// Stateless evaluator. Graph callbacks suspend the interpreter on a dedicated
/// thread while the calling async task drives its own borrowed storage reader.
///
/// Graph helpers accept local node IDs as ULID strings. `has_edge(from, kind,
/// to)` checks a local endpoint. `edge_count(id, dir, kind)` counts all edges
/// of the kind in the selected direction (`"in"` or `"out"`). `node_get(id)`
/// returns a node map or null.
///
/// `reachable(start, kind, target, depth)` includes the zero-hop path.
/// `reachable_any(start, kinds, target, depth)` searches a list of outgoing edge kinds.
/// `ancestors(start, kinds, depth)` returns the unique reachable IDs in breadth-first
/// order, excluding the start node. Traversals clamp depth to 16 and visit at most 5,000 IDs.
/// `root_along(start, kind, depth)` follows the unique local parent and errors
/// on a cycle, ambiguity or insufficient depth. Both clamp depth to 16.
/// `open_incoming_edges(id, kind, terminal_states)` counts sources whose
/// `fields.state` is outside the supplied list, including an absent state.
/// `work_lease_held_by(node, actor_id, now_ms)` checks the active lease holder
/// in the supplied snapshot. Authorization policies use `actor.id` and `now_ms`.
/// Counts and traversals error above 5,000 neighbors or visited nodes. The
/// storage interface returns complete adjacency lists before this check.
#[derive(Clone, Copy, Debug, Default)]
pub struct CelEvaluator;

fn execute(
    expr: &Expression,
    bindings: BTreeMap<String, Value>,
    requests: Option<mpsc::Sender<helpers::Request>>,
) -> Result<Json, ApiError> {
    let mut context = Context::with_env(ENV.clone());
    for (key, value) in bindings {
        context.add_variable_from_value(key, value);
    }
    if let Some(requests) = requests {
        helpers::register(&mut context, requests)?;
    }
    to_json(&expr.program.execute(&context).map_err(violation)?)
}

const CEL_WORKER_THREADS: usize = 16;

type WorkerJob = Box<dyn FnOnce() + Send + 'static>;

// Persistent OS thread pool independent of Tokio's worker *and* blocking pools:
// a reader is free to await a timer, another local task, or spawn_blocking even
// on a single-thread runtime with a single blocking worker, without spawning a
// fresh OS thread per CEL evaluation.
struct CelWorkerPool {
    tx: std_mpsc::Sender<WorkerJob>,
}

static WORKER_POOL: LazyLock<CelWorkerPool> = LazyLock::new(|| {
    let (tx, rx) = std_mpsc::channel::<WorkerJob>();
    let rx = Arc::new(Mutex::new(rx));
    for i in 0..CEL_WORKER_THREADS {
        let rx = Arc::clone(&rx);
        std::thread::Builder::new()
            .name(format!("plug-cel-{i}"))
            .spawn(move || {
                loop {
                    let job = {
                        let guard = rx.lock().expect("cel worker queue lock");
                        guard.recv()
                    };
                    match job {
                        Ok(run) => run(),
                        Err(_) => break,
                    }
                }
            })
            .expect("spawn plug-cel worker thread");
    }
    CelWorkerPool { tx }
});

impl CelEvaluator {
    pub(crate) async fn eval_compiled_value(
        &self,
        expr: Arc<Expression>,
        bindings: BTreeMap<String, Value>,
        reader: &dyn StorageReader,
    ) -> Result<Json, ApiError> {
        if !expr.uses_reader {
            return execute(&expr, bindings, None);
        }

        static SLOTS: Semaphore = Semaphore::const_new(CEL_WORKER_THREADS);
        let permit = SLOTS.acquire().await.expect("permanent worker semaphore");
        let (requests, mut incoming) = mpsc::channel(1);
        let (finished, result) = oneshot::channel();
        WORKER_POOL
            .tx
            .send(Box::new(move || {
                let _permit = permit;
                let _ = finished.send(execute(&expr, bindings, Some(requests)));
            }))
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "CEL worker pool closed"))?;

        while let Some(request) = incoming.recv().await {
            request.answer(reader).await;
        }
        result
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "CEL worker stopped"))?
    }

    pub(crate) async fn eval_compiled_bool(
        &self,
        source: &str,
        expr: Arc<Expression>,
        bindings: BTreeMap<String, Value>,
        reader: &dyn StorageReader,
    ) -> Result<bool, ApiError> {
        let val = self.eval_compiled_value(expr, bindings, reader).await?;
        val.as_bool().ok_or_else(|| {
            ApiError::new(
                ErrorCode::OntologyViolation,
                format!("expression '{source}' expected bool result, got {val}"),
            )
        })
    }

    pub(crate) async fn eval_value_with_bindings(
        &self,
        expr: &str,
        bindings: BTreeMap<String, Value>,
        reader: &dyn StorageReader,
    ) -> Result<Json, ApiError> {
        let expr = compile(expr)?;
        self.eval_compiled_value(expr, bindings, reader).await
    }
}

#[async_trait]
impl ExprEvaluator for CelEvaluator {
    fn validate_expr(&self, expr: &str) -> Result<(), ApiError> {
        compile(expr).map(|_| ())
    }

    async fn eval_value(&self, expr: &str, ctx: &ExprEvalCtx<'_>) -> Result<Json, ApiError> {
        let mut bindings: BTreeMap<_, _> = ctx
            .vars
            .iter()
            .map(|(key, value)| (key.clone(), from_json(value)))
            .collect();
        bindings.insert("actor".into(), from_json(&serde_json::json!(ctx.actor)));
        bindings.insert("now_ms".into(), ctx.now_ms.into());
        bindings.insert("space_id".into(), ctx.space_id.as_str().into());
        self.eval_value_with_bindings(expr, bindings, ctx.reader)
            .await
    }
}

/// CEL restricted to one node image. Evaluating a before-image against final
/// graph relationships or the current actor would misclassify transitions.
pub struct NodePredicateEvaluator;

#[async_trait]
impl ExprEvaluator for NodePredicateEvaluator {
    fn validate_expr(&self, source: &str) -> Result<(), ApiError> {
        let expr = compile(source)?;
        if expr.uses_reader
            || expr
                .program
                .references()
                .variables()
                .iter()
                .any(|v| *v != "node")
        {
            return Err(violation(
                "a node predicate may reference only its node image",
            ));
        }
        Ok(())
    }

    async fn eval_value(&self, source: &str, ctx: &ExprEvalCtx<'_>) -> Result<Json, ApiError> {
        self.validate_expr(source)?;
        CelEvaluator.eval_value(source, ctx).await
    }
}
