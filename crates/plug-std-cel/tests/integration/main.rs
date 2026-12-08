use std::sync::Arc;

use plug_kernel::{AllowAllAuthorization, InMemoryStorageDriver, Kernel};
use plug_model::graph::JsonMap;
use plug_model::*;
use plug_plugin_api::*;
use plug_std_cel::{CelGraphPlugin, PLUGIN_ID};
use serde_json::{Value, json};

mod async_reader;
mod authorization;
mod evaluator;
mod mutations;

fn space() -> SpaceId {
    SpaceId::parse("test_space").unwrap()
}
fn admin() -> ActorContext {
    ActorContext::system("admin")
}

fn ontology(config: Value) -> OntologyDocument {
    let mut doc = OntologyDocument::empty();
    doc.node_types.insert(
        "record".into(),
        serde_json::from_value(json!({"display_name":"Record"})).unwrap(),
    );
    doc.edge_types.insert(
        "relation".into(),
        EdgeTypeDef {
            allow_external: true,
            ..Default::default()
        },
    );
    doc.plugins.insert(PLUGIN_ID.into(), config);
    doc
}

fn kernel(auth: Arc<dyn AuthorizationPlugin>) -> Kernel {
    Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![auth],
        vec![Arc::new(CelGraphPlugin)],
        vec![],
    )
}

async fn initialized(doc: OntologyDocument) -> Kernel {
    let kernel = kernel(Arc::new(AllowAllAuthorization));
    kernel
        .create_space(&admin(), space(), doc, None)
        .await
        .unwrap();
    kernel
}

fn create(fields: Value) -> Op {
    Op::CreateNode {
        temp_key: None,
        node_type: "record".into(),
        fields: fields.as_object().unwrap().clone(),
    }
}

fn patch(id: NodeId, fields: Value) -> Op {
    Op::PatchNode {
        target: NodeRef::Id(id),
        fields: fields.as_object().unwrap().clone(),
    }
}

fn link(from: NodeId, to: NodeId) -> Op {
    Op::LinkEdge {
        from: NodeRef::Id(from),
        kind: "relation".into(),
        to: EndpointInput::Local(NodeRef::Id(to)),
        props: JsonMap::new(),
    }
}

async fn apply(kernel: &Kernel, actor: &ActorContext, ops: Vec<Op>) -> Result<Commit, ApiError> {
    kernel
        .apply_tx(
            actor,
            &space(),
            ChangeSet {
                ops,
                ..Default::default()
            },
            None,
            false,
        )
        .await
}
