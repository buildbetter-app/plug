use plug_kernel::{Kernel, KernelConfig, QueryRequest};
use plug_model::*;
use plug_ontology_bb::*;
use plug_plugin_api::*;
use plug_std::{StdBundle, auth::*};
use plug_store_sqlite::SqliteStorageDriver;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};

pub const RP: &str = "bb.test";
pub const ORIGIN: &str = "https://bb.test";
pub const CREDENTIAL: &str = "bmlraGls";
pub const SUBJECT: &str = "passkey:nikhil";

pub struct Fixture {
    pub k: Arc<Kernel>,
    pub store: Arc<SqliteStorageDriver>,
    pub bundle: StdBundle,
    pub space: SpaceId,
    pub actors: BTreeMap<String, ActorContext>,
    pub presence: Arc<WebAuthnPresenceService>,
    pub signer: Ed25519KeyPair,
    pub clock: Arc<SimClock>,
    _dir: tempfile::TempDir,
}

pub fn request(space: &SpaceId) -> AuthenticationRequest {
    AuthenticationRequest {
        space_id: space.clone(),
        transport: TransportKind::Http,
        bearer_token: None,
        client_cert_subject: None,
        remote_addr: None,
        headers: Default::default(),
    }
}

impl Fixture {
    pub async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            SqliteStorageDriver::open_path(dir.path().join("bb.sqlite"))
                .await
                .unwrap(),
        );
        let clock = Arc::new(SimClock::new(1_700_000_000_000));
        let space = SpaceId::parse("buildbetter-eng").unwrap();
        let bundle = StdBundle::new(store.clone(), clock.clone());
        let signer = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let mut service = None;
        let k = Arc::new_cyclic(|weak| {
            let keys = [(
                (space.clone(), CREDENTIAL.into()),
                RegisteredPasskey {
                    actor_id: ActorId::new(SUBJECT).unwrap(),
                    public_key: PasskeyPublicKey::Ed25519(signer.public_key().as_ref().into()),
                },
            )]
            .into();
            let p = Arc::new(
                WebAuthnPresenceService::new(
                    weak.clone(),
                    store.clone(),
                    clock.clone(),
                    RP.into(),
                    ORIGIN.into(),
                    keys,
                )
                .unwrap(),
            );
            service = Some(p.clone());
            let mut plugins = bundle.graph_plugins();
            plugins.push(p.clone());
            let auth = bundle.principal_auth_chain(vec![p, bundle.api_key_auth.clone()]);
            Kernel::with_clock_and_config(
                store.clone(),
                clock.clone(),
                KernelConfig::default(),
                vec![auth],
                bundle.authorization_plugins(),
                plugins,
                vec![],
            )
        });
        let mut bootstrap = ActorContext::system("enrollment");
        bootstrap.claims.insert("admin".into(), json!(true));
        let mut seed = bootstrap_principals();
        seed.changeset.ops.push(create_op(
            "human",
            json!({"name":"Member","handle":"member","role":"member","active":true}),
        ));
        k.create_space(
            &bootstrap,
            space.clone(),
            buildbetter_v2_ontology(),
            Some(seed),
        )
        .await
        .unwrap();
        let nodes = k
            .query_nodes(&bootstrap, &space, QueryRequest::default())
            .await
            .unwrap()
            .nodes;
        let mut actors = BTreeMap::new();
        for node in nodes {
            let role = node.fields["role"].as_str().unwrap();
            let subject = ActorId::new(format!("key:{role}")).unwrap();
            bundle
                .principals
                .bind_credential(&k, &bootstrap, &space, "builtin.api_key", &subject, node.id)
                .await
                .unwrap();
            let token = bundle
                .api_key_auth
                .mint(&k, &bootstrap, &space, subject, TokenCaveats::default())
                .await
                .unwrap();
            let mut req = request(&space);
            req.bearer_token = Some(token);
            let actor = k.authenticate(&req).await.unwrap();
            assert_eq!(actor.claims["principal_node_id"], json!(node.id));
            assert!(!actor.claims.contains_key("admin"));
            actors.insert(role.to_string(), actor);
        }
        Self {
            k,
            store,
            bundle,
            space,
            actors,
            presence: service.unwrap(),
            signer,
            clock,
            _dir: dir,
        }
    }
    pub async fn tx(&self, a: &ActorContext, ops: Vec<Op>) -> Result<Commit, ApiError> {
        self.k
            .apply_tx(
                a,
                &self.space,
                ChangeSet {
                    ops,
                    expect: vec![],
                },
                None,
                false,
            )
            .await
    }
    pub async fn create(&self, a: &ActorContext, ty: &str, fields: Value) -> NodeId {
        self.tx(a, vec![create_op(ty, fields)])
            .await
            .unwrap()
            .results[0]
            .node_id
            .unwrap()
    }
    pub async fn cmd(
        &self,
        a: &ActorContext,
        plugin: &str,
        name: &str,
        params: Value,
    ) -> Result<Commit, ApiError> {
        self.k
            .invoke_plugin_command(
                a,
                &self.space,
                PluginCommand {
                    plugin_id: plugin.into(),
                    name: name.into(),
                    params,
                },
                None,
                false,
            )
            .await
    }
    pub async fn transition(
        &self,
        a: &ActorContext,
        id: NodeId,
        action: &str,
    ) -> Result<Commit, ApiError> {
        self.cmd(
            a,
            "std.state_machine",
            "transition",
            json!({"node_id":id,"action":action}),
        )
        .await
    }
    pub async fn node(&self, id: NodeId) -> Node {
        self.k
            .get_node(&self.actors["admin"], &self.space, id)
            .await
            .unwrap()
    }
    pub fn id(&self, role: &str) -> NodeId {
        self.actors[role].claims["principal_node_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }
    pub async fn edge(&self, from: NodeId, kind: &str, to: NodeId) -> bool {
        self.store
            .snapshot(&self.space)
            .await
            .unwrap()
            .has_edge(from, &kind.into(), &Endpoint::Local(to))
            .await
            .unwrap()
    }
    pub async fn obligation(&self, actor: &ActorContext, target: NodeId, policy: &str) -> NodeId {
        self.cmd(
            actor,
            "std.obligations",
            "obligation.open",
            json!({"target_id":target,"policy_key":policy}),
        )
        .await
        .unwrap()
        .results[0]
            .node_id
            .unwrap()
    }
    pub async fn attest(
        &self,
        actor: &ActorContext,
        id: NodeId,
        outcome: &str,
    ) -> Result<Commit, ApiError> {
        self.cmd(
            actor,
            "std.obligations",
            "obligation.attest",
            json!({"obligation_id":id,"expected_epoch":1,"outcome":outcome}),
        )
        .await
    }
}

pub fn create_op(ty: &str, fields: Value) -> Op {
    Op::CreateNode {
        temp_key: None,
        node_type: ty.into(),
        fields: fields.as_object().unwrap().clone(),
    }
}
pub fn patch(id: NodeId, fields: Value) -> Op {
    Op::PatchNode {
        target: NodeRef::Id(id),
        fields: fields.as_object().unwrap().clone(),
    }
}
pub fn link(from: NodeId, kind: &str, to: NodeId) -> Op {
    Op::LinkEdge {
        from: NodeRef::Id(from),
        kind: kind.into(),
        to: EndpointInput::Local(NodeRef::Id(to)),
        props: Default::default(),
    }
}
pub fn unlink(from: NodeId, kind: &str, to: NodeId) -> Op {
    Op::UnlinkEdge {
        from: NodeRef::Id(from),
        kind: kind.into(),
        to: EndpointInput::Local(NodeRef::Id(to)),
    }
}
pub fn task_fields(title: &str) -> Value {
    json!({"title":title,"priority":2,"kind":"task","labels":[]})
}
pub fn release_fields(env: &str, v: &str) -> Value {
    json!({"environment":env,"version":v,"git_sha":"f5533c9814e5fa4fa884d1f0a7471da38d756d87"})
}
pub fn denied<T: std::fmt::Debug>(result: Result<T, ApiError>) {
    let err = result.unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden, "{err}");
}
