use plug_model::{OntologyDocument, SpaceId};
use plug_net::{Config, Server};
use plug_std::{
    merge_ontology_fragment, merge_plugin_defaults, obligations, surfaces::SurfacesPlugin,
};
use reqwest::{Client, RequestBuilder, Response};
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tempfile::TempDir;

pub fn ontology() -> OntologyDocument {
    let mut doc:OntologyDocument=serde_json::from_value(json!({
        "format":"plug.ontology/2","version":1,
        "node_types":{
            "task":{"display_name":"Task","compose":[
                {"trait":"std.stateful","config":{"initial":"open","states":{"open":{},"done":{"terminal":true}},"transitions":[{"action":"finish","from":["open"],"to":"done"}]}},
                {"trait":"std.claimable","config":{}},
                {"trait":"std.rich_text","config":{"fields":["body"]}}]},
            "human":{"display_name":"Human","compose":[{"trait":"std.principal","config":{"authenticatable":true,"human_presence_capable":true,"active_when":"node.fields.active == true"}}]},
            "secret":{"display_name":"Restricted"}
        },
        "edge_types":{"links":{"from_types":["task"],"to_types":["task"]}},
        "plugins":{
            "std.cel":{"policies":[
                {"id":"test-permit","effect":"permit","when":"true"},
                {"id":"secret-read","effect":"forbid","when":"actor.id == 'reader' && action == 'read_node' && node.type == 'secret'"},
                {"id":"edge-read","effect":"forbid","when":"actor.id == 'reader' && action == 'read_edge'"}
            ]},
            "std.obligations":{"policies":{"release":{"eligible_node_types":["human"],"min_approvals":1,"require_human_presence":true}}}
        }
    })).unwrap();
    merge_ontology_fragment(&mut doc, obligations::default_ontology_fragment());
    merge_plugin_defaults(&mut doc, &SurfacesPlugin::default());
    doc
}

pub struct Fixture {
    pub base: String,
    pub client: Client,
    pub doc: OntologyDocument,
    _dir: TempDir,
    server: tokio::task::JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort()
    }
}
impl Fixture {
    pub async fn start(config: Config) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = plug_store_sqlite::SqliteStorageDriver::open_path(dir.path().join("test.db"))
            .await
            .unwrap();
        let app = Server::new(Arc::new(store), config).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                app.router()
                    .into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap()
        });
        Self {
            base: format!("http://{addr}"),
            client: Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            doc: ontology(),
            _dir: dir,
            server,
        }
    }
    pub async fn new() -> Self {
        let f = Self::start(Config {
            allow_anonymous_loopback: true,
            ..Default::default()
        })
        .await;
        f.create().await;
        f
    }
    pub async fn create(&self) {
        let created = self.rpc("space.create", json!({"ontology":self.doc})).await;
        assert_eq!(created["space_id"], "test-space");
    }
    pub fn url(&self, suffix: &str) -> String {
        format!("{}/v1/spaces/test-space/{suffix}", self.base)
    }
    pub fn request(&self, method: &str, params: Value) -> RequestBuilder {
        self.client
            .post(self.url("rpc"))
            .header("Plug-RPC", "1")
            .json(&json!({"jsonrpc":"2.0","id":71,"method":method,"params":params}))
    }
    pub async fn rpc(&self, method: &str, params: Value) -> Value {
        success(self.request(method, params)).await
    }
    pub async fn create_node(&self, ty: &str, fields: Value) -> Value {
        self.rpc(
            "tx.apply",
            json!({"changeset":{"ops":[{"op":"create_node","node_type":ty,"fields":fields}]}}),
        )
        .await["results"][0]["node_id"]
            .clone()
    }
    pub async fn mint(&self, name: &str, principal: Option<&Value>) -> Value {
        self.rpc(
            "auth.api_key.mint",
            json!({"actor_id":name,"principal_node_id":principal}),
        )
        .await
    }
    pub fn command(&self, plugin: &str, name: &str, params: Value) -> RequestBuilder {
        self.request(
            "plugin.command",
            json!({"plugin_id":plugin,"name":name,"params":params}),
        )
    }
}
pub async fn envelope(req: RequestBuilder) -> Value {
    let res = req.timeout(Duration::from_secs(15)).send().await.unwrap();
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 71);
    body
}
pub async fn success(req: RequestBuilder) -> Value {
    let body = envelope(req).await;
    assert!(body.get("error").is_none(), "{}", body["error"]);
    body["result"].clone()
}
pub async fn cookie(res: Response) -> (String, Value) {
    assert_eq!(res.status(), 200);
    let set = res.headers()["set-cookie"].to_str().unwrap();
    assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict") && set.contains("Path=/"));
    (
        set.split(';').next().unwrap().into(),
        res.json().await.unwrap(),
    )
}
pub fn space() -> SpaceId {
    SpaceId::parse("test-space").unwrap()
}
