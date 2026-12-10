use std::{
    collections::VecDeque,
    process::{Command, Output},
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, Method, Response},
    routing::any,
};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use tokio::{net::TcpListener, task::JoinHandle};

pub const PROJECT: &str = "01AAAAAAAAAAAAAAAAAAAAAAAA";
pub const TASK: &str = "01BBBBBBBBBBBBBBBBBBBBBBBB";
pub const RPC: &str = "/v1/spaces/test-space/rpc";

pub enum Reply {
    Rpc(Value),
    Error(u16, Value),
    Raw(u16, &'static str, Vec<u8>),
    Sse(Vec<Vec<u8>>),
    LiveEvent(Vec<u8>),
}
pub fn ok(v: Value) -> Reply {
    Reply::Rpc(v)
}

#[derive(Clone, Debug)]
pub struct Call {
    pub method: Method,
    pub path: String,
    pub headers: HeaderMap,
    pub bytes: Bytes,
}
impl Call {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes).unwrap()
    }
    pub fn rpc(&self, method: &str, params: Value) {
        assert_eq!(self.path, RPC);
        assert_eq!(self.method, Method::POST);
        assert_eq!(self.headers["plug-rpc"], "1");
        assert_eq!(self.headers["content-type"], "application/json");
        let v = self.json();
        assert!(v["id"].is_u64());
        assert_eq!(
            v,
            json!({"jsonrpc":"2.0","id":v["id"],"method":method,"params":params})
        );
    }
    pub fn plugin(&self, plugin: &str, name: &str, params: Value, dry: bool) {
        self.rpc(
            "plugin.command",
            json!({"plugin_id":plugin,"name":name,"params":params,"dry_run":dry}),
        );
    }
}

#[derive(Clone)]
struct MockState {
    replies: Arc<Mutex<VecDeque<Reply>>>,
    calls: Arc<Mutex<Vec<Call>>>,
}

async fn serve(State(state): State<MockState>, req: Request) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, 8 * 1024 * 1024).await.unwrap();
    let id = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .map(|v| v["id"].clone());
    state.calls.lock().unwrap().push(Call {
        method: parts.method,
        path: parts.uri.to_string(),
        headers: parts.headers,
        bytes,
    });
    let reply = state.replies.lock().unwrap().pop_front();
    let (status, ct, body) = match reply {
        Some(Reply::Rpc(result)) => {
            let frame = json!({"jsonrpc":"2.0", "id":id, "result":result});
            (200, "application/json", Body::from(frame.to_string()))
        }
        Some(Reply::Error(status, data)) => {
            let error = json!({"code":-32000, "message":"RPC failure", "data":data});
            let frame = json!({"jsonrpc":"2.0", "id":id, "error":error});
            (status, "application/json", Body::from(frame.to_string()))
        }
        Some(Reply::Raw(status, ct, bytes)) => (status, ct, Body::from(bytes)),
        Some(Reply::Sse(chunks)) => {
            let body = stream::iter(chunks.into_iter().map(Ok::<_, std::io::Error>));
            (200, "text/event-stream", Body::from_stream(body))
        }
        Some(Reply::LiveEvent(data)) => {
            let body = stream::iter([Ok::<_, std::io::Error>(data)]).chain(stream::pending());
            (200, "text/event-stream", Body::from_stream(body))
        }
        None => (500, "text/plain", Body::from("unplanned request")),
    };
    Response::builder()
        .status(status)
        .header("content-type", ct)
        .body(body)
        .unwrap()
}

pub struct Mock {
    pub url: String,
    state: MockState,
    handle: JoinHandle<()>,
}
impl Mock {
    pub async fn new(replies: Vec<Reply>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = MockState {
            replies: Arc::new(Mutex::new(replies.into())),
            calls: Default::default(),
        };
        let app = Router::new().fallback(any(serve)).with_state(state.clone());
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { url, state, handle }
    }
    pub fn finish(&self) -> Vec<Call> {
        assert!(
            self.state.replies.lock().unwrap().is_empty(),
            "some expected requests were never made"
        );
        self.state.calls.lock().unwrap().clone()
    }
    pub fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_plug"))
            .env("PLUG_SPACE", "test-space")
            .env_remove("PLUG_DRY_RUN")
            .env_remove("PLUG_IDEMPOTENCY_KEY")
            .env_remove("PLUG_JSON")
            .env_remove("PLUG_TOKEN_FILE")
            .env("PLUG_TOKEN", "test-bearer")
            .env("PLUG_SERVER", &self.url)
            .args(args)
            .output()
            .unwrap()
    }
    pub fn output(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty(), "{:?}", out.stderr);
        String::from_utf8(out.stdout).unwrap()
    }
    pub fn json(&self, args: &[&str]) -> Value {
        let mut args = args.to_vec();
        args.push("--json");
        serde_json::from_str(&self.output(&args)).unwrap()
    }
}
impl Drop for Mock {
    fn drop(&mut self) {
        self.handle.abort();
    }
}
