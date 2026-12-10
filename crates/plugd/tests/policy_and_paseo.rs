mod common;

use axum::{Json, Router, extract::State, routing::post};
use common::launch;
use plug_model::OntologyDocument;
use plug_std::{
    merge_ontology_fragment, merge_plugin_defaults, obligations, surfaces::SurfacesPlugin,
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

fn decision_ontology() -> OntologyDocument {
    let mut doc: OntologyDocument = serde_json::from_value(json!({
        "format": "plug.ontology/2",
        "version": 1,
        "node_types": {
            "project": { "display_name": "Project" },
            "task": {
                "display_name": "Task",
                "compose": [
                    {"trait": "std.rich_text", "config": {"fields": ["description"]}}
                ]
            },
            "agent": {
                "display_name": "Agent",
                "compose": [
                    {"trait": "std.principal", "config": {"authenticatable": true, "human_presence_capable": false, "active_when": "node.fields.active == true"}}
                ]
            },
            "human": {
                "display_name": "Human",
                "compose": [
                    {"trait": "std.principal", "config": {"authenticatable": true, "human_presence_capable": true, "active_when": "node.fields.active == true"}}
                ]
            }
        },
        "edge_types": {
            "in_project": { "from_types": ["task"], "to_types": ["project"] },
            "parent_project": { "from_types": ["project"], "to_types": ["project"], "max_out": 1, "acyclic": true },
            "assigned_to": { "from_types": ["task"], "to_types": ["agent"] },
            "agent_manager": { "from_types": ["project"], "to_types": ["agent"] }
        },
        "plugins": {
            "std.cel": {
                "policies": [
                    {"id": "test-permit", "effect": "permit", "when": "true"}
                ]
            },
            "std.obligations": {
                "policies": {
                    "human_decision": {
                        "eligible_node_types": ["human"],
                        "min_approvals": 1,
                        "require_human_presence": false,
                        "allow_custom_response_schema": true
                    }
                }
            }
        }
    }))
    .unwrap();
    merge_ontology_fragment(&mut doc, obligations::default_ontology_fragment());
    merge_plugin_defaults(&mut doc, &SurfacesPlugin::default());
    doc
}

struct Fixture {
    _daemon: tokio::process::Child,
    base: String,
    client: reqwest::Client,
}

impl Fixture {
    async fn start(dir: &std::path::Path, extra_args: &[&str]) -> Self {
        fs::write(
            dir.join("ontology.json"),
            serde_json::to_vec(&decision_ontology()).unwrap(),
        )
        .unwrap();
        let (_daemon, base) = launch(dir, extra_args).await;
        Self {
            _daemon,
            base,
            client: reqwest::Client::new(),
        }
    }
    fn url(&self, suffix: &str) -> String {
        format!("{}/v1/spaces/daemon-test/{suffix}", self.base)
    }
    fn request(&self, method: &str, params: Value) -> reqwest::RequestBuilder {
        self.client
            .post(self.url("rpc"))
            .header("Plug-RPC", "1")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
    }
    async fn rpc(&self, method: &str, params: Value) -> Value {
        success(self.request(method, params)).await
    }
    fn command(&self, plugin_id: &str, name: &str, params: Value) -> reqwest::RequestBuilder {
        self.request(
            "plugin.command",
            json!({ "plugin_id":plugin_id,"name":name,"params":params }),
        )
    }
    async fn create_node(&self, ty: &str, fields: Value) -> Value {
        self.rpc(
            "tx.apply",
            json!({"changeset":{"ops":[{"op":"create_node","node_type":ty,"fields":fields}]}}),
        )
        .await["results"][0]["node_id"]
            .clone()
    }
}

async fn success(request: reqwest::RequestBuilder) -> Value {
    let envelope: Value = request
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(envelope.get("error"), None);
    envelope["result"].clone()
}

fn authenticated_client(token: &str) -> reqwest::Client {
    use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};

    let mut bearer = HeaderValue::from_str(&format!("Bearer {}", token.trim())).unwrap();
    bearer.set_sensitive(true);
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, bearer);
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

#[tokio::test]
async fn buildbetter_agents_can_discuss_work_with_editorial_guard_registered() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("ontology.json"),
        include_bytes!("../../../ontologies/buildbetter-v2.json"),
    )
    .unwrap();
    let (daemon, base) = launch(
        dir.path(),
        &[
            "--policy-mode",
            "disabled",
            "--no-paseo",
            "--no-subscriptions",
        ],
    )
    .await;
    let admin = authenticated_client(&fs::read_to_string(dir.path().join("admin.key")).unwrap());
    let mut f = Fixture {
        _daemon: daemon,
        base,
        client: admin.clone(),
    };
    let plugins: Value = f
        .client
        .get(f.url("plugins"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        plugins["plugins"],
        json!(["editorial.guard", "plug.agents", "plug.skills"])
    );

    fn link(from: &Value, kind: &str, to: &Value) -> Value {
        json!({"op":"link_edge","from":from,"kind":kind,"to":{"kind":"local","value":to}})
    }

    let task = |title: &str| json!({"title":title,"priority":2,"kind":"task","labels":[]});
    let outside = f.create_node("task", task("Outside project")).await;
    for (name, role) in [
        ("coordinator", "coordinator"),
        ("project-manager", "worker"),
        ("worker", "worker"),
    ] {
        f.client = admin.clone();
        let agent = f
            .create_node("agent", json!({"name":name,"role":role,"active":true}))
            .await;
        let project = f.create_node("project", json!({"name":name})).await;
        let target = f.create_node("task", task("Discussion target")).await;
        f.rpc(
            "tx.apply",
            json!({"changeset":{"ops":[link(&target, "in_project", &project)]}}),
        )
        .await;
        if name == "project-manager" {
            f.rpc(
                "tx.apply",
                json!({"changeset":{"ops":[link(&project, "agent_manager", &agent)]}}),
            )
            .await;
        }
        let credential = f
            .rpc(
                "auth.api_key.mint",
                json!({"actor_id":format!("key:{name}"),"principal_node_id":agent}),
            )
            .await;
        f.client = authenticated_client(credential["token"].as_str().unwrap());

        let opened = success(f.command(
            "std.threads",
            "thread.open",
            json!({"target_id":target,"initial_body":"Opening"}),
        ))
        .await;
        let thread = &opened["results"][0]["node_id"];
        let reply = success(f.command(
            "std.threads",
            "thread.reply",
            json!({"thread_id":thread,"body":"Reply"}),
        ))
        .await;
        let comment = &reply["results"][0]["node_id"];
        let membership = f
            .rpc(
                "edge.list",
                json!({"direction":"out","node_id":comment,"kind":"in_thread"}),
            )
            .await;
        assert_eq!(membership["edges"][0]["to"]["value"], *thread);

        if name != "worker" {
            f.rpc("tx.apply", json!({"changeset":{"ops":[
                {"op":"create_node","temp_key":"$other","node_type":"task","fields":task("Dependency")},
                link(&json!("$other"), "in_project", &project),
                link(&target, "blocks", &json!("$other")),
                {"op":"create_node","temp_key":"$comment","node_type":"comment","fields":{"body":"Direct","thread_id":thread}},
                link(&json!("$comment"), "in_thread", thread)
            ]}})).await;
        }

        let denied: Value = f
            .request(
                "tx.apply",
                json!({"changeset":{"ops":[
                    {"op":"patch_node","target":agent,"fields":{"name":"Unauthorized rename"}}
                ]}}),
            )
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            denied["error"]["data"]["code"], "forbidden",
            "{name}: {denied}"
        );

        if name == "project-manager" {
            let denied: Value = f
                .command("std.threads", "thread.open", json!({"target_id":outside}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(denied["error"]["data"]["code"], "forbidden", "{denied}");
        }
    }
}

struct MockState {
    decision_calls: AtomicUsize,
    feedback_calls: AtomicUsize,
    explain_calls: AtomicUsize,
}

async fn start_mock_openai(state: Arc<MockState>) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/decision/v1/chat/completions",
            post(
                |State(st): State<Arc<MockState>>, Json(body): Json<Value>| async move {
                    st.decision_calls.fetch_add(1, Ordering::SeqCst);
                    let user_msg = body["messages"][1]["content"].as_str().unwrap_or("");
                    let bad = user_msg.contains("ENG-999")
                        && !user_msg.contains("database connection pool cap");
                    let content = if bad {
                        json!({
                            "pass": false,
                            "score": 0.2,
                            "failed_criteria": [
                                "No unexplained IDs or jargon: references ENG-999 without plain-English explanation."
                            ]
                        })
                    } else {
                        json!({
                            "pass": true,
                            "score": 0.95,
                            "failed_criteria": []
                        })
                    };
                    Json(json!({
                        "choices": [{"message": {"content": content.to_string()}}]
                    }))
                },
            ),
        )
        .route(
            "/feedback/v1/chat/completions",
            post(
                |State(st): State<Arc<MockState>>, Json(body): Json<Value>| async move {
                    let sys = body["messages"][0]["content"].as_str().unwrap_or("");
                    if sys.contains("briefing a busy engineering manager") {
                        st.explain_calls.fetch_add(1, Ordering::SeqCst);
                        let content = json!({
                            "summary": "We need your approval to roll out the new database connection pool limit in production.",
                            "why_now": "Current traffic spikes are exhausting staging connections and blocking the release.",
                            "options": [
                                {"label": "Approve rollout", "tradeoff": "Unblocks staging immediately with minimal risk."},
                                {"label": "Defer", "tradeoff": "Holds release until next week."}
                            ],
                            "recommendation": "Approve rollout since staging metrics are clean.",
                            "references_decoded": [
                                {"ref_id": "PR #404", "meaning": "Connection pool cap adjustment"}
                            ]
                        });
                        return Json(json!({
                            "choices": [{"message": {"content": content.to_string()}}]
                        }));
                    }
                    st.feedback_calls.fetch_add(1, Ordering::SeqCst);
                    let content = json!({
                        "feedback": "Explain what ENG-999 is in plain English so a busy manager knows what changes if approved.",
                        "rewrite_hint": "We are asking whether to enable the new search index lock fix (ENG-999) in production today."
                    });
                    Json(json!({
                        "choices": [{"message": {"content": content.to_string()}}]
                    }))
                },
            ),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn two_stage_decision_gate_feedback_llm_explain_and_guide() {
    let mock_state = Arc::new(MockState {
        decision_calls: AtomicUsize::new(0),
        feedback_calls: AtomicUsize::new(0),
        explain_calls: AtomicUsize::new(0),
    });
    let (mock_base, mock_handle) = start_mock_openai(mock_state.clone()).await;

    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("policy.json");
    fs::write(&config, serde_json::to_vec(&json!({
        "decision_endpoint": {"base_url":format!("{mock_base}/decision/v1"),"model":"decision-judge-v1","api_key":"sk-secret-decision-key"},
        "feedback_endpoint": {"base_url":format!("{mock_base}/feedback/v1"),"model":"luna-mini","api_key":"sk-secret-feedback-key"}
    })).unwrap()).unwrap();
    let f = Fixture::start(
        tmp.path(),
        &[
            "--allow-anonymous-loopback",
            "--no-paseo",
            "--llm-config",
            config.to_str().unwrap(),
        ],
    )
    .await;
    let plugins: Value = f
        .client
        .get(f.url("plugins"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        plugins,
        json!({"plugins":["editorial.guard","plug.agents","plug.skills","plug.subscriptions"]})
    );
    let fragments = f
        .rpc(
            "plugin.query",
            json!({"plugin_id":"plug.skills","name":"fragments","params":{}}),
        )
        .await;
    let rows = fragments.as_array().unwrap();
    assert!(rows.iter().any(|f| f["id"] == "editorial.guard/writing"));
    assert!(!rows.iter().any(|f| f["id"] == "paseo.bridge/routing"));
    let md = f
        .client
        .get(f.url("plugins/plug.skills/render?format=md"))
        .send()
        .await
        .unwrap();
    assert_eq!(md.headers()["content-type"], "text/markdown; charset=utf-8");
    assert!(md.text().await.unwrap().contains("plug_skill_digest:"));

    // 1. Policy guide returns active rubrics & never leaks API keys.
    let guide: Value = f
        .client
        .get(f.url("plugins/editorial.guard/guide"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(guide["mode"], "enforce");
    assert_eq!(guide["configured"], true);
    assert_eq!(guide["decision_model"], "decision-judge-v1");
    assert_eq!(guide["feedback_model"], "luna-mini");
    assert!(
        guide["markdown"]
            .as_str()
            .unwrap()
            .contains("Zero-Context Executive Decision Brief")
    );
    let guide_text = guide.to_string();
    assert!(!guide_text.contains("sk-secret-decision-key"));
    assert!(!guide_text.contains("sk-secret-feedback-key"));

    // The read-only RPC returns the same guide as HTTP.
    let rpc_guide = f
        .rpc(
            "plugin.query",
            json!({"plugin_id":"editorial.guard","name":"guide","params":{}}),
        )
        .await;
    assert_eq!(rpc_guide, guide);

    let task_id = f
        .create_node(
            "task",
            json!({"title": "Roll out pool limit", "description": "PR #404 adjusts pool limits."}),
        )
        .await;

    // 2. Cryptic write fails Stage 1 (decision endpoint) -> calls Stage 2 (feedback LLM) -> rejected with rewrite hint!
    let rejected = f
        .command(
            "std.obligations",
            "obligation.open",
            json!({
                "target_id": task_id,
                "policy_key": "human_decision",
                "prompt": "Approve ENG-999 now? Please respond."
            }),
        )
        .send()
        .await
        .unwrap();
    let err: Value = rejected.json().await.unwrap();
    assert_eq!(err["error"]["data"]["code"], "forbidden");
    let msg = err["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("ENG-999"),
        "expected failed criterion in error: {msg}"
    );
    assert!(
        msg.contains("Suggested opening:"),
        "expected feedback LLM rewrite hint in error: {msg}"
    );
    assert_eq!(mock_state.decision_calls.load(Ordering::SeqCst), 1);
    assert_eq!(mock_state.feedback_calls.load(Ordering::SeqCst), 1);

    // 3. Clear plain-English write passes Stage 1 -> ZERO extra calls to Stage 2 feedback LLM!
    let opened = success(f.command(
        "std.obligations",
        "obligation.open",
        json!({
            "target_id": task_id,
            "policy_key": "human_decision",
            "prompt": "In plain English: we need your go-ahead to deploy the new database connection pool cap (ENG-999) so staging traffic stops exhausting connections. Approve to ship today, or veto to hold until next week."
        }),
    ))
    .await;
    let obligation_id = opened["results"][0]["node_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(mock_state.decision_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        mock_state.feedback_calls.load(Ordering::SeqCst),
        1,
        "passing decision must NOT invoke feedback LLM"
    );

    // 4. Explain with zero context hits feedback LLM, returns decoded brief, and caches on 2nd call.
    let exp1: Value = f
        .client
        .post(f.url(&format!("plugins/editorial.guard/explain/{obligation_id}")))
        .header("Plug-RPC", "1")
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exp1["cached"], false);
    assert_eq!(exp1["model"], "luna-mini");
    assert!(
        exp1["summary"]
            .as_str()
            .unwrap()
            .contains("connection pool")
    );
    assert_eq!(exp1["references_decoded"][0]["ref_id"], "PR #404");
    assert_eq!(mock_state.explain_calls.load(Ordering::SeqCst), 1);

    let exp2: Value = f
        .client
        .post(f.url(&format!("plugins/editorial.guard/explain/{obligation_id}")))
        .header("Plug-RPC", "1")
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exp2["cached"], true);
    assert_eq!(mock_state.explain_calls.load(Ordering::SeqCst), 1);

    let exp3: Value = f
        .client
        .post(f.url(&format!("plugins/editorial.guard/explain/{obligation_id}")))
        .header("Plug-RPC", "1")
        .json(&json!({"refresh": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exp3["cached"], false);
    assert_eq!(mock_state.explain_calls.load(Ordering::SeqCst), 2);

    mock_handle.abort();
}

#[tokio::test]
async fn manager_chat_uses_one_space_bound_provider_send_and_records_graph_reply() {
    exercise_chat(true).await;
}
#[tokio::test]
async fn no_paseo_keeps_graph_discussion_and_inbox_but_reports_unroutable() {
    exercise_chat(false).await;
}
async fn exercise_chat(with_provider: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let log_file = tmp.path().join("delivered.log");
    let fake_paseo = tmp.path().join("fake-paseo");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == "--json" && "$2" == "ls" ]]; then
  cat <<'JSON'
[
  {{
    "id": "free-runtime", "name":"Unbound runtime", "status":"idle"
  }},
  {{
    "id": "paseo-worker-offline",
    "shortId": "worker0",
    "name": "Archived Worker",
    "provider": "codex/gpt-5.4",
    "status": "closed",
    "cwd": "~/plugs",
    "workspaceId": "wks_old",
    "background": false,
    "labels": {{}}
  }},
  {{
    "id": "paseo-coord-live",
    "shortId": "coord01",
    "name": "DevOps Coordinator",
    "provider": "antigravity/gemini-4-neon",
    "status": "idle",
    "cwd": "~/plugs",
    "workspaceId": "wks_devops",
    "workspaceTitle": "DevOps",
    "background": false,
    "labels": {{}}
  }}
]
JSON
  exit 0
fi
if [[ "$1" == "send" ]]; then
  printf '%s\n' "$*" >> "{}"
  echo '{{"ok": true, "queued": true}}'
  exit 0
fi
exit 1
"#,
        log_file.display()
    );
    fs::write(&fake_paseo, script).unwrap();
    let mut perms = fs::metadata(&fake_paseo).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_paseo, perms).unwrap();

    let mut doc = decision_ontology();
    merge_ontology_fragment(&mut doc, plug_std::threads::default_ontology_fragment());
    doc.node_types.get_mut(&"project".into()).unwrap().compose =
        serde_json::from_value(json!([{"trait":"std.commentable"}])).unwrap();
    doc.plugins.insert(
        "plug.agents".into(),
        json!({"bindings":[{"node_types":["agent"],"provider":"paseo","id_field":"handle"}]}),
    );
    doc.plugins.insert("plug.subscriptions".into(),json!({"implied":[{
        "id":"manager-chat","label":"Manager chat","watch":{"node_types":["comment"],"events":["create_node","link_edge"]},
        "when":"anchor.role == 'manager_chat'","route":{"along":["in_thread","discusses"],"recipient_edges":["agent_manager"],"from":"node"},
        "reply":{"target":"thread"},"instruction":"Answer in Plug on {reply} for {anchor}. Acknowledge {delivery_id}.",
        "sink":"agent","coalesce_ms":5000
    }]}));
    doc.plugins.get_mut(&"std.cel".into()).unwrap()["policies"].as_array_mut().unwrap().push(json!({"id":"hide-private-agent","effect":"forbid","when":"action == 'read_node' && node.type == 'agent' && has(node.fields.hidden) && node.fields.hidden"}));
    let ontology = serde_json::to_value(&doc).unwrap();
    doc.plugins.get_mut(&"plug.agents".into()).unwrap()["directory_when"] =
        json!("has(actor.claims.admin) && actor.claims.admin");
    fs::write(
        tmp.path().join("ontology.json"),
        serde_json::to_vec(&doc).unwrap(),
    )
    .unwrap();
    let mut args = vec![
        "--no-editorial-guard",
        "--no-skills",
        "--paseo-bin",
        fake_paseo.to_str().unwrap(),
    ];
    if !with_provider {
        args.push("--no-paseo")
    }
    let (daemon, base) = launch(tmp.path(), &args).await;
    let admin = authenticated_client(&fs::read_to_string(tmp.path().join("admin.key")).unwrap());
    let mut f = Fixture {
        _daemon: daemon,
        base,
        client: admin.clone(),
    };
    let manager = f
        .create_node("agent", json!({"active":true,"handle":"paseo-coord-live"}))
        .await;
    let hidden = f
        .create_node(
            "agent",
            json!({"active":true,"handle":"paseo-worker-offline","hidden":true}),
        )
        .await;
    let writer = f.create_node("human", json!({"active":true})).await;
    let bystander = f.create_node("human", json!({"active":true})).await;
    let project = f.create_node("project", json!({})).await;
    f.rpc("tx.apply",json!({"changeset":{"ops":[{"op":"link_edge","from":project,"kind":"agent_manager","to":{"kind":"local","value":manager}}]}})).await;
    let mut clients = vec![];
    for (role, id) in [
        ("manager", &manager),
        ("writer", &writer),
        ("observer", &bystander),
    ] {
        let credential = f
            .rpc(
                "auth.api_key.mint",
                json!({"actor_id":format!("key:{role}"),"principal_node_id":id}),
            )
            .await;
        clients.push(authenticated_client(credential["token"].as_str().unwrap()));
    }

    // An independent space shares the runtime, but has no local bindings.
    let second_space = plug_model::SpaceId::parse("other-space").unwrap();
    let (second_token, genesis) = plug_net::Server::bootstrap_key(&second_space).unwrap();
    f.client = clients[1].clone();
    f.rpc(
        "space.create",
        json!({"space_id":second_space,"ontology":ontology,"bootstrap":genesis}),
    )
    .await;
    let other_rpc = format!("{}/v1/spaces/{second_space}/rpc", f.base);
    let request = json!({"jsonrpc":"2.0","id":1,"method":"plugin.query","params":{"plugin_id":"plug.agents","name":"directory","params":{}}});
    let other = success(
        authenticated_client(&second_token)
            .post(&other_rpc)
            .header("Plug-RPC", "1")
            .json(&request),
    )
    .await;
    assert_eq!(other, json!({"agents":[]}));
    let denied: Value = admin
        .post(other_rpc)
        .header("Plug-RPC", "1")
        .json(&request)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(denied.get("result").is_none());

    if with_provider {
        f.client = admin.clone();
        let dir = f
            .rpc(
                "plugin.query",
                json!({"plugin_id":"plug.agents","name":"directory","params":{}}),
            )
            .await;
        assert!(
            dir["agents"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["runtime_agent_id"] == "free-runtime" && r["principal_id"].is_null())
        );
        assert!(!dir.to_string().contains("paseo-worker-offline"));
    }
    f.client = clients[1].clone();
    let mut examples = vec![];
    let providers = record_query(&f, &mut examples, "plug.agents", "providers", json!({})).await;
    if with_provider {
        assert_eq!(providers["providers"][0]["messaging"]["queue"], true);
        assert_eq!(providers["providers"][0]["management"]["spawn"], false);
    } else {
        assert_eq!(providers["providers"], json!([]))
    }
    let presence = record_query(
        &f,
        &mut examples,
        "plug.agents",
        "presence",
        json!({"principal_ids":[manager,writer,hidden,project]}),
    )
    .await;
    assert!(
        presence["presence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["principal_id"] == manager
                && r["presence"] == if with_provider { "idle" } else { "unknown" })
    );
    assert_eq!(presence["presence"].as_array().unwrap().len(), 2);
    let directory = record_query(&f, &mut examples, "plug.agents", "directory", json!({})).await;
    assert_eq!(directory["agents"].as_array().unwrap().len(), 1);
    assert!(!directory.to_string().contains("~/plugs"));
    assert_eq!(directory["agents"][0]["principal_id"], manager);
    for endpoint in ["paseo.bridge/deliver", "plug.agents/send"] {
        assert_eq!(
            f.client
                .post(f.url(&format!("plugins/{endpoint}")))
                .header("Plug-RPC", "1")
                .json(&json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
    }
    let opened=success(f.command("std.threads","thread.open",json!({"target_id":project,"anchor":{"role":"manager_chat"},"initial_body":"private source body"}))).await;
    let thread = &opened["results"][0]["node_id"];
    let comment = &opened["results"][2]["node_id"];
    let denied: Value = f
        .command(
            "std.threads",
            "thread.reply",
            json!({"thread_id":thread,"to":[hidden],"body":"private"}),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(denied.get("error").is_some());
    let opt_out = success(f.command(
        "std.threads",
        "thread.reply",
        json!({"thread_id":thread,"to":[],"body":"private opt-out body"}),
    ))
    .await;
    assert_eq!(
        opt_out["results"][0]["node"]["fields"]["addressed_to"],
        json!([])
    );
    let filter = json!({"thread_id":thread});
    let rules = record_query(&f, &mut examples, "plug.subscriptions", "rules", json!({})).await;
    assert_eq!(rules["rules"][0]["source"], "implied");
    let explain = record_query(
        &f,
        &mut examples,
        "plug.subscriptions",
        "explain",
        json!({"target_id":comment}),
    )
    .await;
    assert_eq!(explain["rules"][0]["recipients"][0]["bound"], true);
    assert_eq!(
        explain["rules"][0]["recipients"][0]["active_credential"],
        true
    );
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let rows = f
                .rpc(
                    "plugin.query",
                    json!({"plugin_id":"plug.subscriptions","name":"deliveries","params":filter}),
                )
                .await;
            if rows["deliveries"][0]["status"]
                == if with_provider {
                    "queued_in_sink"
                } else {
                    "unroutable"
                }
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    })
    .await
    .unwrap();
    let delivered = record_query(
        &f,
        &mut examples,
        "plug.subscriptions",
        "deliveries",
        filter.clone(),
    )
    .await;
    assert_eq!(delivered["deliveries"].as_array().unwrap().len(), 1);
    if with_provider {
        let sent = fs::read_to_string(&log_file).unwrap();
        assert_eq!(sent.matches("send --no-wait --behavior queue").count(), 1);
        assert!(
            sent.contains(thread.as_str().unwrap()) && sent.contains(project.as_str().unwrap())
        );
        assert!(!sent.contains("private") && !sent.contains('{'));
    } else {
        assert!(!log_file.exists())
    }
    f.client = clients[2].clone();
    assert_eq!(
        f.rpc(
            "plugin.query",
            json!({"plugin_id":"plug.subscriptions","name":"deliveries","params":filter})
        )
        .await["deliveries"],
        json!([])
    );
    f.client = clients[0].clone();
    let inbox = f
        .rpc(
            "plugin.query",
            json!({"plugin_id":"plug.subscriptions","name":"inbox","params":{}}),
        )
        .await;
    assert_eq!(inbox["deliveries"].as_array().unwrap().len(), 1);
    let reply = success(f.command(
        "std.threads",
        "thread.reply",
        json!({"thread_id":thread,"reply_to_comment_id":comment,"to":[],"body":"reply in graph"}),
    ))
    .await;
    let rows = record_query(
        &f,
        &mut examples,
        "plug.subscriptions",
        "deliveries",
        filter,
    )
    .await;
    assert_eq!(rows["deliveries"][0]["status"], "responded");
    assert_eq!(rows["deliveries"][0]["responded_rev"], reply["revision"]);
    let missing = f
        .create_node("agent", json!({"active":true,"handle":"unused"}))
        .await;
    f.client = clients[1].clone();
    let addressed = success(f.command(
        "std.threads",
        "thread.reply",
        json!({"thread_id":thread,"to":[missing],"body":"missing credential"}),
    ))
    .await;
    let source = &addressed["results"][0]["node_id"];
    tokio::time::timeout(std::time::Duration::from_secs(12),async{
        loop{
            let result=f.rpc("plugin.query",json!({"plugin_id":"plug.subscriptions","name":"deliveries","params":{"node_id":source}})).await;
            if let Some(row)=result["deliveries"].as_array().and_then(|r|r.first()){
                assert_eq!(row["status"],"unroutable");assert_eq!(row["reason"],"credential_missing");assert_eq!(row["subscriber_id"],missing);break
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }).await.unwrap();
    let all=f.rpc("plugin.query",json!({"plugin_id":"plug.subscriptions","name":"deliveries","params":{"thread_id":thread}})).await;
    assert_eq!(all["deliveries"].as_array().unwrap().len(), 2);
    assert_eq!(
        fs::read_to_string(&log_file)
            .unwrap_or_default()
            .matches("send --no-wait --behavior queue")
            .count(),
        usize::from(with_provider)
    );
    record_query(
        &f,
        &mut examples,
        "plug.subscriptions",
        "list",
        json!({"include_paused":true}),
    )
    .await;
    if with_provider && let Some(path) = std::env::var_os("PLUG_TEST_WIRE_PATH") {
        fs::write(path, serde_json::to_vec_pretty(&examples).unwrap()).unwrap();
    }
}

async fn record_query(
    f: &Fixture,
    examples: &mut Vec<Value>,
    plugin: &str,
    name: &str,
    params: Value,
) -> Value {
    let request = json!({"jsonrpc":"2.0","id":1,"method":"plugin.query","params":{"plugin_id":plugin,"name":name,"params":params}});
    let response: Value = f
        .client
        .post(f.url("rpc"))
        .header("Plug-RPC", "1")
        .json(&request)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(response.get("error"), None);
    examples.push(json!({"request":request,"response":response}));
    response["result"].clone()
}
