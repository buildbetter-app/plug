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
        json!(["editorial.guard", "plug.skills"])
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
        json!({"plugins":["editorial.guard","plug.skills","plug.subscriptions"]})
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
async fn paseo_bridge_resolves_fallback_coordinator_and_delivers_with_receipts() {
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

    let f = Fixture::start(
        tmp.path(),
        &[
            "--allow-anonymous-loopback",
            "--no-editorial-guard",
            "--no-subscriptions",
            "--paseo-bin",
            fake_paseo.to_str().unwrap(),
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
    assert_eq!(plugins, json!({"plugins":["paseo.bridge","plug.skills"]}));
    let fragments = f
        .rpc(
            "plugin.query",
            json!({"plugin_id":"plug.skills","name":"fragments","params":{}}),
        )
        .await;
    let rows = fragments.as_array().unwrap();
    assert!(rows.iter().any(|f| f["id"] == "paseo.bridge/routing"));
    assert!(!rows.iter().any(|f| f["id"] == "editorial.guard/writing"));
    let md = f
        .client
        .get(f.url("plugins/plug.skills/render?format=md"))
        .send()
        .await
        .unwrap();
    assert_eq!(md.headers()["content-type"], "text/markdown; charset=utf-8");
    assert!(md.text().await.unwrap().contains("plug_skill_digest:"));

    assert_eq!(
        f.client
            .get(f.url("plugins/editorial.guard/guide"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    // Create DevOps (root) -> Infrastructure (child) -> task -> assigned to offline worker,
    // while DevOps has live coordinator agent_manager!
    let ops = f.create_node("project", json!({"name": "DevOps"})).await;
    let infra = f
        .create_node("project", json!({"name": "Infrastructure"}))
        .await;
    let offline_agent = f
        .create_node(
            "agent",
            json!({"name": "Archived Worker", "paseo_agent_id": "paseo-worker-offline", "active": true}),
        )
        .await;
    let live_coord = f
        .create_node(
            "agent",
            json!({"name": "DevOps Coordinator", "paseo_agent_id": "paseo-coord-live", "active": true}),
        )
        .await;
    let task = f
        .create_node("task", json!({"title": "Upgrade EKS cluster"}))
        .await;

    f.rpc(
        "tx.apply",
        json!({
            "changeset": {
                "ops": [
                    {"op": "link_edge", "from": infra, "kind": "parent_project", "to": {"kind": "local", "value": ops}},
                    {"op": "link_edge", "from": task, "kind": "in_project", "to": {"kind": "local", "value": infra}},
                    {"op": "link_edge", "from": task, "kind": "assigned_to", "to": {"kind": "local", "value": offline_agent}},
                    {"op": "link_edge", "from": ops, "kind": "agent_manager", "to": {"kind": "local", "value": live_coord}}
                ]
            }
        }),
    )
    .await;

    let opened = success(f.command(
        "std.obligations",
        "obligation.open",
        json!({
            "target_id": task,
            "policy_key": "human_decision",
            "prompt": "Ready to upgrade EKS staging cluster from 1.35 to 1.37?"
        }),
    ))
    .await;
    let oid = opened["results"][0]["node_id"].as_str().unwrap();

    // Route should detect primary worker is offline and fall back up parent_project to DevOps Coordinator!
    let route: Value = f
        .client
        .get(f.url(&format!("plugins/paseo.bridge/route/{oid}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(route["available"], true);
    assert_eq!(route["resolution"]["status"], "live");
    assert_eq!(route["resolution"]["fallback_used"], true);
    assert_eq!(route["resolution"]["paseo_agent_id"], "paseo-coord-live");
    assert_eq!(route["resolution"]["agent_name"], "DevOps Coordinator");

    assert_eq!(
        f.rpc(
            "plugin.query",
            json!({"plugin_id":"paseo.bridge","name":"route","params":{"obligation_id":oid}})
        )
        .await,
        route
    );
    let agents = f
        .rpc(
            "plugin.query",
            json!({"plugin_id":"paseo.bridge","name":"agents","params":{}}),
        )
        .await;
    assert_eq!(agents["agents"].as_array().unwrap().len(), 2);
    // Attempting to deliver to the closed agent must fail cleanly (409/412).
    let bad_deliver = f
        .client
        .post(f.url("plugins/paseo.bridge/deliver"))
        .header("Plug-RPC", "1")
        .json(&json!({
            "paseo_agent_id": "paseo-worker-offline",
            "event_kind": "decision_attested",
            "obligation_id": oid,
            "target_node_id": task,
            "decision_label": "Approve"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_deliver.status(), 409);

    // Delivering to the live coordinator succeeds and records a receipt!
    let delivered: Value = f
        .client
        .post(f.url("plugins/paseo.bridge/deliver"))
        .header("Plug-RPC", "1")
        .json(&json!({
            "paseo_agent_id": "paseo-coord-live",
            "event_kind": "decision_attested",
            "obligation_id": oid,
            "target_node_id": task,
            "decision_label": "Approve",
            "note": "Go ahead on staging first"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(delivered["receipt"]["status"], "sent");
    assert_eq!(delivered["receipt"]["agent_name"], "DevOps Coordinator");

    let sent_log = fs::read_to_string(&log_file).unwrap();
    assert!(sent_log.contains("paseo-coord-live"));
    assert!(sent_log.contains("Upgrade EKS cluster"));
    assert!(sent_log.contains("Go ahead on staging first"));

    // Subsequent route query shows the recorded receipt!
    let route_after: Value = f
        .client
        .get(f.url(&format!("plugins/paseo.bridge/route/{oid}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(route_after["deliveries"].as_array().unwrap().len(), 1);
    assert_eq!(route_after["deliveries"][0]["status"], "sent");
}
