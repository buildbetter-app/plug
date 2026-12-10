mod support;
use plug_cli::{ClientError, PlugClient, client::NodeQuery};
use plug_model::{ChangeSet, Digest, ErrorCode};
use serde_json::{Value, json};
use std::{fs, process::Command};
use support::*;

fn client(m: &Mock) -> PlugClient {
    PlugClient::new(&m.url, "test-space", Some("secret".into())).unwrap()
}
fn error(retry: bool) -> Value {
    json!({"code":"write_conflict","message":"busy","hint":"read again","retryable":retry,"retry_after_ms":1,"details":{"rev":7}})
}

#[tokio::test]
async fn keyed_retry_keeps_envelope_and_headers() {
    let m = Mock::new(vec![Reply::Error(200, error(true)), ok(json!(7))]).await;
    let result = client(&m)
        .with_idempotency_key("stable-123")
        .tx_apply(json!({"ops":[]}), false)
        .await
        .unwrap();
    assert_eq!(result, 7);
    let calls = m.finish();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].bytes, calls[1].bytes);
    for call in calls {
        call.rpc("tx.apply", json!({"changeset":{"ops":[]},"dry_run":false}));
        assert_eq!(call.headers["authorization"], "Bearer secret");
        assert_eq!(call.headers["idempotency-key"], "stable-123");
    }
}

#[tokio::test]
async fn unkeyed_write_preserves_structured_error_without_retry() {
    let m = Mock::new(vec![Reply::Error(503, error(true))]).await;
    let Err(ClientError::Api(e)) = client(&m).plugin_command("p", "go", json!({}), false).await
    else {
        panic!("expected ApiError")
    };
    assert_eq!(e.code, ErrorCode::WriteConflict);
    assert_eq!(e.message, "busy");
    assert_eq!(e.hint.as_deref(), Some("read again"));
    assert!(e.retryable);
    assert_eq!(e.details, Some(json!({"rev":7})));
    assert_eq!(m.finish().len(), 1);
}

#[tokio::test]
async fn read_retries_503_without_credentials_and_stops_after_three_attempts() {
    let replies = (0..3)
        .map(|_| Reply::Raw(503, "text/plain", b"maintenance".to_vec()))
        .collect();
    let m = Mock::new(replies).await;
    let c = PlugClient::new(&m.url, "test-space", None).unwrap();
    assert!(matches!(c.space_meta().await,Err(ClientError::Http(s)) if s.as_u16()==503));
    let calls = m.finish();
    assert_eq!(calls.len(), 3);
    assert!(
        calls
            .iter()
            .all(|call| !call.headers.contains_key("authorization")
                && !call.headers.contains_key("idempotency-key"))
    );
}

#[tokio::test]
async fn mismatched_success_id_is_a_protocol_error() {
    let m = Mock::new(vec![Reply::Raw(
        200,
        "application/json",
        br#"{"jsonrpc":"2.0","id":0,"result":"wrong request"}"#.to_vec(),
    )])
    .await;
    assert!(matches!(
        client(&m).whoami().await,
        Err(ClientError::Protocol(_))
    ));
    m.finish();
}

#[tokio::test]
async fn rpc_read_helpers_preserve_opaque_values_and_optional_fields() {
    let m = Mock::new((0..9).map(|_| ok(Value::Null)).collect()).await;
    let c = client(&m);
    c.space_ontology(Some(3)).await.unwrap();
    c.node_get(TASK).await.unwrap();
    c.node_query(NodeQuery {
        node_type: Some("task"),
        index_name: Some("idx"),
        index_prefix: Some(&[0, 255]),
        cursor: Some(&json!({"key":"abc"})),
        limit: Some(7),
        count_only: Some(true),
    })
    .await
    .unwrap();
    c.node_actions(TASK).await.unwrap();
    c.edge_list(TASK, "out", None).await.unwrap();
    c.history_list(1, 5).await.unwrap();
    c.crdt_snapshot(TASK, "description").await.unwrap();
    c.lease_get(TASK).await.unwrap();
    c.space_create(json!({"format":2}), Some(json!({"changeset":{"ops":[]}})))
        .await
        .unwrap();
    let calls = m.finish();
    for (call,(method,params)) in calls.iter().zip([
        ("space.ontology",json!({"version":3})),("node.get",json!({"node_id":TASK})),
        ("node.query",json!({"node_type":"task","index_name":"idx","index_prefix":[0,255],"cursor":{"key":"abc"},"limit":7,"count_only":true})),
        ("node.actions",json!({"node_id":TASK})),("edge.list",json!({"node_id":TASK,"direction":"out"})),
        ("history.list",json!({"after_rev":1,"limit":5})),("crdt.snapshot",json!({"node_id":TASK,"field":"description"})),
        ("lease.get",json!({"node_id":TASK})),("space.create",json!({"space_id":"test-space","ontology":{"format":2},"bootstrap":{"changeset":{"ops":[]}}}))
    ]) {call.rpc(method,params);}
}

#[tokio::test]
async fn blob_download_transports_raw_bytes() {
    let data = vec![1, 0, 255, 10];
    let digest = Digest::of_bytes(&data);
    let m = Mock::new(vec![Reply::Raw(
        200,
        "application/octet-stream",
        data.clone(),
    )])
    .await;
    assert_eq!(
        client(&m).download_blob(digest).await.unwrap().as_ref(),
        data
    );
    let calls = m.finish();
    assert_eq!(calls[0].method, "GET");
    assert_eq!(
        calls[0].path,
        format!("/v1/spaces/test-space/blobs/{digest}")
    );
    assert_eq!(calls[0].headers["plug-rpc"], "1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_and_whoami_support_global_options_on_either_side() {
    let m = Mock::new(vec![
        Reply::Raw(
            200,
            "application/json",
            br#"{"ok":true,"driver":"sqlite"}"#.to_vec(),
        ),
        ok(json!({"actor":{"id":"a"}})),
    ])
    .await;
    assert_eq!(m.json(&["health"]), json!({"driver":"sqlite","ok":true}));
    let human = m.output(&[
        "--server", &m.url, "whoami", "--space", "sandbox", "--token", "explicit",
    ]);
    assert!(human.contains("FIELD") && human.contains("actor") && human.contains("a"));
    let calls = m.finish();
    assert_eq!(calls[0].method, "GET");
    assert_eq!(calls[0].path, "/healthz");
    assert_eq!(calls[0].headers["plug-rpc"], "1");
    assert_eq!(calls[0].headers["authorization"], "Bearer test-bearer");
    assert_eq!(calls[1].path, "/v1/spaces/sandbox/rpc");
    assert_eq!(calls[1].headers["authorization"], "Bearer explicit");
    assert_eq!(calls[1].json()["method"], "auth.whoami");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_file_env_and_machine_errors() {
    let m = Mock::new(vec![Reply::Error(403, error(false))]).await;
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token");
    fs::write(&token, "from-file\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_plug"))
        .env_remove("PLUG_TOKEN")
        .env("PLUG_TOKEN_FILE", token)
        .env("PLUG_SPACE", "bb-dev")
        .env("PLUG_SERVER", &m.url)
        .args(["--json", "whoami"])
        .output()
        .unwrap();
    assert!(!out.status.success() && out.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stderr).unwrap()["error"],
        error(false)
    );
    let calls = m.finish();
    assert_eq!(calls[0].path, "/v1/spaces/bb-dev/rpc");
    assert_eq!(calls[0].headers["authorization"], "Bearer from-file");
}

fn node(id: &str, ty: &str, fields: Value) -> Value {
    json!({"id":id,"node_type":ty,"fields":fields})
}
fn page(rows: Vec<Value>) -> Reply {
    ok(json!({"nodes":rows,"next_cursor":null}))
}
fn link(from: &str, kind: &str, to: &str) -> Value {
    json!({"op":"link_edge","from":from,"kind":kind,"to":{"kind":"local","value":to}})
}
fn created(ty: &str, fields: Value) -> Value {
    json!({"op":"create_node","temp_key":"$new","node_type":ty,"fields":fields})
}
fn assert_tx(call: &Call, ops: Vec<Value>, dry: bool) {
    let changeset = json!({"ops":ops});
    serde_json::from_value::<ChangeSet>(changeset.clone()).unwrap();
    call.rpc("tx.apply", json!({"changeset":changeset,"dry_run":dry}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn projects_create_atomically_and_list_across_page_boundaries() {
    let p = node(PROJECT, "project", json!({"name":"Infra"}));
    let m = Mock::new(vec![
        ok(json!({"revision":4})),
        ok(json!({"nodes":[],"next_cursor":"continue"})),
        page(vec![p]),
    ])
    .await;
    assert_eq!(
        m.json(&[
            "project",
            "create",
            "--name",
            "Infra",
            "--parent",
            TASK,
            "--human-manager",
            PROJECT,
            "--agent-manager",
            TASK,
            "--dry-run",
            "--idempotency-key",
            "create-project"
        ])["revision"],
        4
    );
    let table = m.output(&["project", "list"]);
    assert!(table.contains("NAME") && table.contains("Infra") && table.contains(PROJECT));
    let calls = m.finish();
    assert_tx(
        &calls[0],
        vec![
            created("project", json!({"name":"Infra","archived":false})),
            link("$new", "parent_project", TASK),
            link("$new", "human_manager", PROJECT),
            link("$new", "agent_manager", TASK),
        ],
        true,
    );
    assert_eq!(calls[0].headers["idempotency-key"], "create-project");
    calls[1].rpc("node.query", json!({"node_type":"project","limit":100}));
    calls[2].rpc(
        "node.query",
        json!({"node_type":"project","limit":100,"cursor":"continue"}),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_create_by_project_alias_list_filter_and_transition() {
    let p = node(PROJECT, "project", json!({"slug":"ops"}));
    let task = node(TASK, "task", json!({"state":"open","title":"Rust"}));
    let ontology = json!({
        "node_types": {
            "project": {
                "indexes": [
                    {"name":"project_by_slug","keys":["fields.slug"],"unique":true,"sparse":true}
                ]
            }
        }
    });
    let m = Mock::new(vec![
        Reply::Error(200, json!({"code":"not_found","message":"project not found","retryable":false})),
        ok(ontology),
        page(vec![p]),
        ok(json!({"revision":5})),
        page(vec![
            task.clone(),
            node("z", "task", json!({"state":"done"})),
        ]),
        ok(json!({"edges":[{"from":TASK}]})),
        ok(json!({"revision":6})),
    ])
    .await;
    m.json(&[
        "task",
        "create",
        "--project",
        "ops",
        "--title",
        "Rust",
        "--kind",
        "bug",
        "--priority",
        "0",
        "--label",
        "a",
        "--label",
        "b",
        "--description",
        "d",
        "--milestone",
        TASK,
        "--owner",
        PROJECT,
    ]);
    assert_eq!(
        m.json(&["task", "list", "--project", PROJECT, "--state", "open"]),
        json!([task])
    );
    m.json(&[
        "task",
        "transition",
        TASK,
        "start",
        "--reason",
        "go",
        "--patch",
        r#"{"priority":1}"#,
    ]);
    let calls = m.finish();
    calls[0].rpc("node.get", json!({"node_id":"ops"}));
    calls[1].rpc("space.ontology", json!({}));
    calls[2].rpc("node.query",json!({"node_type":"project","index_name":"project_by_slug","index_prefix":[48,111,112,115,0,0],"limit":1}));
    assert_tx(
        &calls[3],
        vec![
            created(
                "task",
                json!({"title":"Rust","kind":"bug","priority":0,"labels":["a","b"],"description":"d","state":"open"}),
            ),
            link("$new", "in_project", PROJECT),
            link("$new", "in_milestone", TASK),
            link("$new", "owned_by", PROJECT),
        ],
        false,
    );
    calls[5].rpc(
        "edge.list",
        json!({"node_id":PROJECT,"direction":"in","kind":"in_project"}),
    );
    calls[6].plugin(
        "std.state_machine",
        "transition",
        json!({"node_id":TASK,"action":"start","reason":"go","patch_fields":{"priority":1}}),
        false,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ready_excludes_other_projects_active_blockers_and_leases_before_limit() {
    let dataset = ["leased", "blocked", "free", "elsewhere", "done"]
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            node(
                id,
                "task",
                json!({"state":if id=="done" {"done"} else {"open"},"priority":i}),
            )
        })
        .collect();
    let m = Mock::new(vec![
        page(dataset),
        ok(json!({"leases":[{"node_id":"leased"}]})),
        ok(json!({"edges":[{"from":"leased"},{"from":"free"},{"from":"blocked"}]})),
        ok(json!({"edges":[{"from":"leased"}]})),
        ok(json!({"edges":[{"from":"done"}]})),
    ])
    .await;
    let result = m.json(&["ready", "--project", PROJECT, "--limit", "1"]);
    assert_eq!(result.as_array().unwrap().len(), 1);
    assert_eq!(result[0]["id"], "free");
    let calls = m.finish();
    calls[1].rpc("lease.list", json!({}));
    calls[3].rpc(
        "edge.list",
        json!({"node_id":"blocked","direction":"in","kind":"blocks"}),
    );
    calls[4].rpc(
        "edge.list",
        json!({"node_id":"free","direction":"in","kind":"blocks"}),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claim_and_claim_next_use_transactional_selection_and_resolve_commit() {
    let commit = json!({"revision":9});
    let m = Mock::new(vec![
        ok(json!({"revision":8})),
        ok(commit.clone()),
        ok(json!({"lease":{"node_id":TASK}})),
    ])
    .await;
    m.json(&[
        "claim",
        TASK,
        "--worktree",
        "wt",
        "--label",
        "lane",
        "--branch",
        "feature",
        "--ttl-ms",
        "30000",
    ]);
    assert_eq!(
        m.json(&["claim-next", "--project", PROJECT])["lease"]["node_id"],
        TASK
    );
    let calls = m.finish();
    calls[0].plugin("std.work_lease","lease.claim",json!({"node_id":TASK,"worktree":"wt","agent_label":"lane","branch":"feature","ttl_ms":30000}),false);
    calls[1].plugin(
        "std.work_lease",
        "lease.claim_next",
        json!({"node_type":"task","state":"open","edge_kind":"in_project","edge_to":PROJECT}),
        false,
    );
    calls[2].rpc("lease.for_commit", json!({"commit":commit}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_create_and_obligation_voting() {
    let m = Mock::new(vec![ok(json!(1)), ok(json!(2)), ok(json!(3))]).await;
    m.json(&[
        "release",
        "create",
        "--version",
        "v1",
        "--env",
        "production",
        "--sha",
        "abcdef",
        "--promoted-from",
        TASK,
        "--owner",
        PROJECT,
    ]);
    m.json(&[
        "obligation",
        "open",
        TASK,
        "--policy",
        "code_review",
        "--digest",
        "hash",
    ]);
    m.json(&[
        "obligation",
        "attest",
        PROJECT,
        "--epoch",
        "3",
        "--outcome",
        "approve",
        "--evidence",
        "https://example.test/log",
    ]);
    let calls = m.finish();
    assert_tx(
        &calls[0],
        vec![
            created(
                "release",
                json!({"version":"v1","environment":"production","git_sha":"abcdef","state":"draft"}),
            ),
            link("$new", "promoted_from", TASK),
            link("$new", "owned_by", PROJECT),
        ],
        false,
    );
    calls[1].plugin(
        "std.obligations",
        "obligation.open",
        json!({"target_id":TASK,"policy_key":"code_review","sealed_digest":"hash"}),
        false,
    );
    calls[2].plugin("std.obligations","obligation.attest",json!({"obligation_id":PROJECT,"expected_epoch":3,"outcome":"approve","evidence_uri":"https://example.test/log"}),false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_attach_and_surface_bundle_use_exact_bytes_and_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ui.html");
    let data = b"<html>demo\n</html>";
    fs::write(&path, data).unwrap();
    let file = path.to_str().unwrap();
    let digest = Digest::of_bytes(data);
    let upload = || {
        Reply::Raw(
            200,
            "application/json",
            serde_json::to_vec(&json!({"digest":digest,"size_bytes":data.len()})).unwrap(),
        )
    };
    let m = Mock::new(vec![upload(), ok(json!(4)), upload(), ok(json!(5))]).await;
    m.json(&[
        "attach",
        TASK,
        "--file",
        file,
        "--kind",
        "report",
        "--media-type",
        "text/html",
        "--summary",
        "result",
    ]);
    m.json(&[
        "surface",
        "upsert-bundle",
        "--file",
        file,
        "--target",
        PROJECT,
        "--bridge-methods",
        "node.get,node.query",
    ]);
    let calls = m.finish();
    for i in [0, 2] {
        assert_eq!(calls[i].path, "/v1/spaces/test-space/blobs");
        assert_eq!(calls[i].method, "POST");
        assert_eq!(calls[i].headers["content-type"], "application/octet-stream");
        assert_eq!(calls[i].headers["plug-rpc"], "1");
        assert_eq!(calls[i].bytes.as_ref(), data);
    }
    calls[1].plugin("std.artifacts","artifact.attach",json!({"target_id":TASK,"kind":"report","media_type":"text/html","summary":"result","size_bytes":data.len(),"blob_digest":digest}),false);
    calls[3].plugin("std.surfaces","surface.upsert",json!({"surface_kind":"bundle","scope_id":PROJECT,"entry_path":"index.html","bridge_methods":["node.get","node.query"],"blob_digest":digest}),false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dry_run_never_uploads_or_sends_unsupported_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sample");
    fs::write(&path, b"hello").unwrap();
    let m = Mock::new(vec![]).await;
    assert_eq!(
        m.json(&[
            "--dry-run",
            "attach",
            TASK,
            "--file",
            path.to_str().unwrap(),
            "--kind",
            "file"
        ])["upload"]["size_bytes"],
        5
    );
    for args in [
        vec!["auth", "revoke", "abc", "--dry-run"],
        vec!["rail", "apply", "--plan", "absent", "--dry-run"],
        vec!["space", "create", "--ontology", "absent", "--dry-run"],
    ] {
        assert!(!m.run(&args).status.success());
    }
    assert!(m.finish().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rail_plan_file_round_trips_unmodified_into_apply() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("ontology.json");
    let out = dir.path().join("plan.json");
    fs::write(&input, r#"{"version":1}"#).unwrap();
    let plan = json!({"plan_digest":"example","candidate_ontology":{"version":1},"valid":true});
    let m = Mock::new(vec![ok(plan.clone()), ok(json!({"revision":6}))]).await;
    assert_eq!(
        m.json(&[
            "rail",
            "plan",
            "--ontology",
            input.to_str().unwrap(),
            "--out",
            out.to_str().unwrap()
        ]),
        plan
    );
    m.json(&["rail", "apply", "--plan", out.to_str().unwrap()]);
    let calls = m.finish();
    calls[0].rpc("rail.plan", json!({"candidate_ontology":{"version":1}}));
    calls[1].rpc("rail.apply", json!({"plan":plan}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mint_with_expiry_and_action_ceiling_then_revoke() {
    let m = Mock::new(vec![
        ok(json!({"prefix":"pk","token":"minted"})),
        ok(json!({"revoked":true})),
    ])
    .await;
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    let earliest = now() + 5000;
    assert_eq!(
        m.json(&[
            "auth",
            "mint",
            "--actor",
            "a",
            "--principal",
            PROJECT,
            "--ttl-ms",
            "5000",
            "--actions",
            "node.get,node.query"
        ])["token"],
        "minted"
    );
    let latest = now() + 5000;
    m.json(&["auth", "revoke", "pk"]);
    let calls = m.finish();
    let expiry = calls[0].json()["params"]["caveats"]["expires_at_ms"]
        .as_u64()
        .unwrap();
    assert!((earliest..=latest).contains(&expiry));
    calls[0].rpc("auth.api_key.mint",json!({"actor_id":"a","principal_node_id":PROJECT,"caveats":{"expires_at_ms":expiry,"allowed_actions":["node.get","node.query"]}}));
    calls[1].rpc("auth.api_key.revoke", json!({"prefix":"pk"}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_snapshot_at_head_and_follow_fragmented_sse_as_ndjson() {
    let sse = ": keepalive\r\n\r\nid: 9\r\nevent: commit\r\ndata: {\"rev\":9,\r\ndata: \"note\":\"café\"}\r\n\r\nevent: commit\ndata: {\"rev\":10}\n\n";
    let m = Mock::new(vec![
        ok(json!({"head_rev":8})),
        ok(json!({"entries":[{"rev":8},{"rev":9}]})),
        Reply::Sse(sse.as_bytes().chunks(3).map(|b| b.to_owned()).collect()),
    ])
    .await;
    assert_eq!(m.json(&["events", "--after-rev", "7"]), json!([{"rev":8}]));
    let lines = m.output(&["events", "--json", "--after-rev", "8", "--follow"]);
    let values: Vec<Value> = lines
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(
        values,
        vec![json!({"rev":9,"note":"café"}), json!({"rev":10})]
    );
    let calls = m.finish();
    calls[0].rpc("space.meta", json!({}));
    calls[1].rpc("history.list", json!({"after_rev":7,"limit":100}));
    assert_eq!(
        calls[2].path,
        "/v1/spaces/test-space/events?after_rev=8"
    );
    assert_eq!(calls[2].headers["accept"], "text/event-stream");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parser_rejects_out_of_range_values_before_network_io() {
    let m = Mock::new(vec![]).await;
    for args in [
        vec![
            "task",
            "create",
            "--title",
            "t",
            "--project",
            PROJECT,
            "--priority",
            "5",
        ],
        vec!["claim", TASK, "--ttl-ms", "0"],
        vec!["task", "transition", TASK, "start", "--patch", "bad JSON"],
        vec![
            "release",
            "create",
            "--version",
            "v",
            "--env",
            "other",
            "--sha",
            "a",
        ],
    ] {
        assert_eq!(m.run(&args).status.code(), Some(2));
    }
    assert!(m.finish().is_empty());
}

#[tokio::test]
async fn read_retries_application_error_and_rejects_mismatched_error_envelope() {
    let m = Mock::new(vec![
        Reply::Error(200, error(true)),
        ok(json!({"head_rev":9})),
        Reply::Raw(200, "application/json", serde_json::to_vec(&json!({
            "id":0,"jsonrpc":"2.0","error":{"code":-32000,"message":"wrong request","data":error(true)}
        })).unwrap()),
    ]).await;
    let c = client(&m);
    assert_eq!(c.space_meta().await.unwrap()["head_rev"], 9);
    assert!(matches!(
        c.space_meta().await,
        Err(ClientError::Protocol(_))
    ));
    assert_eq!(m.finish().len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_token_file_overrides_environment_token() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("actor-token");
    fs::write(&path, "chosen\n").unwrap();
    let m = Mock::new(vec![ok(json!({}))]).await;
    m.json(&["whoami", "--token-file", path.to_str().unwrap()]);
    assert_eq!(m.finish()[0].headers["authorization"], "Bearer chosen");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn updates_links_and_milestone_membership_use_model_ops() {
    let m = Mock::new((0..4).map(|_| ok(json!({"revision":12}))).collect()).await;
    m.json(&[
        "milestone",
        "create",
        "--project",
        PROJECT,
        "--name",
        "launch",
        "--due",
        "100",
    ]);
    m.json(&["task", "update", TASK, "--title", "new", "--clear-labels"]);
    m.json(&["task", "link", TASK, PROJECT, "--kind", "in_project"]);
    m.json(&[
        "task",
        "unlink",
        TASK,
        PROJECT,
        "--kind",
        "in_project",
        "--dry-run",
    ]);
    let calls = m.finish();
    assert_tx(
        &calls[0],
        vec![
            created(
                "milestone",
                json!({"name":"launch","due_at_ms":100,"state":"planned"}),
            ),
            link("$new", "in_project", PROJECT),
        ],
        false,
    );
    assert_tx(
        &calls[1],
        vec![json!({"op":"patch_node","target":TASK,"fields":{"title":"new","labels":[]}})],
        false,
    );
    assert_tx(&calls[2], vec![link(TASK, "in_project", PROJECT)], false);
    let mut unlink = link(TASK, "in_project", PROJECT);
    unlink["op"] = json!("unlink_edge");
    assert_tx(&calls[3], vec![unlink], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn comments_open_on_subjects_reply_to_threads_and_list_discussions() {
    let thread = node(PROJECT, "thread", json!({"status":"open"}));
    let m = Mock::new(vec![
        ok(node(TASK, "task", json!({}))),
        ok(json!({})),
        ok(thread.clone()),
        ok(json!({})),
        ok(json!({"edges":[{"from":PROJECT}]})),
        ok(thread.clone()),
    ])
    .await;
    m.json(&["comment", TASK, "--body", "hello"]);
    m.json(&["comment", PROJECT, "--body", "reply"]);
    assert_eq!(m.json(&["threads", TASK]), json!([thread]));
    let calls = m.finish();
    calls[1].plugin(
        "std.threads",
        "thread.open",
        json!({"target_id":TASK,"initial_body":"hello"}),
        false,
    );
    calls[3].plugin(
        "std.threads",
        "thread.reply",
        json!({"thread_id":PROJECT,"body":"reply"}),
        false,
    );
    calls[4].rpc(
        "edge.list",
        json!({"node_id":TASK,"direction":"in","kind":"discusses"}),
    );
    calls[5].rpc("node.get", json!({"node_id":PROJECT}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_calls_preserve_nested_nulls_and_task_alias_lookup_uses_ontology_index() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tx.json");
    let changeset =
        json!({"ops":[{"op":"patch_node","target":TASK,"fields":{"description":null}}]});
    fs::write(&path, serde_json::to_vec(&changeset).unwrap()).unwrap();
    let task = node(TASK, "task", json!({"external_ref":"v1"}));
    let ontology = json!({
        "node_types": {
            "task": {
                "indexes": [
                    {"name":"task_by_external_ref","keys":["fields.external_ref"],"unique":true,"sparse":true}
                ]
            }
        }
    });
    let m = Mock::new(vec![
        ok(json!({})),
        ok(json!({})),
        Reply::Error(200, json!({"code":"not_found","message":"task not found","retryable":false})),
        ok(ontology),
        page(vec![task.clone()]),
    ])
    .await;
    m.json(&["tx", "--file", path.to_str().unwrap(), "--dry-run"]);
    m.json(&["cmd", "example", "foo", "--params", r#"{"any":null}"#]);
    assert_eq!(m.json(&["task", "get", "v1"]), task);
    let calls = m.finish();
    calls[0].rpc("tx.apply", json!({"changeset":changeset,"dry_run":true}));
    calls[1].plugin("example", "foo", json!({"any":null}), false);
    calls[2].rpc("node.get", json!({"node_id":"v1"}));
    calls[3].rpc("space.ontology", json!({}));
    calls[4].rpc("node.query",json!({"node_type":"task","index_name":"task_by_external_ref","index_prefix":[48,118,49,0,0],"limit":1}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mismatched_upload_receipt_prevents_attachment() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("evidence");
    fs::write(&path, b"abc").unwrap();
    let m = Mock::new(vec![Reply::Raw(
        200,
        "application/json",
        serde_json::to_vec(&json!({"digest":Digest::of_bytes(b"xyz"),"size_bytes":3})).unwrap(),
    )])
    .await;
    let out = m.run(&[
        "attach",
        TASK,
        "--file",
        path.to_str().unwrap(),
        "--kind",
        "evidence",
        "--json",
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("receipt differs"));
    assert_eq!(m.finish().len(), 1);
}

#[tokio::test]
async fn sse_yields_before_connection_closes_and_detects_truncated_event() {
    let frame = b"event: commit\ndata: {\"rev\":11}\n\n";
    let m = Mock::new(vec![
        Reply::LiveEvent(frame.to_vec()),
        Reply::Sse(vec![frame[..frame.len() - 1].to_vec()]),
    ])
    .await;
    let c = client(&m);
    let mut live = c.events(10).await.unwrap();
    let result = tokio::time::timeout(std::time::Duration::from_secs(2), live.next_commit())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result, Some(json!({"rev":11})));
    drop(live);
    assert!(matches!(
        c.events(10).await.unwrap().next_commit().await,
        Err(ClientError::Protocol(_))
    ));
    assert_eq!(m.finish().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn global_output_key_and_dry_run_environment_fallbacks() {
    let m = Mock::new(vec![ok(json!({"revision":1}))]).await;
    let out = Command::new(env!("CARGO_BIN_EXE_plug"))
        .env("PLUG_SERVER", &m.url)
        .env_remove("PLUG_TOKEN")
        .env_remove("PLUG_TOKEN_FILE")
        .env("PLUG_SPACE", "test-space")
        .env("PLUG_JSON", "1")
        .env("PLUG_IDEMPOTENCY_KEY", "stable-env")
        .env("PLUG_DRY_RUN", "true")
        .args(["heartbeat", TASK, "--ttl-ms", "100"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        json!({"revision":1})
    );
    let calls = m.finish();
    assert_eq!(calls[0].headers["idempotency-key"], "stable-env");
    calls[0].plugin(
        "std.work_lease",
        "lease.heartbeat",
        json!({"node_id":TASK,"ttl_ms":100}),
        true,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extension_discovery_and_read_only_queries() {
    let m = Mock::new(vec![
        Reply::Raw(200, "application/json", br#"{"plugins":["sample"]}"#.to_vec()),
        ok(json!(42)),
        ok(json!({"mode":"warn"})),
    ]).await;
    assert_eq!(m.json(&["plugin", "list"]), json!({"plugins":["sample"]}));
    assert_eq!(m.json(&["plugin","query","sample","count","--params",r#"{"label":"open"}"#]), json!(42));
    assert_eq!(m.json(&["policy","guide"]), json!({"mode":"warn"}));
    let calls = m.finish();
    assert_eq!(calls[0].method, "GET");
    assert_eq!(calls[0].path, "/v1/spaces/test-space/plugins");
    calls[1].rpc("plugin.query", json!({"plugin_id":"sample","name":"count","params":{"label":"open"}}));
    calls[2].rpc("plugin.query", json!({"plugin_id":"editorial.guard","name":"guide","params":{}}));
}

#[tokio::test]
async fn implicit_space_requires_exactly_one_visible_space() {
    let m = Mock::new(vec![
        Reply::Raw(200, "application/json", br#"{"spaces":[{"space_id":"inventory"}]}"#.to_vec()),
        ok(json!({"head_rev":1})),
        Reply::Raw(200, "application/json", br#"{"spaces":[{"space_id":"one"},{"space_id":"two"}]}"#.to_vec()),
    ]).await;
    let mut client = client(&m);
    client.select_only_space().await.unwrap();
    client.space_meta().await.unwrap();
    assert!(client.select_only_space().await.is_err());
    let calls = m.finish();
    assert_eq!(calls[0].path, "/v1/spaces");
    assert_eq!(calls[1].path, "/v1/spaces/inventory/rpc");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn comment_attachments_use_created_comment_and_distinct_replay_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report.bin");
    fs::write(&path, b"abc").unwrap();
    let digest = Digest::of_bytes(b"abc");
    let upload = || {
        Reply::Raw(
            200,
            "application/json",
            serde_json::to_vec(&json!({"digest":digest,"size_bytes":3})).unwrap(),
        )
    };
    for ty in ["thread", "task"] {
        let m=Mock::new(vec![ok(json!({"node_type":ty})),ok(json!({"results":[{"temp_key":"$thread","node_id":PROJECT},{"temp_key":"$comment","node_id":"comment-id"}]})),
            upload(),ok(json!({})),upload(),ok(json!({}))]).await;
        let result = m.json(&[
            "--idempotency-key",
            "post",
            "comment",
            TASK,
            "--body",
            "Review",
            "--attach",
            path.to_str().unwrap(),
            "--attach",
            path.to_str().unwrap(),
        ]);
        assert_eq!(result["comment_id"], "comment-id");
        let calls = m.finish();
        for i in [3, 5] {
            assert_eq!(
                calls[i].json()["params"]["params"]["target_id"],
                "comment-id"
            );
        }
        assert_ne!(
            calls[3].headers["idempotency-key"],
            calls[5].headers["idempotency-key"]
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_updates_patch_only_named_fields() {
    for (ty, id, flag, field) in [
        ("project", PROJECT, "--status-note", "status_note"),
        ("milestone", TASK, "--summary", "summary"),
    ] {
        let m = Mock::new(vec![
            ok(json!({"id":id,"node_type":ty})),
            ok(json!({"revision":1})),
        ])
        .await;
        m.json(&[ty, "update", id, flag, "Updated"]);
        m.finish()[1].rpc("tx.apply",json!({"changeset":{"ops":[{"op":"patch_node","target":id,"fields":{(field):"Updated"}}]},"dry_run":false}));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn skills_render_and_check_use_live_digest_and_audience() {
    let available = || {
        Reply::Raw(
            200,
            "application/json",
            br#"{"plugins":["plug.skills"]}"#.to_vec(),
        )
    };
    let hash = "a".repeat(64);
    let md = format!("---\nplug_skill_digest: \"{hash}\"\naudience: \"manager\"\n---\n\n# Work\n");
    let m = Mock::new(vec![
        available(),
        ok(json!(md)),
        available(),
        ok(json!(md)),
        available(),
        ok(json!({"skill_digest":hash})),
        available(),
        ok(json!({"skill_digest":"b".repeat(64)})),
        Reply::Raw(200, "application/json", br#"{"plugins":[]}"#.to_vec()),
    ])
    .await;
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("SKILL.md");
    let path = out.to_str().unwrap();
    assert_eq!(m.output(&["skill", "render", "--audience", "manager"]), md);
    m.output(&["skill", "render", "--audience", "manager", "--out", path]);
    assert_eq!(std::fs::read_to_string(path).unwrap(), md);
    assert_eq!(m.json(&["skill", "check", path])["matches"], true);
    assert!(!m.run(&["skill", "check", path]).status.success());
    let absent = m.run(&["skill", "show"]);
    assert!(!absent.status.success());
    assert!(
        String::from_utf8(absent.stderr)
            .unwrap()
            .contains("plug.skills is not installed")
    );
    let calls = m.finish();
    calls[5].rpc("plugin.query",json!({"plugin_id":"plug.skills","name":"render","params":{"audience":"manager","format":"json"}}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decision_choices_batch_dismiss_comment_addressing_and_activity_wire() {
    let m = Mock::new(vec![
        ok(json!({})),
        ok(json!({})),
        ok(node(TASK, "task", json!({}))),
        ok(json!({})),
        ok(node(PROJECT, "thread", json!({}))),
        ok(json!({})),
        ok(json!({})),
    ])
    .await;
    m.json(&[
        "obligation",
        "open",
        TASK,
        "--policy",
        "human_decision",
        "--option",
        "go:Go:Now: today",
        "--option",
        "wait:Wait:Tomorrow",
        "--recommended",
        "wait",
    ]);
    m.json(&[
        "obligation",
        "dismiss",
        "--ids",
        TASK,
        PROJECT,
        "--epoch",
        "2",
        "--reason",
        "duplicate",
        "--note",
        "Repeated",
    ]);
    m.json(&[
        "comment", TASK, "--body", "Question", "--to", TASK, "--to", PROJECT,
    ]);
    m.json(&["comment", PROJECT, "--body", "Local reply", "--plug-only"]);
    m.json(&[
        "activity",
        "--before-rev",
        "21",
        "--limit",
        "5",
        "--kind",
        "node:task:created",
        "--node",
        TASK,
        "--within-root",
        PROJECT,
        "--within-edges",
        "in_project,parent_project",
        "--actor",
        "node:author",
    ]);
    let calls = m.finish();
    calls[0].plugin("std.obligations","obligation.open",json!({"target_id":TASK,"policy_key":"human_decision",
        "response_schema":{"type":"object","required":["choice"],"additionalProperties":false,"properties":{
            "choice":{"type":"string","oneOf":[{"const":"go","title":"Go","description":"Now: today"},{"const":"wait","title":"Wait","description":"Tomorrow","recommended":true}]},"notes":{"type":"string"}}}}),false);
    calls[1].plugin(
        "std.obligations",
        "obligation.dismiss",
        json!({"items":[
        {"obligation_id":TASK,"expected_epoch":2,"reason":"duplicate","note":"Repeated"},
        {"obligation_id":PROJECT,"expected_epoch":2,"reason":"duplicate","note":"Repeated"}]}),
        false,
    );
    calls[3].plugin(
        "std.threads",
        "thread.open",
        json!({"target_id":TASK,"initial_body":"Question","to":[TASK,PROJECT]}),
        false,
    );
    calls[5].plugin(
        "std.threads",
        "thread.reply",
        json!({"thread_id":PROJECT,"body":"Local reply","to":[]}),
        false,
    );
    calls[6].rpc("history.query",json!({"before_rev":21,"limit":5,"kinds":["node:task:created"],"node_ids":[TASK],
        "within":{"root":PROJECT,"edges":["in_project","parent_project"],"max_depth":16},"actor_ids":["node:author"]}));
}
