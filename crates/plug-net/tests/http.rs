mod common;
use common::*;
use plug_net::Config;
use plug_std::{crdt::CrdtRoom, surfaces::BUNDLE_CSP};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::time::Duration;

#[tokio::test]
async fn csrf_rpc_envelope_loopback_and_discovery() {
    let f = Fixture::new().await;
    let body = json!({"jsonrpc":"2.0","id":"missing","method":"space.meta"});
    let r = f
        .client
        .post(f.url("rpc"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let rejected: Value = r.json().await.unwrap();
    assert_eq!(rejected["id"], "missing");
    assert_eq!(rejected["error"]["data"]["code"], "forbidden");
    let health: Value = f
        .client
        .get(format!("{}/healthz", f.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        health,
        json!({"ok":true,"version":"2.0.0","driver":"sqlite","spaces":["test-space"]})
    );
    let spaces = format!("{}/v1/spaces", f.base);
    let found: Value = f
        .client
        .get(&spaces)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        found["spaces"][0],
        json!({"space_id":"test-space","head_rev":0,"ontology_rev":1})
    );
    assert_eq!(
        f.client
            .get(&spaces)
            .bearer_auth("invalid")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        f.client
            .get(&spaces)
            .header("Host", "remote.example")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let closed = Fixture::start(Config::default()).await;
    assert_eq!(
        closed
            .client
            .get(format!("{}/v1/spaces", closed.base))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let notification = f
        .client
        .post(f.url("rpc"))
        .header("Plug-RPC", "1")
        .json(&json!({"jsonrpc":"2.0","method":"space.meta"}))
        .send()
        .await
        .unwrap();
    assert_eq!(notification.status(), 204);
}

#[tokio::test]
async fn minted_principal_cookie_revalidation_revocation_and_logout() {
    let f = Fixture::new().await;
    let id = f.create_node("human", json!({"active":true})).await;
    let key = f.mint("api:alice", Some(&id)).await;
    let token = key["token"].as_str().unwrap();
    let result = success(f.request("auth.whoami", json!({})).bearer_auth(token)).await;
    assert_eq!(result["principal_node"]["id"], id);
    assert_eq!(result["actor"]["authentication_plugin"], "builtin.api_key");
    let login = || {
        f.client
            .post(f.url("auth/login/token"))
            .json(&json!({"token":token}))
    };
    let (session, who) = cookie(login().send().await.unwrap()).await;
    assert_eq!(who, result);
    let me = |value: &str| f.client.get(f.url("auth/me")).header("Cookie", value);
    let logged: Value = me(&session).send().await.unwrap().json().await.unwrap();
    assert_eq!(logged["authenticated"], true);
    assert_eq!(logged["principal_node"]["id"], id);
    let forged: Value = me(&format!("{session}x"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(forged["authenticated"], false);
    let logout = f
        .client
        .post(f.url("auth/logout"))
        .header("Cookie", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), 200);
    assert!(
        logout.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let signed_out: Value = f
        .client
        .get(f.url("auth/me"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(signed_out, json!({"authenticated":false}));
    let replay: Value = me(&session).send().await.unwrap().json().await.unwrap();
    assert_eq!(replay["authenticated"], false);
    let (session, _) = cookie(login().send().await.unwrap()).await;
    f.rpc(
        "tx.apply",
        json!({"changeset":{"ops":[{"op":"patch_node","target":id,"fields":{"active":false}}]}}),
    )
    .await;
    assert_eq!(me(&session).send().await.unwrap().status(), 403);
    f.rpc("auth.api_key.revoke", json!({"prefix":key["prefix"]}))
        .await;
    let revoked: Value = me(&session).send().await.unwrap().json().await.unwrap();
    assert_eq!(revoked["authenticated"], false);
    assert_eq!(login().send().await.unwrap().status(), 401);
}

#[tokio::test]
async fn graph_queries_edges_history_and_idempotency() {
    let f = Fixture::new().await;
    let p = json!({"changeset":{"ops":[
        {"op":"create_node","node_type":"task","temp_key":"$a","fields":{"body":"A"}},
        {"op":"create_node","node_type":"task","temp_key":"$b","fields":{"body":"B"}},
        {"op":"link_edge","from":"$a","kind":"links","to":{"kind":"local","value":"$b"}}
    ]}});
    let first = success(
        f.request("tx.apply", p.clone())
            .header("Idempotency-Key", "write-graph-1"),
    )
    .await;
    let mut with_key = p.clone();
    with_key["idempotency_key"] = json!("write-graph-1");
    let replay = success(
        f.request("tx.apply", with_key.clone())
            .header("Idempotency-Key", "write-graph-1"),
    )
    .await;
    assert_eq!(replay["replayed"], true);
    assert_eq!(first["revision"], replay["revision"]);
    let conflict = envelope(
        f.request("tx.apply", with_key)
            .header("Idempotency-Key", "different-key"),
    )
    .await;
    assert_eq!(conflict["error"]["data"]["code"], "invalid_request");
    let a = &first["results"][0]["node_id"];
    let b = &first["results"][1]["node_id"];
    assert_eq!(
        f.rpc("node.get", json!({"node_id":a})).await["fields"]["body"],
        "A"
    );
    let page = f
        .rpc("node.query", json!({"node_type":"task","limit":1}))
        .await;
    assert_eq!(page["nodes"].as_array().unwrap().len(), 1);
    assert!(!page["next_cursor"].is_null());
    let next = f
        .rpc(
            "node.query",
            json!({"node_type":"task","limit":1,"cursor":page["next_cursor"]}),
        )
        .await;
    assert_ne!(page["nodes"][0]["id"], next["nodes"][0]["id"]);
    assert_eq!(
        f.rpc("node.query", json!({"node_type":"task","count_only":true}))
            .await["count"],
        2
    );
    let out = f
        .rpc(
            "edge.list",
            json!({"node_id":a,"direction":"out","kind":"links"}),
        )
        .await;
    assert_eq!(out["edges"][0]["from"], *a);
    assert_eq!(
        out,
        f.rpc(
            "edge.list",
            json!({"node_id":b,"direction":"in","kind":"links"})
        )
        .await
    );
    let key = f.mint("reader", None).await;
    let filtered = success(
        f.request("edge.list", json!({"node_id":a,"direction":"out"}))
            .bearer_auth(key["token"].as_str().unwrap()),
    )
    .await;
    assert_eq!(filtered["edges"], json!([]));
    assert_eq!(
        out,
        f.rpc(
            "edge.list_batch",
            json!({"node_ids":[a, b, a],"direction":"out","kind":"links"})
        )
        .await
    );
    assert_eq!(
        out,
        f.rpc(
            "edge.list_batch",
            json!({"node_ids":[b, a],"direction":"in","kind":"links"})
        )
        .await
    );
    let filtered_batch = success(
        f.request("edge.list_batch", json!({"node_ids":[a, b],"direction":"out"}))
            .bearer_auth(key["token"].as_str().unwrap()),
    )
    .await;
    assert_eq!(filtered_batch["edges"], json!([]));
    assert_eq!(
        f.rpc("history.list", json!({"limit":1})).await["entries"][0]["rev"],
        first["revision"]
    );
}

#[tokio::test]
async fn history_query_wire_shape_and_actor_filtered_pages() {
    let f = Fixture::new().await;
    let viewer = f.mint("reader", None).await;
    let commit = f.rpc("tx.apply",json!({"changeset":{"ops":[
        {"op":"create_node","node_type":"task","temp_key":"$a","fields":{"body":"first-value"}},
        {"op":"create_node","node_type":"task","temp_key":"$b"},
        {"op":"link_edge","kind":"links","from":"$a","to":{"kind":"local","value":"$b"}}
    ]}})).await;
    let hidden = f
        .create_node("secret", json!({"label":"hidden-value"}))
        .await;
    let (a, b) = (
        &commit["results"][0]["node_id"],
        &commit["results"][1]["node_id"],
    );
    let params = json!({"node_ids":[b],"kinds":["node:task","edge:links:linked"],"limit":1});
    let p = f.rpc("history.query", params.clone()).await;
    let entry = &p["entries"][0];
    assert_eq!(
        entry["changes"],
        json!([
            {"kind":"node:task:created","op":"created","node_id":b,"node_type":"task","changed_fields":[]},
            {"kind":"edge:links:linked","op":"linked","from":a,"edge_kind":"links","to":{"kind":"local","value":b},"changed_props":[]}
        ])
    );
    assert_eq!(p["incarnation"], commit["incarnation"]);
    assert_eq!(p["head_rev"], commit["revision"].as_u64().unwrap() + 1);
    assert_eq!(p["next_before_rev"], commit["revision"]);
    assert_eq!(p["scan_limit_reached"], false);
    assert!(entry["timestamp_ms"].is_number());
    assert_eq!(entry["actor_id"], "local:anonymous");
    assert_eq!(entry["ontology_rev"], 1);
    let restricted = |method, params| {
        f.request(method, params)
            .bearer_auth(viewer["token"].as_str().unwrap())
    };
    let visible = success(restricted("history.query", params)).await;
    assert_eq!(
        visible["entries"][0]["changes"].as_array().unwrap().len(),
        1
    );
    let none = success(restricted("history.query", json!({"node_ids":[hidden]}))).await;
    assert_eq!(none["entries"], json!([]));
    let list = success(restricted(
        "history.list",
        json!({"after_rev":commit["revision"]}),
    ))
    .await;
    assert_eq!(list, json!({"entries":[]}));
    let bad = envelope(f.request("history.query", json!({"before_rev":"oops"}))).await;
    assert_eq!(bad["error"]["data"]["code"], "invalid_request");
}

#[tokio::test]
async fn plugin_transitions_leases_crdt_and_ontology_rail() {
    let f = Fixture::new().await;
    let node = f.create_node("task", json!({"body":"Draft"})).await;
    let p = json!({"node_id":node});
    let actions = f.rpc("node.actions", p.clone()).await;
    assert!(
        actions["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["action"] == "finish")
    );
    let lease = success(f.command("std.work_lease", "lease.claim", p.clone())).await;
    assert_eq!(
        f.rpc("lease.for_commit", json!({"commit":lease})).await["lease"]["node_id"],
        node
    );
    assert_eq!(
        f.rpc("lease.get", p.clone()).await["lease"]["holder"],
        "local:anonymous"
    );
    assert_eq!(
        f.rpc("lease.list", json!({})).await["leases"][0]["node_id"],
        node
    );
    success(f.command(
        "std.state_machine",
        "transition",
        json!({"node_id":node,"action":"finish"}),
    ))
    .await;
    assert_eq!(
        f.rpc("node.get", p.clone()).await["fields"]["state"],
        "done"
    );
    let crdt = json!({"node_id":node,"field":"body"});
    let snapshot: Vec<u8> =
        serde_json::from_value(f.rpc("crdt.snapshot", crdt.clone()).await["snapshot"].clone())
            .unwrap();
    let mut room = CrdtRoom::from_snapshot(&snapshot).unwrap();
    room.reconcile_plain_text("Edited").unwrap();
    success(f.command(
        "std.crdt",
        "crdt.apply_update",
        json!({"node_id":node,"field":"body","update":room.export_snapshot()}),
    ))
    .await;
    let saved: Vec<u8> =
        serde_json::from_value(f.rpc("crdt.snapshot", crdt).await["snapshot"].clone()).unwrap();
    assert_eq!(
        CrdtRoom::from_snapshot(&saved).unwrap().plain_text(),
        "Edited"
    );
    let mut doc = f.rpc("space.ontology", json!({})).await;
    doc["node_types"]["note"] = json!({"display_name":"Note"});
    let plan = f.rpc("rail.plan", json!({"candidate_ontology":doc})).await;
    f.rpc(
        "rail.apply",
        json!({"plan":plan,"idempotency_key":"rail-apply-1"}),
    )
    .await;
    assert_eq!(f.rpc("space.meta", json!({})).await["ontology_rev"], 2);
    assert!(
        f.rpc("space.ontology", json!({"version":1})).await["node_types"]
            .get("note")
            .is_none()
    );
}

#[tokio::test]
async fn authenticated_blob_roundtrip_and_pinned_inline_bundle_policy() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ring::digest;
    let f = Fixture::new().await;
    let js = "\n  const label = 'π';\r\n";
    let css = "body { color: navy; }";
    let hash = |s: &str| STANDARD.encode(digest::digest(&digest::SHA256, s.as_bytes()));
    let rich = format!(
        "<!doctype html><!-- <script>ignored</script> --><STYLE>{css}</STYLE><script data-info='a>b'>{js}</script>"
    );
    for (html, policy) in [
        ("<p>Hello</p>".to_string(), BUNDLE_CSP.to_string()),
        (
            rich,
            format!(
                "sandbox allow-scripts; default-src 'none'; script-src 'self' 'sha256-{}'; style-src 'self' 'sha256-{}'; img-src 'self' data:; connect-src 'none'; form-action 'none'",
                hash(js),
                hash(css)
            ),
        ),
    ] {
        let response = f
            .client
            .post(f.url("blobs"))
            .header("Content-Type", "application/octet-stream")
            .body(html.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let blob: Value = response.json().await.unwrap();
        assert_eq!(blob["size_bytes"], html.len());
        assert_eq!(
            blob["digest"],
            plug_model::Digest::of_bytes(html.as_bytes()).to_hex()
        );
        let url = f.url(&format!("blobs/{}", blob["digest"].as_str().unwrap()));
        let download = f.client.get(&url).send().await.unwrap();
        assert!(
            download.headers()["cache-control"]
                .to_str()
                .unwrap()
                .contains("immutable")
        );
        assert_eq!(download.bytes().await.unwrap().as_ref(), html.as_bytes());
        assert_eq!(
            f.client
                .get(&url)
                .bearer_auth("bogus")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        let commit=success(f.command("std.surfaces","surface.upsert",json!({"surface_kind":"bundle","entry_path":"index.html","blob_digest":blob["digest"],"bridge_methods":["node.query"]}))).await;
        let node = &commit["results"][0]["node_id"];
        assert_eq!(
            f.rpc("node.get", json!({"node_id":node})).await["fields"]["csp_policy"],
            BUNDLE_CSP
        );
        let res = f
            .client
            .get(f.url(&format!("surfaces/{}/bundle", node.as_str().unwrap())))
            .send()
            .await
            .unwrap();
        assert_eq!(res.headers()["content-security-policy"], policy);
        assert_eq!(res.headers()["x-content-type-options"], "nosniff");
        assert_eq!(res.headers()["referrer-policy"], "no-referrer");
        assert_eq!(res.text().await.unwrap(), html);
    }
}

async fn event(response: &mut reqwest::Response, buffer: &mut String) -> Value {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(end) = buffer.find("\n\n") {
                let frame = buffer[..end].to_owned();
                buffer.drain(..end + 2);
                if frame.starts_with(':') {
                    continue;
                }
                assert!(frame.lines().any(|l| l == "event: commit"));
                let data = frame
                    .lines()
                    .find_map(|l| l.strip_prefix("data: "))
                    .unwrap();
                let entry: Value = serde_json::from_str(data).unwrap();
                assert!(frame.lines().any(|l| l == format!("id: {}", entry["rev"])));
                return entry;
            }
            let chunk = response.chunk().await.unwrap().expect("SSE ended");
            buffer.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    })
    .await
    .expect("SSE event timeout")
}

#[tokio::test]
async fn sse_catchup_and_live_delivery_filter_every_revision() {
    let f = Fixture::new().await;
    let key = f.mint("reader", None).await;
    let start = f.rpc("space.meta", json!({})).await["head_rev"]
        .as_u64()
        .unwrap();
    f.create_node("secret", json!({"label":"forbidden-catchup"}))
        .await;
    let public = f
        .create_node("task", json!({"body":"visible-catchup"}))
        .await;
    let mut stream = f
        .client
        .get(f.url(&format!("events?after_rev={start}")))
        .bearer_auth(key["token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(stream.headers()["content-type"], "text/event-stream");
    let mut buffer = String::new();
    let hidden = event(&mut stream, &mut buffer).await;
    assert_eq!(hidden["node_diffs"], json!([]));
    assert_eq!(hidden["rev"], start + 1);
    assert_eq!(hidden["redacted"], true);
    assert_eq!(hidden["timestamp_ms"], 0);
    assert_eq!(hidden["actor_id"], "system:redacted");
    assert_eq!(
        event(&mut stream, &mut buffer).await["node_diffs"][0]["node_id"],
        public
    );
    f.create_node("secret", json!({"label":"forbidden-live"}))
        .await;
    let hidden = event(&mut stream, &mut buffer).await;
    assert_eq!(hidden["node_diffs"], json!([]));
    assert!(!hidden.to_string().contains("forbidden-live"));
    let another = f.create_node("task", json!({"body":"visible-live"})).await;
    assert_eq!(
        event(&mut stream, &mut buffer).await["node_diffs"][0]["node_id"],
        another
    );
    f.rpc("tx.apply",json!({"changeset":{"ops":[{"op":"link_edge","from":public,"kind":"links","to":{"kind":"local","value":another}}]}})).await;
    assert_eq!(
        event(&mut stream, &mut buffer).await["edge_diffs"],
        json!([])
    );
    f.rpc("auth.api_key.revoke", json!({"prefix":key["prefix"]}))
        .await;
    assert!(
        tokio::time::timeout(Duration::from_secs(10), stream.chunk())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn web_dir_serves_assets_and_client_routes_and_preserves_api_404() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("assets")).unwrap();
    std::fs::write(dir.path().join("index.html"), "<main>Shell</main>").unwrap();
    std::fs::write(dir.path().join("assets/app.js"), "export {}").unwrap();
    let f = Fixture::start(Config {
        web_dir: Some(dir.path().into()),
        ..Default::default()
    })
    .await;
    for route in ["/", "/spaces/some/task"] {
        assert_eq!(
            f.client
                .get(format!("{}{route}", f.base))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "<main>Shell</main>"
        );
    }
    assert_eq!(
        f.client
            .get(format!("{}/assets/app.js", f.base))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "export {}"
    );
    assert_eq!(
        f.client
            .get(format!("{}/v1/missing", f.base))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
}

mod passkey;

#[tokio::test]
async fn configured_oidc_issuer_can_establish_a_principal_session() {
    use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, encode};
    use plug_plugin_api::{Clock, SystemClock};
    use plug_std::auth::OidcJwtAuthPlugin;
    use std::sync::Arc;
    let issuer = "https://id.example";
    let audience = "plug";
    let signing_key =
        ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
            .unwrap();
    let secret = ring::hmac::sign(&signing_key, b"http integration test");
    let verifier = OidcJwtAuthPlugin::new(
        issuer,
        audience,
        Algorithm::HS256,
        DecodingKey::from_secret(secret.as_ref()),
        Arc::new(SystemClock),
    )
    .unwrap();
    let f = Fixture::start(Config {
        allow_anonymous_loopback: true,
        bearer_verifiers: vec![Arc::new(verifier)],
        ..Default::default()
    })
    .await;
    f.create().await;
    let node = f.create_node("human", json!({"active":true})).await;
    success(f.command("std.principals", "bind_credential", json!({"inner_plugin_id":"builtin.oidc","actor_id":format!("oidc:{issuer}|user"), "node_id":node}))).await;
    let claims = json!({"iss":issuer,"sub":"user","aud":audience,"exp":SystemClock.now_ms()/1000+300,"human_presence_verified":true});
    let token = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_ref()),
    )
    .unwrap();
    let (ticket, who) = cookie(
        f.client
            .post(f.url("auth/login/token"))
            .json(&json!({"token":token}))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(who["principal_node"]["id"], node);
    let me: Value = f
        .client
        .get(f.url("auth/me"))
        .header("cookie", ticket)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me["actor"]["authentication_plugin"], "builtin.oidc");
    assert!(
        me["actor"]["claims"]
            .get("human_presence_verified")
            .is_none()
    );
}

#[tokio::test]
async fn plugin_extensions_use_authenticated_space_and_guard_post_dispatch() {
    use plug_model::ApiError;
    use plug_net::{PluginExtension, PluginQueryContext, PluginRequestContext};

    struct Echo;
    #[async_trait::async_trait]
    impl PluginExtension for Echo {
        fn plugin_id(&self) -> &str {
            "test.echo"
        }

        async fn http(&self, ctx: PluginRequestContext<'_>) -> Result<Value, ApiError> {
            Ok(json!({
                "space":ctx.space_id,
                "actor":ctx.actor.id,
                "method":ctx.method.as_str(),
                "path":ctx.path,
                "body":String::from_utf8(ctx.body.to_vec()).unwrap()
            }))
        }
        async fn query(&self, ctx: PluginQueryContext<'_>) -> Result<Value, ApiError> {
            Ok(json!([ctx.actor.id, ctx.space_id, ctx.name, ctx.params]))
        }
    }
    let f = Fixture::start(Config {
        allow_anonymous_loopback: true,
        plugin_extensions: vec![std::sync::Arc::new(Echo)],
        ..Default::default()
    })
    .await;
    f.create().await;
    let cred = f.mint("reader", None).await;
    let token = cred["token"].as_str().unwrap();
    let list = f.url("plugins");
    let path = f.url("plugins/test.echo/nested/item");
    let read = |url: &str| f.client.get(url).bearer_auth(token);
    let write = || f.client.post(&path).bearer_auth(token);
    for url in [&list, &path] {
        assert_eq!(
            f.client
                .get(url)
                .bearer_auth("invalid")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
    }
    assert_eq!(
        read(&list)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap(),
        json!({"plugins":["test.echo"]})
    );
    let get: Value = read(&path).send().await.unwrap().json().await.unwrap();
    assert_eq!(
        get,
        json!({"space":"test-space","actor":"reader","path":"nested/item","method":"GET","body":""})
    );
    assert_eq!(write().send().await.unwrap().status(), 403);
    assert_eq!(
        write()
            .header("Plug-RPC", "1")
            .header("Origin", "https://unrelated.example")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let post: Value = write()
        .header("Plug-RPC", "1")
        .header("Origin", &f.base)
        .body("input")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(post["method"], "POST");
    assert_eq!(post["body"], "input");
    assert_eq!(
        read(&f.url("plugins/absent/info"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let query = |id| {
        f.request(
            "plugin.query",
            json!({"plugin_id":id,"name":"items","params":{"limit":2}}),
        )
        .bearer_auth(token)
    };
    assert_eq!(
        success(query("test.echo")).await,
        json!(["reader","test-space","items",{"limit":2}])
    );
    assert_eq!(
        envelope(query("absent")).await["error"]["data"]["code"],
        "not_found"
    );
}
