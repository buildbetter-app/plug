use plug_migrate_v1::{
    mapper::{Hierarchy, plan},
    v1_source::HttpSource,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
    time::Duration,
};

struct Request {
    line: String,
    headers: BTreeMap<String, String>,
    body: Value,
}
fn mock(replies: Vec<Value>) -> (String, thread::JoinHandle<Vec<Request>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let task = thread::spawn(move || {
        let mut requests = vec![];
        for reply in replies {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut headers = BTreeMap::new();
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h.trim().is_empty() {
                    break;
                }
                let (k, v) = h.split_once(':').unwrap();
                headers.insert(k.to_lowercase(), v.trim().to_string());
            }
            let mut body = vec![
                0;
                headers
                    .get("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0)
            ];
            reader.read_exact(&mut body).unwrap();
            requests.push(Request {
                line,
                headers,
                body: if body.is_empty() {
                    Value::Null
                } else {
                    serde_json::from_slice(&body).unwrap()
                },
            });
            let data = serde_json::to_vec(&reply).unwrap();
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",data.len()).unwrap();
            stream.write_all(&data).unwrap();
        }
        requests
    });
    (format!("http://{addr}"), task)
}
fn rpc(v: Value) -> Value {
    json!({"jsonrpc":"2.0","id":"migration-read","result":v})
}
fn page(rev: u64, rows: Value, cursor: Value) -> Value {
    rpc(json!({"asOf":{"incarnation":"inc-1","revision":rev},"items":rows,"nextCursor":cursor}))
}
fn row(id: &str) -> Value {
    json!({"id":id,"type":"issue","status":"closed","revision":8,"fields":{"title":id,"priority":1},"labels":["kept"]})
}
fn detail(id: &str) -> Value {
    rpc(
        json!({"ref":{"id":id},"revision":8,"body":{"id":id,"status":"closed","metadata":{"beads.source_fields":{"issue_type":"molecule"}},"links":[{"to":{"id":"b"},"kind":"blocks"},{"to":{"id":"b"},"kind":"blocks","targetKind":"external"}],"comments":[{"body":"exact","principal":{"kind":"agent","id":"importer"},"sourceAuthor":"Old Author","sourceTime":"2026-01-01T00:00:00Z"}]}}),
    )
}

#[tokio::test]
async fn pinned_multi_scope_http_export_uses_only_real_read_methods_and_retains_history() {
    let (base, server) = mock(vec![
        json!({"ok":true,"projects":["project/p","project/q"]}),
        page(10, json!([row("a")]), json!("page2")),
        detail("a"),
        page(10, json!([]), Value::Null),
        page(10, json!([row("b")]), Value::Null),
        detail("b"),
    ]);
    let source = HttpSource::new(&base, &base, Some("synthetic".into()))
        .unwrap()
        .capture(&[])
        .await
        .unwrap();
    let req = server.join().unwrap();
    assert_eq!(req[0].line, "GET /api/health HTTP/1.1\r\n");
    assert!(!req[0].headers.contains_key("authorization"));
    assert_eq!(
        req[1..]
            .iter()
            .map(|r| r.body["method"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "view.run",
            "history.get",
            "view.run",
            "view.run",
            "history.get"
        ]
    );
    for (i, r) in req.iter().enumerate().skip(1) {
        assert_eq!(r.line, "POST /rpc/v1 HTTP/1.1\r\n");
        assert_eq!(r.headers["plug-rpc"], "1");
        assert_eq!(r.headers["authorization"], "Bearer synthetic");
        assert_eq!(
            r.body["params"]["_meta"]["scope"],
            json!({"type":"project","id":if i<4 {"p"}else{"q"}})
        );
        if i > 1 {
            assert_eq!(
                r.body["params"]["asOf"],
                json!({"incarnation":"inc-1","revision":10})
            );
        }
    }
    assert_eq!(req[3].body["params"]["cursor"], "page2");
    let a = &source.json()["items"][0];
    assert_eq!(a["type"], "molecule");
    assert_eq!(a["status"], "closed");
    assert_eq!(a["links"][0], json!({"from":"b","to":"a","kind":"blocks"}));
    assert_eq!(a["unmapped_links"].as_array().unwrap().len(), 1);
    assert_eq!(a["v1_history"], detail("a")["result"]);
    let p = plan(&source, &Hierarchy::new(), false).unwrap();
    assert_eq!(p.edge_counts["blocks"], 1);
    assert_eq!(p.comment_count, 2);
    assert!(
        p.nodes.iter().find(|r| r.key.id == "a").unwrap().comments[0].starts_with("Old Author")
    );
}

#[tokio::test]
async fn specified_scopes_skip_discovery_and_reject_moving_snapshot() {
    let (base, server) = mock(vec![
        page(22, json!([]), json!("next")),
        page(23, json!([]), Value::Null),
    ]);
    let e = HttpSource::new(&format!("{base}/rpc/v1"), "http://unused.invalid", None)
        .unwrap()
        .capture(&["project/p".into()])
        .await
        .unwrap_err();
    assert!(e.to_string().contains("revision changed"));
    assert_eq!(server.join().unwrap().len(), 2);
}

#[tokio::test]
async fn repeated_cursor_aborts_without_claiming_complete_capture() {
    let (base, server) = mock(vec![
        page(1, json!([]), json!("same")),
        page(1, json!([]), json!("same")),
    ]);
    let e = HttpSource::new(&base, &base, None)
        .unwrap()
        .capture(&["p".into()])
        .await
        .unwrap_err();
    assert!(e.to_string().contains("cursor repeated"));
    server.join().unwrap();
}

#[tokio::test]
async fn mismatched_history_cannot_be_attributed_to_another_item() {
    let (base, server) = mock(vec![
        page(10, json!([row("a")]), Value::Null),
        detail("different"),
    ]);
    let e = HttpSource::new(&base, &base, None)
        .unwrap()
        .capture(&["p".into()])
        .await
        .unwrap_err();
    assert!(e.to_string().contains("mismatch"));
    server.join().unwrap();
}
