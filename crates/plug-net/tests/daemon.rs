use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::{
    fs, net::SocketAddr, os::unix::fs::PermissionsExt, path::Path, process::Stdio, time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
    time::timeout,
};

async fn launch(dir: &Path) -> (Child, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_plugd"))
        .env_clear()
        .env("PLUG_LISTEN", "127.0.0.1:0")
        .env("PLUG_SQLITE", dir.join("plug.db"))
        .arg("--bootstrap-space")
        .arg("daemon-test")
        .arg("--bootstrap-ontology")
        .arg(dir.join("ontology.json"))
        .arg("--bootstrap-admin-token-file")
        .arg(dir.join("admin.key"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap()).lines();
    let ready = timeout(Duration::from_secs(20), stderr.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let addr: SocketAddr = ready
        .strip_prefix("plugd listening on ")
        .unwrap_or_else(|| panic!("unexpected startup message: {ready}"))
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback() && addr.port() != 0);
    (child, format!("http://{addr}"))
}
async fn shutdown(mut child: Child, signal: &str) {
    let status = Command::new("kill")
        .args([signal, &child.id().unwrap().to_string()])
        .status()
        .await
        .unwrap();
    assert!(status.success());
    assert!(
        timeout(Duration::from_secs(10), child.wait())
            .await
            .expect("graceful shutdown timeout")
            .unwrap()
            .success()
    );
}

#[tokio::test]
async fn bootstrap_admin_is_private_durable_and_shutdown_drains_live_sse() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("ontology.json"),
        r#"{"format":"plug.ontology/2","version":1}"#,
    )
    .unwrap();
    let (child, url) = launch(dir.path()).await;
    let path = dir.path().join("admin.key");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let contents = fs::read_to_string(&path).unwrap();
    let token = contents.trim();
    let client = Client::new();
    let who = |url: &str| {
        client
            .post(format!("{url}/v1/spaces/daemon-test/rpc"))
            .header("Plug-RPC", "1")
            .bearer_auth(token)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"auth.whoami","params":{}}))
    };
    let body: Value = who(&url).send().await.unwrap().json().await.unwrap();
    assert_eq!(body["result"]["actor"]["claims"]["admin"], true);
    assert_eq!(
        client
            .get(format!("{url}/v1/spaces"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let mut events = client
        .get(format!("{url}/v1/spaces/daemon-test/events?after_rev=1"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(events.status(), 200);
    shutdown(child, "-TERM").await;
    assert!(events.chunk().await.unwrap().is_none());

    let (child, url) = launch(dir.path()).await;
    assert!(
        contents == fs::read_to_string(path).unwrap(),
        "restart replaced bootstrap credential"
    );
    let body: Value = who(&url).send().await.unwrap().json().await.unwrap();
    assert_eq!(body["result"]["actor"]["claims"]["admin"], true);
    shutdown(child, "-INT").await;
}
