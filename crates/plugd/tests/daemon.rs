mod common;
use common::launch;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, time::Duration};
use tokio::{
    process::{Child, Command},
    time::timeout,
};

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
    let (child, url) = launch(dir.path(), &[]).await;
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

    let (child, url) = launch(dir.path(), &[]).await;
    assert!(
        contents == fs::read_to_string(path).unwrap(),
        "restart replaced bootstrap credential"
    );
    let body: Value = who(&url).send().await.unwrap().json().await.unwrap();
    assert_eq!(body["result"]["actor"]["claims"]["admin"], true);
    shutdown(child, "-INT").await;
}
