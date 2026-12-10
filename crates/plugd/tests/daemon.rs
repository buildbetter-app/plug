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

async fn verify_cookie(client: &Client, url: &str, cookie: &str, valid: bool) {
    let base = format!("{url}/v1/spaces/daemon-test");
    let me: Value = client
        .get(format!("{base}/auth/me"))
        .header("Cookie", cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me["authenticated"], valid);
    let response = client
        .post(format!("{base}/rpc"))
        .header("Cookie", cookie)
        .header("Plug-RPC", "1")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"auth.whoami","params":{}}))
        .send()
        .await
        .unwrap();
    if valid {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.json::<Value>().await.unwrap()["result"]["actor"]["claims"]["admin"],
            true
        );
    } else {
        assert_eq!(
            response.json::<Value>().await.unwrap()["error"]["data"]["code"],
            "unauthenticated"
        );
    }
}

#[tokio::test]
async fn cookie_survives_daemon_restart_and_logout_survives_next_restart() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("ontology.json"),
        r#"{"format":"plug.ontology/2","version":1}"#,
    )
    .unwrap();
    let (child, url) = launch(dir.path(), &[]).await;
    let client = Client::new();
    let token = fs::read_to_string(dir.path().join("admin.key")).unwrap();
    let login = client
        .post(format!("{url}/v1/spaces/daemon-test/auth/login/token"))
        .json(&json!({"token": token.trim()}))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    verify_cookie(&client, &url, cookie, true).await;
    assert_eq!(
        fs::metadata(dir.path().join("plug.db.sessions.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    shutdown(child, "-TERM").await;

    let (child, url) = launch(dir.path(), &[]).await;
    verify_cookie(&client, &url, cookie, true).await;
    assert!(
        client
            .post(format!("{url}/v1/spaces/daemon-test/auth/logout"))
            .header("Cookie", cookie)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    verify_cookie(&client, &url, cookie, false).await;
    shutdown(child, "-TERM").await;

    let (child, url) = launch(dir.path(), &["--no-skills"]).await;
    verify_cookie(&client, &url, cookie, false).await;
    let absent = client
        .get(format!(
            "{url}/v1/spaces/daemon-test/plugins/plug.skills/render"
        ))
        .bearer_auth(token.trim())
        .send()
        .await
        .unwrap();
    assert_eq!(absent.status(), StatusCode::NOT_FOUND);
    shutdown(child, "-TERM").await;
}
