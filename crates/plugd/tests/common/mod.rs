use std::{net::SocketAddr, path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
    time::timeout,
};

pub async fn launch(dir: &Path, extra_args: &[&str]) -> (Child, String) {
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
        .args(extra_args)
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
