use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, encode};
use plug_kernel::*;
use plug_model::*;
use plug_plugin_api::*;
use plug_std_auth::*;
use serde_json::{Value, json};
use std::sync::Arc;

fn request(token: Option<&str>) -> AuthenticationRequest {
    AuthenticationRequest {
        space_id: SpaceId::parse("auth-test").unwrap(),
        transport: TransportKind::Http,
        remote_addr: None,
        headers: Default::default(),
        bearer_token: token.map(str::to_owned),
        client_cert_subject: None,
    }
}

#[tokio::test]
async fn anonymous_loopback_requires_peer_and_header_agreement() {
    let plugin = AnonymousLoopbackAuthPlugin;
    let mut req = request(None);
    for transport in [
        TransportKind::UnixSocket,
        TransportKind::Stdio,
        TransportKind::Embedded,
    ] {
        req.transport = transport;
        assert!(matches!(
            plugin.authenticate(&req).await.unwrap(),
            AuthenticationOutcome::Authenticated(_)
        ));
    }
    for transport in [TransportKind::Http, TransportKind::Mcp] {
        req.transport = transport;
        for (peer, host, origin, valid) in [
            ("127.0.0.1:9090", "localhost:80", "http://localhost", true),
            ("[::1]:9090", "[::1]:9090", "https://[::1]:9090", true),
            ("127.0.0.2", "localhost", "http://localhost", false),
            ("192.0.2.10", "localhost", "http://localhost", false),
            (
                "127.0.0.1",
                "localhost.evil.test",
                "http://localhost",
                false,
            ),
            ("127.0.0.1", "localhost", "http://untrusted.test", false),
            (
                "127.0.0.1",
                "localhost",
                "http://untrusted.test@localhost",
                false,
            ),
            ("127.0.0.1", "localhost:invalid", "http://localhost", false),
            ("127.0.0.1", "localhost", "http://localhost/page", false),
        ] {
            req.remote_addr = Some(peer.into());
            req.headers = [
                ("Host".into(), host.into()),
                ("Origin".into(), origin.into()),
            ]
            .into();
            assert_eq!(
                matches!(
                    plugin.authenticate(&req).await.unwrap(),
                    AuthenticationOutcome::Authenticated(_)
                ),
                valid,
                "{peer} {host} {origin}"
            );
        }
    }
    req.headers = [("Host".into(), "localhost".into())].into();
    assert!(matches!(
        plugin.authenticate(&req).await.unwrap(),
        AuthenticationOutcome::Rejected(_)
    ));
    req.headers
        .insert("Origin".into(), "http://localhost".into());
    req.headers.insert("HOST".into(), "localhost".into());
    assert!(matches!(
        plugin.authenticate(&req).await.unwrap(),
        AuthenticationOutcome::Rejected(_)
    ));
    req.bearer_token = Some("credential".into());
    assert_eq!(
        plugin.authenticate(&req).await.unwrap(),
        AuthenticationOutcome::Abstain
    );
}

#[tokio::test]
async fn api_keys_use_private_digests_and_retain_all_caveats() {
    let store = Arc::new(InMemoryStorageDriver::new());
    let clock = Arc::new(SimClock::new(10_000));
    let keys = Arc::new(ApiKeyAuthPlugin::new(store.clone(), clock.clone()));
    let kernel = Kernel::with_clock_and_config(
        store.clone(),
        clock.clone(),
        KernelConfig::default(),
        vec![Arc::new(AnonymousLoopbackAuthPlugin), keys.clone()],
        vec![Arc::new(AllowAllAuthorization)],
        vec![keys.clone()],
        vec![],
    );
    let space = request(None).space_id;
    let admin = ActorContext::system("enrollment");
    kernel
        .create_space(&admin, space.clone(), OntologyDocument::empty(), None)
        .await
        .unwrap();
    let actor_id = ActorId::new("issuer:robot").unwrap();
    let caveats = TokenCaveats {
        allowed_spaces: Some(vec![space.clone()]),
        allowed_targets: Some(vec![NodeId::new()]),
        allowed_actions: Some(vec!["read_node".into()]),
        expires_at_ms: Some(12_000),
    };
    let key = keys
        .mint(&kernel, &admin, &space, actor_id.clone(), caveats.clone())
        .await
        .unwrap();
    let (prefix, secret) = key.split_once('.').unwrap();
    let reader = store.snapshot(&space).await.unwrap();
    let bytes = reader
        .get_plugin_state(
            &"std.authentication.api_key".into(),
            prefix.as_bytes(),
            10_000,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(!String::from_utf8(bytes.clone()).unwrap().contains(secret));
    let record: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        record["hash"],
        json!(blake3::hash(secret.as_bytes()).as_bytes())
    );
    let history = reader.scan_revisions(Revision::ZERO, 10).await.unwrap();
    assert!(!serde_json::to_string(&history).unwrap().contains(prefix));
    let req = request(Some(&format!("Bearer {key}")));
    let actor = kernel.authenticate(&req).await.unwrap();
    assert_eq!(actor.id, actor_id);
    assert_eq!(actor.caveats, caveats);
    for bad in [format!("{prefix}.wrong"), format!("missing.{secret}")] {
        assert!(matches!(
            keys.authenticate(&request(Some(&bad))).await.unwrap(),
            AuthenticationOutcome::Rejected(_)
        ));
    }
    assert_eq!(
        keys.authenticate(&request(Some("jwt.body.sig")))
            .await
            .unwrap(),
        AuthenticationOutcome::Abstain
    );
    let second = keys
        .mint(&kernel, &admin, &space, actor_id, caveats)
        .await
        .unwrap();
    keys.revoke(&kernel, &admin, &space, prefix).await.unwrap();
    assert!(kernel.authenticate(&req).await.is_err());
    clock.set(12_000);
    assert!(matches!(
        keys.authenticate(&request(Some(&second))).await.unwrap(),
        AuthenticationOutcome::Rejected(_)
    ));
}

fn jwt(claims: &Value, secret: &[u8]) -> String {
    encode(
        &Header::new(Algorithm::HS256),
        claims,
        &EncodingKey::from_secret(secret),
    )
    .unwrap()
}

#[tokio::test]
async fn oidc_checks_issuer_audience_signature_subject_and_injected_time() {
    let secret = b"0123456789abcdef0123456789abcdef";
    let clock = Arc::new(SimClock::new(100_000));
    let plugin = OidcJwtAuthPlugin::new(
        "issuer",
        "audience",
        Algorithm::HS256,
        DecodingKey::from_secret(secret),
        clock.clone(),
    )
    .unwrap();
    let claims = json!({"iss":"issuer","aud":["audience","other"],"sub":"jane","exp":101,"nbf":100,"roles":["reader"]});
    let token = jwt(&claims, secret);
    let AuthenticationOutcome::Authenticated(actor) =
        plugin.authenticate(&request(Some(&token))).await.unwrap()
    else {
        panic!("valid JWT rejected")
    };
    assert_eq!(actor.id.as_str(), "oidc:issuer|jane");
    assert_eq!(actor.claims["roles"], json!(["reader"]));
    assert_eq!(actor.caveats.expires_at_ms, Some(101_000));
    for (key, value) in [
        ("exp", json!(100)),
        ("exp", Value::Null),
        ("iss", json!("wrong")),
        ("aud", json!("wrong")),
        ("sub", json!("")),
        ("nbf", json!(101)),
    ] {
        let mut bad = claims.clone();
        bad[key] = value;
        assert!(
            matches!(
                plugin
                    .authenticate(&request(Some(&jwt(&bad, secret))))
                    .await
                    .unwrap(),
                AuthenticationOutcome::Rejected(_)
            ),
            "{key}"
        );
    }
    assert!(matches!(
        plugin
            .authenticate(&request(Some(&jwt(&claims, b"other signing key"))))
            .await
            .unwrap(),
        AuthenticationOutcome::Rejected(_)
    ));
    clock.set(101_000);
    assert!(matches!(
        plugin.authenticate(&request(Some(&token))).await.unwrap(),
        AuthenticationOutcome::Rejected(_)
    ));
    for nonjwt in ["prefix.secret", "opaque"] {
        assert_eq!(
            plugin.authenticate(&request(Some(nonjwt))).await.unwrap(),
            AuthenticationOutcome::Abstain
        );
    }
}

#[tokio::test]
async fn oidc_accepts_pinned_rsa_and_ed25519_signatures() {
    let vectors: Value = serde_json::from_str(include_str!("fixtures/oidc.json")).unwrap();
    for (name, algorithm) in [("RS256", Algorithm::RS256), ("EdDSA", Algorithm::EdDSA)] {
        let pk = vectors[name]["public_key"].as_str().unwrap().as_bytes();
        let key = match algorithm {
            Algorithm::RS256 => DecodingKey::from_rsa_pem(pk),
            _ => DecodingKey::from_ed_pem(pk),
        }
        .unwrap();
        let plugin = OidcJwtAuthPlugin::new(
            "issuer",
            "audience",
            algorithm,
            key,
            Arc::new(SimClock::new(100_000)),
        )
        .unwrap();
        assert!(matches!(
            plugin
                .authenticate(&request(vectors[name]["token"].as_str()))
                .await
                .unwrap(),
            AuthenticationOutcome::Authenticated(_)
        ));
        let confused = jwt(
            &json!({"iss":"issuer","aud":"audience","sub":"jane","exp":101}),
            pk,
        );
        assert!(matches!(
            plugin
                .authenticate(&request(Some(&confused)))
                .await
                .unwrap(),
            AuthenticationOutcome::Rejected(_)
        ));
    }
}
