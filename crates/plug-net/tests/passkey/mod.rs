use super::common::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use plug_model::{ActorId, Digest};
use plug_net::Config;
use plug_std::auth::{PRESENCE_ID, PasskeyPublicKey, RegisteredPasskey};
use ring::{
    digest,
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{Value, json};

const CREDENTIAL: &str = "cGFzc2tleQ";
const ORIGIN: &str = "https://plug.example";
const RP_ID: &str = "plug.example";
struct PasskeyFixture {
    f: Fixture,
    pair: Ed25519KeyPair,
    alice: String,
    id: Value,
    obligation: Value,
}
impl PasskeyFixture {
    async fn new() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let config = Config {
            allow_anonymous_loopback: true,
            rp_id: RP_ID.into(),
            origin: ORIGIN.into(),
            passkeys: [(
                (space(), CREDENTIAL.into()),
                RegisteredPasskey {
                    actor_id: ActorId::new("passkey:alice").unwrap(),
                    public_key: PasskeyPublicKey::Ed25519(pair.public_key().as_ref().to_vec()),
                },
            )]
            .into(),
            ..Default::default()
        };
        let f = Fixture::start(config).await;
        f.create().await;
        let id = f.create_node("human", json!({"active":true})).await;
        let alice = f.mint("api:alice", Some(&id)).await["token"]
            .as_str()
            .unwrap()
            .to_owned();
        success(f.command(
            "std.principals",
            "bind_credential",
            json!({"inner_plugin_id":PRESENCE_ID,"actor_id":"passkey:alice","node_id":id}),
        ))
        .await;
        let task = f.create_node("task", json!({"body":"Release"})).await;
        let ob = success(
            f.command(
                "std.obligations",
                "obligation.open",
                json!({"target_id":task,"policy_key":"release"}),
            )
            .bearer_auth(&alice),
        )
        .await;
        let obligation = ob["results"][0]["node_id"].clone();
        Self {
            f,
            pair,
            alice,
            id,
            obligation,
        }
    }

    async fn proof(&self, target: Value) -> Value {
        let mut req = target;
        req["credential_id"] = json!(CREDENTIAL);
        let resp = self
            .f
            .client
            .post(self.f.url("auth/webauthn/challenge"))
            .json(&req)
            .send()
            .await
            .unwrap();
        let body: Value = resp.json().await.unwrap();
        assert!(body.get("challenge").is_some(), "{body}");
        let challenge = &body["challenge"];
        let bytes = B64
            .decode(body["challenge_bytes_b64u"].as_str().unwrap())
            .unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), *challenge);
        if let Some(t) = req.get("obligation_attest") {
            let id = t["obligation_id"].as_str().unwrap();
            let outcome = t["outcome"].as_str().unwrap();
            let epoch = t["expected_epoch"].as_u64().unwrap();
            let expected = Digest::of_bytes(
                format!("plug.webauthn.obligation.attest/v1\0test-space\0{id}\0{epoch}\0{outcome}")
                    .as_bytes(),
            );
            assert_eq!(challenge["target_digest"], expected.to_hex());
        }
        let client = json!({"type":"webauthn.get","origin":ORIGIN,"challenge":B64.encode(bytes)})
            .to_string();
        let mut data = digest::digest(&digest::SHA256, RP_ID.as_bytes())
            .as_ref()
            .to_vec();
        data.push(1);
        data.extend(0u32.to_be_bytes());
        let mut signed = data.clone();
        signed.extend(digest::digest(&digest::SHA256, client.as_bytes()).as_ref());
        json!({"challenge":challenge,"client_data_json":B64.encode(client),"authenticator_data":B64.encode(data),"signature":B64.encode(self.pair.sign(&signed))})
    }
    fn target(&self, outcome: &str) -> Value {
        json!({"obligation_id":self.obligation,"expected_epoch":1,"outcome":outcome})
    }
    fn attest(&self) -> reqwest::RequestBuilder {
        self.f.command(
            "std.obligations",
            "obligation.attest",
            self.target("approve"),
        )
    }
}

#[tokio::test]
async fn ed25519_login_creates_revalidated_session_without_presence_receipt() {
    let x = PasskeyFixture::new().await;
    let proof = x.proof(json!({"target_digest":"00".repeat(32)})).await;
    let verify = || {
        x.f.client
            .post(x.f.url("auth/webauthn/verify"))
            .json(&json!({"assertion":proof,"create_session":true}))
    };
    let (cookie_value, body) = cookie(verify().send().await.unwrap()).await;
    assert_eq!(body["verified"], true);
    assert_eq!(body["principal_node"]["id"], x.id);
    assert_eq!(verify().send().await.unwrap().status(), 401);
    let who: Value =
        x.f.client
            .get(x.f.url("auth/me"))
            .header("Cookie", &cookie_value)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    assert_eq!(who["authenticated"], true);
    assert_eq!(who["actor"]["claims"]["principal_node_id"], x.id);
    assert!(
        who["actor"]["claims"]
            .get("human_presence_verified")
            .is_none()
    );
    assert!(who["actor"]["claims"].get("presence_nonce").is_none());
    let without = envelope(x.attest().header("Cookie", &cookie_value)).await;
    assert_eq!(without["error"]["data"]["code"], "forbidden");
    let proof = x.proof(json!({"target_digest":"01".repeat(32)})).await;
    let raw = success(
        x.f.request("auth.whoami", json!({}))
            .header("X-Plug-WebAuthn", proof.to_string()),
    )
    .await;
    assert_eq!(raw["principal_node"]["id"], x.id);
}

#[tokio::test]
async fn obligation_step_up_binds_digest_principal_epoch_outcome_and_single_use() {
    let x = PasskeyFixture::new().await;
    let no_proof = envelope(x.attest().bearer_auth(&x.alice)).await;
    assert_eq!(no_proof["error"]["data"]["code"], "forbidden");
    let bob = x.f.create_node("human", json!({"active":true})).await;
    let other_key = x.f.mint("api:bob", Some(&bob)).await;
    let header = |p: Value| B64.encode(p.to_string());
    for (target, token) in [
        (x.target("veto"), x.alice.as_str()),
        (
            json!({"obligation_id":x.obligation,"expected_epoch":2,"outcome":"approve"}),
            x.alice.as_str(),
        ),
        (
            json!({"obligation_id":bob,"expected_epoch":1,"outcome":"approve"}),
            x.alice.as_str(),
        ),
        (x.target("approve"), other_key["token"].as_str().unwrap()),
    ] {
        let proof = x.proof(json!({"obligation_attest":target})).await;
        let mismatch = envelope(
            x.attest()
                .bearer_auth(token)
                .header("X-Plug-WebAuthn", header(proof)),
        )
        .await;
        assert_eq!(mismatch["error"]["data"]["code"], "forbidden");
    }
    let proof = header(
        x.proof(json!({"obligation_attest":x.target("approve")}))
            .await,
    );
    success(
        x.attest()
            .bearer_auth(&x.alice)
            .header("X-Plug-WebAuthn", &proof),
    )
    .await;
    let node = x.f.rpc("node.get", json!({"node_id":x.obligation})).await;
    assert_eq!(node["fields"]["status"], "satisfied");
    let replay = envelope(
        x.attest()
            .bearer_auth(&x.alice)
            .header("X-Plug-WebAuthn", proof),
    )
    .await;
    assert!(replay.get("error").is_some());
}
