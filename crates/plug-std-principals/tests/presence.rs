use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use plug_kernel::*;
use plug_model::*;
use plug_plugin_api::*;
use plug_std_auth::*;
use plug_std_principals::*;
use ring::{
    digest,
    rand::SystemRandom,
    signature::{self, KeyPair},
};
use serde_json::json;
use std::{collections::BTreeMap, sync::Arc};

const RP: &str = "example.test";
const ORIGIN: &str = "https://login.example.test";
const KEY: &str = "Y3JlZGVudGlhbA";

enum Signer {
    Ed(signature::Ed25519KeyPair),
    Ec(signature::EcdsaKeyPair),
}
impl Signer {
    fn new(ec: bool) -> Self {
        let rng = SystemRandom::new();
        if ec {
            let alg = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;
            let der = signature::EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
            Self::Ec(signature::EcdsaKeyPair::from_pkcs8(alg, der.as_ref(), &rng).unwrap())
        } else {
            Self::Ed(signature::Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap())
        }
    }
    fn key(&self) -> PasskeyPublicKey {
        match self {
            Self::Ec(k) => PasskeyPublicKey::Es256(k.public_key().as_ref().into()),
            Self::Ed(k) => PasskeyPublicKey::Ed25519(k.public_key().as_ref().into()),
        }
    }
    fn sign(&self, c: PresenceChallenge, origin: &str, rp: &str, flags: u8) -> PresenceAssertion {
        let client=serde_json::to_vec(&json!({"type":"webauthn.get","challenge":B64.encode(c.bytes().unwrap()),"origin":origin,"crossOrigin":false})).unwrap();
        let mut auth = digest::digest(&digest::SHA256, rp.as_bytes())
            .as_ref()
            .to_vec();
        auth.extend_from_slice(&[flags, 0, 0, 0, 1]);
        let mut data = auth.clone();
        data.extend_from_slice(digest::digest(&digest::SHA256, &client).as_ref());
        let sig = match self {
            Self::Ed(k) => k.sign(&data),
            Self::Ec(k) => k.sign(&SystemRandom::new(), &data).unwrap(),
        };
        PresenceAssertion {
            challenge: c,
            client_data_json: B64.encode(client),
            authenticator_data: B64.encode(auth),
            signature: B64.encode(sig.as_ref()),
        }
    }
}

struct Setup {
    kernel: Arc<Kernel>,
    service: Arc<WebAuthnPresenceService>,
    clock: Arc<SimClock>,
    signer: Signer,
    space: SpaceId,
    admin: ActorContext,
    node: NodeId,
    doc: OntologyDocument,
}
impl Setup {
    async fn new(ec: bool) -> Self {
        let store = Arc::new(InMemoryStorageDriver::new());
        let clock = Arc::new(SimClock::new(10_000));
        let space = SpaceId::parse("presence-test").unwrap();
        let signer = Signer::new(ec);
        let subject = ActorId::new("passkey:jane").unwrap();
        let cfg = BTreeMap::from([(
            (space.clone(), KEY.into()),
            RegisteredPasskey {
                actor_id: subject.clone(),
                public_key: signer.key(),
            },
        )]);
        let principals = Arc::new(PrincipalsPlugin::new(store.clone(), None));
        let mut service = None;
        let kernel = Arc::new_cyclic(|kernel| {
            let p = Arc::new(
                WebAuthnPresenceService::new(
                    kernel.clone(),
                    store.clone(),
                    clock.clone(),
                    RP.into(),
                    ORIGIN.into(),
                    cfg,
                )
                .unwrap(),
            );
            service = Some(p.clone());
            let decorator = PrincipalAuthenticationDecorator::new(
                vec![p.clone()],
                store.clone(),
                clock.clone(),
                None,
            );
            Kernel::with_clock_and_config(
                store.clone(),
                clock.clone(),
                KernelConfig::default(),
                vec![Arc::new(decorator)],
                vec![Arc::new(AllowAllAuthorization)],
                vec![p, principals.clone()],
                vec![],
            )
        });
        let admin = ActorContext::system("enrollment");
        let doc:OntologyDocument=serde_json::from_value(json!({"format":"plug.ontology/2","version":1,"node_types":{
            "human":{"display_name":"Human","compose":[{"trait":"std.principal","config":{"authenticatable":true,"human_presence_capable":true}}]}
        },"plugins":{"std.principals":{"require_human_presence_for_rail_apply":true}}})).unwrap();
        kernel
            .create_space(&admin, space.clone(), doc.clone(), None)
            .await
            .unwrap();
        let node = kernel
            .apply_tx(
                &admin,
                &space,
                ChangeSet {
                    ops: vec![Op::CreateNode {
                        temp_key: None,
                        node_type: "human".into(),
                        fields: Default::default(),
                    }],
                    expect: vec![],
                },
                None,
                false,
            )
            .await
            .unwrap()
            .results[0]
            .node_id
            .unwrap();
        principals
            .bind_credential(&kernel, &admin, &space, PRESENCE_ID, &subject, node)
            .await
            .unwrap();
        Self {
            kernel,
            service: service.unwrap(),
            clock,
            signer,
            space,
            admin,
            node,
            doc,
        }
    }
    async fn issue(&self, target: Digest) -> PresenceChallenge {
        self.service
            .issue(&self.admin, &self.space, KEY, target, 300_000)
            .await
            .unwrap()
    }
    fn req(&self, a: &PresenceAssertion) -> AuthenticationRequest {
        AuthenticationRequest {
            space_id: self.space.clone(),
            transport: TransportKind::Http,
            bearer_token: None,
            client_cert_subject: None,
            remote_addr: None,
            headers: [(PRESENCE_HEADER.into(), serde_json::to_string(a).unwrap())].into(),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_passkey_algorithms_require_signed_presence_and_complete_challenge_binding() {
    for ec in [false, true] {
        let f = Setup::new(ec).await;
        let target = Digest::of_bytes(b"approved operation");
        let c = f.issue(target).await;
        let mut unissued = c.clone();
        unissued.nonce = B64.encode([7; 32]);
        let command = PluginCommand {
            plugin_id: "std.authentication.webauthn_presence".into(),
            name: "issue".into(),
            params: json!({"challenge": unissued, "tag": B64.encode([0; 32])}),
        };
        assert!(
            f.kernel
                .invoke_plugin_command(&f.admin, &f.space, command, None, false)
                .await
                .is_err()
        );
        assert!(
            f.service
                .issue(&f.admin, &f.space, KEY, target, 300_001)
                .await
                .is_err()
        );
        for (origin, rp, flags) in [
            (ORIGIN, RP, 0),
            ("https://other.example.test", RP, 1),
            (ORIGIN, "wrong.test", 1),
        ] {
            let a = f.signer.sign(c.clone(), origin, rp, flags);
            assert!(f.kernel.authenticate(&f.req(&a)).await.is_err());
        }
        let mut wrong = c.clone();
        wrong.target_digest = Digest::of_bytes(b"different");
        let mut incarnation = c.clone();
        incarnation.incarnation = Incarnation::new();
        let mut space = c.clone();
        space.space_id = SpaceId::parse("another").unwrap();
        let mut nonce = c.clone();
        nonce.nonce = B64.encode([1; 32]);
        for modified in [wrong, incarnation, space, nonce] {
            let a = f.signer.sign(modified, ORIGIN, RP, 1);
            assert!(f.kernel.authenticate(&f.req(&a)).await.is_err());
        }
        let mut bad = f.signer.sign(c.clone(), ORIGIN, RP, 1);
        bad.signature = B64.encode([0u8; 64]);
        assert!(f.kernel.authenticate(&f.req(&bad)).await.is_err());
        let req = f.req(&f.signer.sign(c, ORIGIN, RP, 1));
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let contender = || {
            let kernel = f.kernel.clone();
            let request = req.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                kernel.authenticate(&request).await
            })
        };
        let (first, second) = tokio::join!(contender(), contender());
        let (first, second) = (first.unwrap(), second.unwrap());
        assert_ne!(first.is_ok(), second.is_ok());
        assert_eq!(
            first.or(second).unwrap().id.as_str(),
            format!("node:{}", f.node)
        );
        assert!(f.kernel.authenticate(&req).await.is_err());
        let exp = f.issue(target).await;
        f.clock.set(exp.expires_at_ms);
        assert!(
            f.kernel
                .authenticate(&f.req(&f.signer.sign(exp, ORIGIN, RP, 1)))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn rail_gate_requires_receipt_for_exact_plan_even_when_disabling_gate() {
    let f = Setup::new(false).await;
    let mut candidate = f.doc.clone();
    candidate.plugins.clear();
    let plan = f
        .kernel
        .rail_plan(&f.admin, &f.space, candidate.clone())
        .await
        .unwrap();
    let other = f
        .kernel
        .rail_plan(&f.admin, &f.space, f.doc.clone())
        .await
        .unwrap();
    assert_eq!(
        f.kernel
            .rail_apply(&f.admin, &f.space, &plan, None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    let c = f.issue(plan.plan_digest).await;
    let mut forged = f.admin.clone();
    forged.authentication_plugin = PRESENCE_ID.into();
    forged.id = ActorId::new(format!("node:{}", f.node)).unwrap();
    forged
        .claims
        .insert("presence_nonce".into(), json!(c.nonce));
    assert!(
        f.kernel
            .rail_apply(&forged, &f.space, &plan, None)
            .await
            .is_err()
    );
    let req = f.req(&f.signer.sign(c, ORIGIN, RP, 1));
    let actor = f.kernel.authenticate(&req).await.unwrap();
    assert!(
        f.kernel
            .rail_apply(&actor, &f.space, &other, None)
            .await
            .is_err()
    );
    // Unrelated revisions leave the plan's bound ontology generation intact.
    let c2 = f.issue(other.plan_digest).await;
    assert!(c2.expires_at_ms > f.clock.now_ms());
    let (one, two) = tokio::join!(
        f.kernel.rail_apply(&actor, &f.space, &plan, None),
        f.kernel.rail_apply(&actor, &f.space, &plan, None)
    );
    assert_ne!(one.is_ok(), two.is_ok());
    assert_eq!(one.err().or(two.err()).unwrap().code, ErrorCode::PlanStale);
    assert!(f.kernel.authenticate(&req).await.is_err());
    // Enabling the policy again also requires fresh human presence.
    let next = f
        .kernel
        .rail_plan(&f.admin, &f.space, f.doc.clone())
        .await
        .unwrap();
    assert!(
        f.kernel
            .rail_apply(&actor, &f.space, &next, None)
            .await
            .is_err()
    );
}
