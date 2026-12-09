use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::Parser;
use jsonwebtoken::{Algorithm, DecodingKey};
use plug_model::{ActorId, OntologyDocument, SpaceId};
use plug_net::{Config, Server};
use plug_plugin_api::{StorageDriver, SystemClock};
use plug_std::auth::{OidcJwtAuthPlugin, PasskeyPublicKey, RegisteredPasskey};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Parser)]
#[command(version = "2.0.0", about = "Plug graph HTTP daemon")]
struct Args {
    #[arg(long, env = "PLUG_LISTEN", default_value = "127.0.0.1:7789")]
    listen: SocketAddr,
    #[arg(long, env = "PLUG_SQLITE", conflicts_with = "postgres_url")]
    sqlite: Option<PathBuf>,
    #[arg(long, env = "PLUG_POSTGRES_URL", hide_env_values = true)]
    postgres_url: Option<String>,
    #[arg(long, env = "PLUG_WEB_DIR")]
    web_dir: Option<PathBuf>,
    #[arg(long, env = "PLUG_ALLOW_ANONYMOUS_LOOPBACK")]
    allow_anonymous_loopback: bool,
    #[arg(long, env = "PLUG_BOOTSTRAP_SPACE", requires = "bootstrap_ontology")]
    bootstrap_space: Option<String>,
    #[arg(long, env = "PLUG_BOOTSTRAP_ONTOLOGY", requires = "bootstrap_space")]
    bootstrap_ontology: Option<PathBuf>,
    #[arg(
        long,
        env = "PLUG_BOOTSTRAP_ADMIN_TOKEN_FILE",
        requires = "bootstrap_space"
    )]
    bootstrap_admin_token_file: Option<PathBuf>,
    #[arg(long, env = "PLUG_RP_ID", default_value = "localhost")]
    rp_id: String,
    #[arg(long, env = "PLUG_ORIGIN")]
    origin: Option<String>,
    /// JSON array of {space_id, credential_id, actor_id, algorithm, public_key_b64u}.
    /// Algorithms are Ed25519 and ES256. Register the subject's graph binding separately.
    #[arg(long, env = "PLUG_PASSKEYS_FILE")]
    passkeys_file: Option<PathBuf>,
    /// Trusted RS256 issuer JSON with issuer, audience and public_key_pem.
    #[arg(long, env = "PLUG_OIDC_CONFIG")]
    oidc_config: Option<PathBuf>,
    /// Path to Paseo CLI binary (auto-discovered on PATH / ~/.local/bin/paseo when omitted).
    #[arg(long, env = "PLUG_PASEO_BIN")]
    paseo_bin: Option<PathBuf>,
    /// Disable Paseo live agent routing and delivery bridge.
    #[arg(long, env = "PLUG_NO_PASEO")]
    no_paseo: bool,
    /// JSON config file for OpenAI-compatible decision/feedback LLM policy endpoints.
    #[arg(long, env = "PLUG_LLM_CONFIG")]
    llm_config: Option<PathBuf>,
    /// Shorthand OpenAI-compatible base URL (used for both decision & feedback if overrides omitted).
    #[arg(long, env = "PLUG_LLM_BASE_URL")]
    llm_base_url: Option<String>,
    /// Shorthand OpenAI-compatible API key.
    #[arg(long, env = "PLUG_LLM_API_KEY", hide_env_values = true)]
    llm_api_key: Option<String>,
    /// Shorthand model ID for the OpenAI-compatible endpoint.
    #[arg(long, env = "PLUG_LLM_MODEL")]
    llm_model: Option<String>,
    /// Dedicated Stage-1 Decision/Judge OpenAI-compatible base URL.
    #[arg(long, env = "PLUG_DECISION_BASE_URL")]
    decision_base_url: Option<String>,
    /// Dedicated Stage-1 Decision/Judge API key.
    #[arg(long, env = "PLUG_DECISION_API_KEY", hide_env_values = true)]
    decision_api_key: Option<String>,
    /// Dedicated Stage-1 Decision/Judge model ID.
    #[arg(long, env = "PLUG_DECISION_MODEL")]
    decision_model: Option<String>,
    /// Dedicated Stage-2 Feedback/Explain LLM OpenAI-compatible base URL (e.g. Haiku / Luna).
    #[arg(long, env = "PLUG_FEEDBACK_BASE_URL")]
    feedback_base_url: Option<String>,
    /// Dedicated Stage-2 Feedback/Explain LLM API key.
    #[arg(long, env = "PLUG_FEEDBACK_API_KEY", hide_env_values = true)]
    feedback_api_key: Option<String>,
    /// Dedicated Stage-2 Feedback/Explain LLM model ID.
    #[arg(long, env = "PLUG_FEEDBACK_MODEL")]
    feedback_model: Option<String>,
    /// Policy enforcement mode: enforce (default), warn, or disabled.
    #[arg(long, env = "PLUG_POLICY_MODE")]
    policy_mode: Option<String>,
    /// Whether to fail open if the decision endpoint is unreachable (default true).
    #[arg(long, env = "PLUG_POLICY_FAIL_OPEN")]
    policy_fail_open: Option<bool>,
}
type Failure = Box<dyn Error>;

#[derive(Deserialize)]
struct PasskeyFileEntry {
    space_id: String,
    credential_id: String,
    actor_id: String,
    algorithm: String,
    public_key_b64u: String,
}
fn passkeys(file: &Path) -> Result<BTreeMap<(SpaceId, String), RegisteredPasskey>, Failure> {
    let entries: Vec<PasskeyFileEntry> = serde_json::from_reader(fs::File::open(file)?)?;
    let mut map = BTreeMap::new();
    for entry in entries {
        let pk = URL_SAFE_NO_PAD.decode(entry.public_key_b64u)?;
        let public_key = match (entry.algorithm.as_str(), pk.len()) {
            ("Ed25519", 32) => PasskeyPublicKey::Ed25519(pk),
            ("ES256", 65) if pk[0] == 4 => PasskeyPublicKey::Es256(pk),
            _ => return Err("invalid passkey public key or algorithm".into()),
        };
        if URL_SAFE_NO_PAD.decode(&entry.credential_id)?.is_empty() {
            return Err("empty credential ID".into());
        }
        let key = (SpaceId::parse(entry.space_id)?, entry.credential_id);
        let record = RegisteredPasskey {
            actor_id: ActorId::new(entry.actor_id)?,
            public_key,
        };
        if map.insert(key, record).is_some() {
            return Err("duplicate passkey credential ID".into());
        }
    }
    Ok(map)
}
#[derive(Deserialize)]
struct Oidc {
    issuer: String,
    audience: String,
    public_key_pem: String,
}

async fn bootstrap(
    app: &Server,
    space: &str,
    ontology: &Path,
    token_file: Option<&Path>,
) -> Result<(), Failure> {
    let space = SpaceId::parse(space)?;
    if app.kernel().get_space_meta(&space).await?.is_some() {
        return Ok(());
    }
    let doc: OntologyDocument = serde_json::from_reader(fs::File::open(ontology)?)?;
    let mut created_file = None;
    let batch = if let Some(path) = token_file {
        let (token, batch) = Server::bootstrap_key(&space)?;
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut f = tempfile::NamedTempFile::new_in(dir)?;
        writeln!(f, "{token}")?;
        f.as_file().sync_all()?;
        // Install the 0600 file before genesis, without replacing an existing secret.
        f.persist_noclobber(path)?;
        fs::File::open(dir)?.sync_all()?;
        created_file = Some(path);
        Some(batch)
    } else {
        None
    };
    if let Err(e) = app
        .kernel()
        .create_space(&Server::bootstrap_actor(), space.clone(), doc, batch)
        .await
    {
        // The final metadata read can fail after the credential is durable.
        // Keep its only plaintext copy if the outcome is uncertain.
        if let Some(path) = created_file
            && (e.code == plug_model::ErrorCode::AlreadyExists
                || matches!(app.kernel().get_space_meta(&space).await, Ok(None)))
        {
            fs::remove_file(path)?;
        }
        return Err(e.into());
    }
    Ok(())
}

async fn run() -> Result<(), Failure> {
    let args = Args::parse();
    let (store, driver): (Arc<dyn StorageDriver>, _) = if let Some(dsn) = &args.postgres_url {
        (
            Arc::new(
                plug_store_postgres::PostgresStorageDriver::connect(dsn)
                    .await
                    .map_err(|_| "failed to open PostgreSQL storage")?,
            ),
            "postgres",
        )
    } else {
        (
            Arc::new(
                plug_store_sqlite::SqliteStorageDriver::open_path(
                    args.sqlite.as_deref().unwrap_or(Path::new("plug.db")),
                )
                .await?,
            ),
            "sqlite",
        )
    };
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    let address = listener.local_addr()?;
    let mut cfg = Config {
        driver,
        allow_anonymous_loopback: args.allow_anonymous_loopback,
        web_dir: args.web_dir,
        origin: args
            .origin
            .unwrap_or_else(|| format!("http://localhost:{}", address.port())),
        rp_id: args.rp_id,
        ..Default::default()
    };
    if let Some(path) = args.passkeys_file {
        cfg.passkeys = passkeys(&path)?
    }
    if let Some(path) = args.oidc_config {
        let p: Oidc = serde_json::from_reader(fs::File::open(path)?)?;
        let verifier = OidcJwtAuthPlugin::new(
            &p.issuer,
            &p.audience,
            Algorithm::RS256,
            DecodingKey::from_rsa_pem(p.public_key_pem.as_bytes())?,
            Arc::new(SystemClock),
        )?;
        cfg.bearer_verifiers.push(Arc::new(verifier));
    }
    cfg.paseo = plug_net::paseo::PaseoConfig {
        enabled: !args.no_paseo,
        bin: args.paseo_bin,
    };
    let mut llm_cfg = if let Some(path) = args.llm_config {
        serde_json::from_reader(fs::File::open(path)?)?
    } else {
        plug_net::llm::LlmPolicyConfig::default()
    };
    if let (Some(base_url), Some(model)) = (args.llm_base_url, args.llm_model) {
        llm_cfg.endpoint = Some(plug_net::llm::OpenAiEndpointConfig {
            base_url,
            api_key: args.llm_api_key.unwrap_or_default(),
            model,
            timeout_ms: 20_000,
            extra_headers: BTreeMap::new(),
        });
    }
    if let (Some(base_url), Some(model)) = (args.decision_base_url, args.decision_model) {
        llm_cfg.decision_endpoint = Some(plug_net::llm::OpenAiEndpointConfig {
            base_url,
            api_key: args.decision_api_key.unwrap_or_default(),
            model,
            timeout_ms: 20_000,
            extra_headers: BTreeMap::new(),
        });
    }
    if let (Some(base_url), Some(model)) = (args.feedback_base_url, args.feedback_model) {
        llm_cfg.feedback_endpoint = Some(plug_net::llm::OpenAiEndpointConfig {
            base_url,
            api_key: args.feedback_api_key.unwrap_or_default(),
            model,
            timeout_ms: 20_000,
            extra_headers: BTreeMap::new(),
        });
    }
    if let Some(mode) = args.policy_mode {
        llm_cfg.mode = match mode.to_ascii_lowercase().as_str() {
            "enforce" => plug_net::llm::GuardMode::Enforce,
            "warn" => plug_net::llm::GuardMode::Warn,
            "disabled" | "off" => plug_net::llm::GuardMode::Disabled,
            other => return Err(format!("invalid PLUG_POLICY_MODE '{other}'").into()),
        };
    }
    if let Some(fo) = args.policy_fail_open {
        llm_cfg.fail_open = fo;
    }
    cfg.llm = llm_cfg;
    let app = Server::new(store, cfg)?;
    if let (Some(space), Some(doc)) = (args.bootstrap_space, args.bootstrap_ontology) {
        bootstrap(
            &app,
            &space,
            &doc,
            args.bootstrap_admin_token_file.as_deref(),
        )
        .await?;
    }
    eprintln!("plugd listening on {address}");
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    axum::serve(
        listener,
        app.router()
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        tokio::select! {_=tokio::signal::ctrl_c()=>{},_=sigterm.recv()=>{}}
        app.shutdown();
    })
    .await?;
    Ok(())
}
#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("plugd: {e}");
        std::process::exit(1)
    }
}
