mod args;
mod commands;
mod graph;
mod output;
mod skill;

use args::Command;
use clap::Parser;
use plug_cli::{ClientError, PlugClient};
use serde_json::{Value, json};
use std::{fs, path::PathBuf, process::ExitCode};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(name = "plug", version, about = "Work with a Plug v2 graph space")]
struct Cli {
    #[arg(
        long,
        env = "PLUG_SERVER",
        default_value = "http://127.0.0.1:7789",
        global = true
    )]
    server: String,
    #[arg(long, env = "PLUG_SPACE", global = true)]
    space: Option<String>,
    /// Bearer credential (env: PLUG_TOKEN).
    #[arg(long, global = true, conflicts_with = "token_file")]
    token: Option<String>,
    /// Read the bearer credential from a file (env: PLUG_TOKEN_FILE).
    #[arg(long, global = true)]
    token_file: Option<PathBuf>,
    /// Emit JSON (one JSON object per line for a live event stream).
    #[arg(long, global = true, env="PLUG_JSON", value_parser=clap::builder::BoolishValueParser::new())]
    json: bool,
    #[arg(long, global = true, env = "PLUG_IDEMPOTENCY_KEY")]
    idempotency_key: Option<String>,
    /// Validate tx/plugin mutations without committing. Blob workflows print a local preview.
    #[arg(long, global = true, env="PLUG_DRY_RUN", value_parser=clap::builder::BoolishValueParser::new())]
    dry_run: bool,
    #[command(subcommand)]
    command: Command,
}

fn read_token(path: PathBuf) -> Result<String> {
    Ok(fs::read_to_string(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .trim_end()
        .to_owned())
}

impl Cli {
    async fn run(self) -> Result<()> {
        let token = match (self.token, self.token_file) {
            (Some(token), _) => Some(token),
            (None, Some(path)) => Some(read_token(path)?),
            (None, None) => match std::env::var("PLUG_TOKEN") {
                Ok(token) => Some(token),
                Err(std::env::VarError::NotPresent) => std::env::var_os("PLUG_TOKEN_FILE")
                    .map(PathBuf::from)
                    .map(read_token)
                    .transpose()?,
                Err(error) => return Err(error.into()),
            },
        };
        let mut client = PlugClient::new(
            &self.server,
            self.space.as_deref().unwrap_or("discovery"),
            token,
        )?;
        if self.space.is_none() && !matches!(self.command, Command::Health) {
            client.select_only_space().await?;
        }
        if let Some(key) = self.idempotency_key {
            client = client.with_idempotency_key(key);
        }
        if let Command::Events {
            after_rev,
            follow: true,
        } = self.command
        {
            let mut events = client.events(after_rev).await?;
            while let Some(entry) = events.next_commit().await? {
                output::print(&entry, self.json)?;
            }
            return Ok(());
        }
        let raw_skill = matches!(self.command, Command::Skill(_)) && !self.json;
        let value = commands::execute(&client, self.command, self.dry_run, self.json).await?;
        if raw_skill && let Some(md) = value.as_str() {
            use std::io::Write;
            std::io::stdout().lock().write_all(md.as_bytes())?;
            return Ok(());
        }
        output::print(&value, self.json)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let machine = cli.json;
    match cli.run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let api = match e.downcast_ref::<ClientError>() {
                Some(ClientError::Api(api)) => Some(api),
                _ => None,
            };
            if machine {
                let error: Value = api
                    .map(|a| json!(a))
                    .unwrap_or_else(|| json!({"message":e.to_string()}));
                eprintln!("{}", json!({"error":error}));
            } else {
                eprintln!("plug: {e}");
                if let Some(hint) = api.and_then(|a| a.hint.as_deref()) {
                    eprintln!("Hint: {hint}");
                }
            }
            ExitCode::FAILURE
        }
    }
}
