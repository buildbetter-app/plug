use anyhow::{Context, Result, ensure};
use clap::{ArgGroup, Parser};
use plug_migrate_v1::{
    MappingOptions, default_ontology, kernel,
    mapper::plan,
    migrate,
    v1_source::{HttpSource, Snapshot},
};
use plug_model::SpaceId;
use plug_plugin_api::StorageDriver;
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Parser)]
#[command(about="Freeze, migrate and verify a read-only v1 ledger in a dedicated v2 space",
    group(ArgGroup::new("source").args(["input_json","v1_server"]).required(true)),
    group(ArgGroup::new("target").args(["target_sqlite","target_postgres_url"])))]
struct Args {
    #[arg(long)]
    input_json: Option<PathBuf>,
    /// v1 base URL (or its /rpc/v1 endpoint). PLUG_TOKEN is optional.
    #[arg(long)]
    v1_server: Option<String>,
    #[arg(long, requires = "v1_server")]
    v1_console: Option<String>,
    /// Comma-separated project scopes. Omit to discover via console health.
    #[arg(long, value_delimiter = ',', requires = "v1_server")]
    scopes: Vec<String>,
    /// Atomically save the frozen source to a new file before planning.
    #[arg(long)]
    export_snapshot: Option<PathBuf>,
    /// JSON object (or file path) mapping a project key or trailing-* pattern to its parent.
    #[arg(long)]
    project_hierarchy: Option<String>,
    #[arg(long)]
    create_obligations: bool,
    #[arg(long)]
    target_sqlite: Option<PathBuf>,
    #[arg(long)]
    target_postgres_url: Option<String>,
    #[arg(long)]
    ontology: Option<PathBuf>,
    #[arg(long, default_value = "buildbetter-eng")]
    space_id: String,
    /// Print the migration plan without opening the target.
    #[arg(long)]
    dry_run: bool,
}

fn output_path(path: &Path) -> Result<PathBuf> {
    let resolved = if path.exists() {
        fs::canonicalize(path)?
    } else {
        ensure!(
            fs::symlink_metadata(path).is_err(),
            "dangling symlink at output path"
        );
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::canonicalize(dir)?.join(path.file_name().context("invalid output path")?)
    };
    ensure!(
        !["/home/dev/plug", "/home/dev/beads"]
            .iter()
            .any(|p| resolved.starts_with(p)),
        "protected v1 path"
    );
    Ok(resolved)
}

#[cfg(unix)]
fn aliases(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    a == b
        || matches!((a.metadata(),b.metadata()),(Ok(x),Ok(y)) if x.dev()==y.dev() && x.ino()==y.ino())
}
#[cfg(not(unix))]
fn aliases(a: &Path, b: &Path) -> bool {
    a == b
}

#[tokio::main]
async fn main() -> Result<()> {
    let a = Args::parse();
    ensure!(
        a.dry_run || a.target_sqlite.is_some() || a.target_postgres_url.is_some(),
        "migration needs --target-sqlite or --target-postgres-url"
    );
    let space = SpaceId::parse(a.space_id)?;
    let mut input_paths = vec![];
    if let Some(s) = &a.input_json {
        input_paths.push(fs::canonicalize(s)?);
    }
    let doc = if let Some(path) = a.ontology {
        input_paths.push(fs::canonicalize(&path)?);
        serde_json::from_slice(&fs::read(path)?)?
    } else {
        default_ontology()
    };
    let hierarchy = match a.project_hierarchy {
        Some(h) if h.trim_start().starts_with('{') => serde_json::from_str(&h)?,
        Some(h) => {
            input_paths.push(fs::canonicalize(&h)?);
            serde_json::from_slice(&fs::read(h)?)?
        }
        None => Default::default(),
    };
    let opts = MappingOptions {
        hierarchy,
        create_obligations: a.create_obligations,
    };
    let export = a.export_snapshot.as_deref().map(output_path).transpose()?;
    if let Some(path) = &export {
        input_paths.push(path.clone());
    }
    let target = a.target_sqlite.as_deref().map(output_path).transpose()?;
    if let Some(path) = &target {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            let file = output_path(Path::new(&name))?;
            ensure!(
                !input_paths.iter().any(|p| aliases(p, &file)),
                "target overlaps a source or export path"
            );
        }
    }
    if let Some(dsn) = &a.target_postgres_url {
        let pg = dsn
            .parse::<sqlx::postgres::PgConnectOptions>()
            .map_err(|_| anyhow::anyhow!("invalid target PostgreSQL URL"))?;
        ensure!(
            pg.get_port() != 55433 && !pg.get_host().eq_ignore_ascii_case("plug-ledger-pg17"),
            "protected v1 database"
        );
    }
    let source = if let Some(path) = a.input_json {
        Snapshot::read(&path)?
    } else {
        HttpSource::new(
            a.v1_server.as_deref().unwrap(),
            a.v1_console.as_deref().unwrap_or("http://127.0.0.1:7790"),
            std::env::var("PLUG_TOKEN").ok(),
        )?
        .capture(&a.scopes)
        .await?
    };
    if let Some(path) = export {
        source.freeze(&path)?;
    }
    let p = plan(&source, &opts.hierarchy, opts.create_obligations)?;
    if a.dry_run {
        let bundle = plug_std::StdBundle::new(
            Arc::new(plug_kernel::InMemoryStorageDriver::new()),
            Arc::new(plug_plugin_api::SystemClock),
        );
        plug_kernel::CompiledOntology::compile(&space, &doc, &bundle.graph_plugins())?;
        println!("{}", serde_json::to_string_pretty(&p)?);
        return Ok(());
    }
    let store: Arc<dyn StorageDriver> = if let Some(path) = target {
        Arc::new(plug_store_sqlite::SqliteStorageDriver::open_path(path).await?)
    } else {
        Arc::new(
            plug_store_postgres::PostgresStorageDriver::connect(
                a.target_postgres_url.as_deref().unwrap(),
            )
            .await?,
        )
    };
    let parity = migrate(&source, &kernel(store), &space, &doc, &opts).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"plan":p,"parity":parity}))?
    );
    ensure!(parity.ok, "migration parity failed");
    Ok(())
}
