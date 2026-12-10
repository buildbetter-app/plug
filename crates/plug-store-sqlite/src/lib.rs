use std::collections::HashMap;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use compact_str::CompactString;
use plug_model::{
    CommittedEntry, Digest, Edge, EdgeKindKey, Endpoint, Epoch, Incarnation, Node, NodeId,
    OntologyDocument, PluginId, Revision, SpaceId, SpaceMeta, TypeKey,
};
use plug_plugin_api::{
    CommitBatch, IdempotencyRecord, PluginStateOp, StorageDriver, StorageError, StorageReader,
};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{QueryBuilder, Row, Sqlite, SqliteExecutor, SqlitePool, Transaction};
use tokio::sync::Mutex;

const HISTORY_ASC: &str = "SELECT entry_json, redacted FROM revisions
    WHERE space_id = ?1 AND rev > ?2 ORDER BY rev ASC LIMIT ?3";
const HISTORY_DESC: &str = "SELECT entry_json, redacted FROM revisions
    WHERE space_id = ?1 AND rev <= ?2 ORDER BY rev DESC LIMIT ?3";

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS spaces (
    space_id            TEXT PRIMARY KEY,
    incarnation         TEXT NOT NULL,
    head_rev            INTEGER NOT NULL,
    history_floor       INTEGER NOT NULL,
    ontology_rev        INTEGER NOT NULL,
    last_commit_ts_ms   INTEGER NOT NULL,
    writer_epoch        INTEGER NOT NULL,
    writer_holder       TEXT,
    lease_expires_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ontologies (
    space_id       TEXT NOT NULL,
    version        INTEGER NOT NULL,
    doc_json       TEXT NOT NULL,
    digest         BLOB NOT NULL,
    applied_at_ms  INTEGER NOT NULL,
    PRIMARY KEY (space_id, version)
);

CREATE TABLE IF NOT EXISTS nodes (
    space_id       TEXT NOT NULL,
    id             TEXT NOT NULL,
    node_type      TEXT NOT NULL,
    fields_json    TEXT NOT NULL,
    rev            INTEGER NOT NULL,
    created_at_ms  INTEGER NOT NULL,
    updated_at_ms  INTEGER NOT NULL,
    created_by     TEXT NOT NULL,
    PRIMARY KEY (space_id, id)
);
CREATE INDEX IF NOT EXISTS idx_nodes_type ON nodes (space_id, node_type, id);

CREATE TABLE IF NOT EXISTS edges (
    space_id       TEXT NOT NULL,
    from_id        TEXT NOT NULL,
    kind           TEXT NOT NULL,
    to_kind        TEXT NOT NULL,
    to_id          TEXT NOT NULL,
    props_json     TEXT NOT NULL,
    rev            INTEGER NOT NULL,
    created_at_ms  INTEGER NOT NULL,
    PRIMARY KEY (space_id, from_id, kind, to_kind, to_id)
);
CREATE INDEX IF NOT EXISTS idx_edges_reverse ON edges (space_id, to_kind, to_id, kind, from_id);

CREATE TABLE IF NOT EXISTS node_indexes (
    space_id       TEXT NOT NULL,
    index_name     TEXT NOT NULL,
    key_tuple      BLOB NOT NULL,
    node_id        TEXT NOT NULL,
    is_unique      INTEGER NOT NULL,
    PRIMARY KEY (space_id, index_name, key_tuple, node_id)
);
CREATE INDEX IF NOT EXISTS idx_node_indexes_by_node ON node_indexes (space_id, node_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_node_indexes_unique
    ON node_indexes (space_id, index_name, key_tuple)
    WHERE is_unique = 1;

CREATE TABLE IF NOT EXISTS revisions (
    space_id       TEXT NOT NULL,
    rev            INTEGER NOT NULL,
    entry_json     TEXT NOT NULL,
    redacted       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (space_id, rev)
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    space_id       TEXT NOT NULL,
    key_hash       BLOB NOT NULL,
    params_hash    BLOB NOT NULL,
    commit_json    TEXT NOT NULL,
    expires_at_ms  INTEGER NOT NULL,
    PRIMARY KEY (space_id, key_hash)
);

CREATE TABLE IF NOT EXISTS blobs (
    space_id       TEXT NOT NULL,
    digest         BLOB NOT NULL,
    bytes          BLOB NOT NULL,
    created_at_ms  INTEGER NOT NULL,
    pinned         INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (space_id, digest)
);

CREATE TABLE IF NOT EXISTS plugin_state (
    space_id       TEXT NOT NULL,
    plugin_id      TEXT NOT NULL,
    key            BLOB NOT NULL,
    value          BLOB NOT NULL,
    expires_at_ms  INTEGER,
    PRIMARY KEY (space_id, plugin_id, key)
);
"#;

#[derive(Clone)]
pub struct SqliteStorageDriver {
    pool: SqlitePool,
    wal_mode: bool,
}

impl SqliteStorageDriver {
    /// Opens (or creates) a WAL-mode SQLite file for production / local daemon use.
    pub async fn open_path(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let opts = SqliteConnectOptions::new()
            .filename(path.as_ref())
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(opts)
            .await
            .map_err(map_sqlx_err)?;
        let driver = Self {
            pool,
            wal_mode: true,
        };
        driver.migrate().await?;
        Ok(driver)
    }

    /// Opens an in-memory SQLite database (single connection, useful for unit tests).
    pub async fn open_in_memory() -> Result<Self, StorageError> {
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")
            .map_err(map_sqlx_err)?
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .map_err(map_sqlx_err)?;
        let driver = Self {
            pool,
            wal_mode: false,
        };
        driver.migrate().await?;
        Ok(driver)
    }

    /// Runs `PRAGMA integrity_check` and fails if SQLite reports any corruption.
    pub async fn integrity_check(&self) -> Result<(), StorageError> {
        let row = sqlx::query("PRAGMA integrity_check")
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        let status: String = row.get(0);
        if status.eq_ignore_ascii_case("ok") {
            Ok(())
        } else {
            Err(StorageError::Backend(format!(
                "sqlite integrity_check failed: {status}"
            )))
        }
    }

    /// Disables or configures SQLite WAL autocheckpoint page threshold on pooled connections.
    pub async fn set_wal_autocheckpoint(&self, pages: i64) -> Result<(), StorageError> {
        sqlx::query(&format!("PRAGMA wal_autocheckpoint = {pages}"))
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn migrate(&self) -> Result<(), StorageError> {
        sqlx::raw_sql(SCHEMA_SQL)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(())
    }
}

/// Non-transactional pool reader used only for single-connection `:memory:` databases.
struct SqlitePoolReader {
    pool: SqlitePool,
    space_id: SpaceId,
}

const SNAPSHOT_NODE_CACHE_LIMIT: usize = 512;
const SQLITE_BATCH_CHUNK: usize = 500;

#[derive(Default)]
struct SnapshotReadCache {
    ontologies: HashMap<u64, Option<Arc<OntologyDocument>>>,
    nodes: HashMap<NodeId, Option<Node>>,
}

/// True point-in-time WAL snapshot reader (`BEGIN DEFERRED` with pinned WAL read mark).
/// Guarantees G2 linearizable snapshot isolation even while concurrent writers commit.
struct SqliteWalSnapshotReader {
    tx: Mutex<Transaction<'static, Sqlite>>,
    space_id: SpaceId,
    space_meta: SpaceMeta,
    cache: StdMutex<SnapshotReadCache>,
}

async fn exec_space_meta<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
) -> Result<SpaceMeta, StorageError> {
    fetch_space_meta_exec(exec, space_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))
}

async fn exec_get_ontology<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
    version: u64,
) -> Result<Option<OntologyDocument>, StorageError> {
    let row = sqlx::query("SELECT doc_json FROM ontologies WHERE space_id = ?1 AND version = ?2")
        .bind(space_id.as_str())
        .bind(version as i64)
        .fetch_optional(exec)
        .await
        .map_err(map_sqlx_err)?;
    match row {
        Some(r) => {
            let s: String = r.get("doc_json");
            let doc = serde_json::from_str(&s)
                .map_err(|e| StorageError::Backend(format!("corrupt ontology json: {e}")))?;
            Ok(Some(doc))
        }
        None => Ok(None),
    }
}

async fn exec_get_node<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
    id: NodeId,
) -> Result<Option<Node>, StorageError> {
    let row = sqlx::query(
        "SELECT id, node_type, fields_json, rev, created_at_ms, updated_at_ms, created_by \
         FROM nodes WHERE space_id = ?1 AND id = ?2",
    )
    .bind(space_id.as_str())
    .bind(id.to_string())
    .fetch_optional(exec)
    .await
    .map_err(map_sqlx_err)?;
    row.map(|r| decode_node(space_id, &r)).transpose()
}

async fn exec_scan_nodes<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
    node_type: Option<&TypeKey>,
    after: Option<NodeId>,
    limit: usize,
) -> Result<Vec<Node>, StorageError> {
    let after_str = after.map(|id| id.to_string()).unwrap_or_default();
    let rows = if let Some(nt) = node_type {
        sqlx::query(
            "SELECT id, node_type, fields_json, rev, created_at_ms, updated_at_ms, created_by \
             FROM nodes WHERE space_id = ?1 AND node_type = ?2 AND id > ?3 \
             ORDER BY id ASC LIMIT ?4",
        )
        .bind(space_id.as_str())
        .bind(nt.as_str())
        .bind(&after_str)
        .bind(limit as i64)
        .fetch_all(exec)
        .await
        .map_err(map_sqlx_err)?
    } else {
        sqlx::query(
            "SELECT id, node_type, fields_json, rev, created_at_ms, updated_at_ms, created_by \
             FROM nodes WHERE space_id = ?1 AND id > ?2 \
             ORDER BY id ASC LIMIT ?3",
        )
        .bind(space_id.as_str())
        .bind(&after_str)
        .bind(limit as i64)
        .fetch_all(exec)
        .await
        .map_err(map_sqlx_err)?
    };
    rows.iter().map(|r| decode_node(space_id, r)).collect()
}

async fn exec_scan_index<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
    index_name: &str,
    prefix: &[u8],
    after: Option<(&[u8], NodeId)>,
    limit: usize,
) -> Result<Vec<(Vec<u8>, NodeId)>, StorageError> {
    let upper = prefix_upper_bound(prefix);
    let rows = match (after, upper) {
        (Some((after_t, after_id)), Some(ub)) => {
            sqlx::query(
                "SELECT key_tuple, node_id FROM node_indexes \
                 WHERE space_id = ?1 AND index_name = ?2 \
                   AND key_tuple >= ?3 AND key_tuple < ?4 \
                   AND (key_tuple > ?5 OR (key_tuple = ?5 AND node_id > ?6)) \
                 ORDER BY key_tuple ASC, node_id ASC LIMIT ?7",
            )
            .bind(space_id.as_str())
            .bind(index_name)
            .bind(prefix)
            .bind(&ub)
            .bind(after_t)
            .bind(after_id.to_string())
            .bind(limit as i64)
            .fetch_all(exec)
            .await
            .map_err(map_sqlx_err)?
        }
        (Some((after_t, after_id)), None) => {
            sqlx::query(
                "SELECT key_tuple, node_id FROM node_indexes \
                 WHERE space_id = ?1 AND index_name = ?2 \
                   AND key_tuple >= ?3 \
                   AND (key_tuple > ?4 OR (key_tuple = ?4 AND node_id > ?5)) \
                 ORDER BY key_tuple ASC, node_id ASC LIMIT ?6",
            )
            .bind(space_id.as_str())
            .bind(index_name)
            .bind(prefix)
            .bind(after_t)
            .bind(after_id.to_string())
            .bind(limit as i64)
            .fetch_all(exec)
            .await
            .map_err(map_sqlx_err)?
        }
        (None, Some(ub)) => {
            sqlx::query(
                "SELECT key_tuple, node_id FROM node_indexes \
                 WHERE space_id = ?1 AND index_name = ?2 \
                   AND key_tuple >= ?3 AND key_tuple < ?4 \
                 ORDER BY key_tuple ASC, node_id ASC LIMIT ?5",
            )
            .bind(space_id.as_str())
            .bind(index_name)
            .bind(prefix)
            .bind(&ub)
            .bind(limit as i64)
            .fetch_all(exec)
            .await
            .map_err(map_sqlx_err)?
        }
        (None, None) => {
            sqlx::query(
                "SELECT key_tuple, node_id FROM node_indexes \
                 WHERE space_id = ?1 AND index_name = ?2 \
                   AND key_tuple >= ?3 \
                 ORDER BY key_tuple ASC, node_id ASC LIMIT ?4",
            )
            .bind(space_id.as_str())
            .bind(index_name)
            .bind(prefix)
            .bind(limit as i64)
            .fetch_all(exec)
            .await
            .map_err(map_sqlx_err)?
        }
    };

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let tuple: Vec<u8> = r.get("key_tuple");
        let nid_str: String = r.get("node_id");
        let nid: NodeId = nid_str
            .parse()
            .map_err(|e| StorageError::Backend(format!("corrupt node_id: {e}")))?;
        out.push((tuple, nid));
    }
    Ok(out)
}

async fn exec_get_unique_index<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
    index_name: &str,
    key_tuple: &[u8],
) -> Result<Option<NodeId>, StorageError> {
    let row = sqlx::query(
        "SELECT node_id FROM node_indexes \
         WHERE space_id = ?1 AND index_name = ?2 AND key_tuple = ?3 AND is_unique = 1 LIMIT 1",
    )
    .bind(space_id.as_str())
    .bind(index_name)
    .bind(key_tuple)
    .fetch_optional(exec)
    .await
    .map_err(map_sqlx_err)?;
    match row {
        Some(r) => {
            let s: String = r.get("node_id");
            Ok(Some(
                s.parse()
                    .map_err(|e| StorageError::Backend(format!("corrupt node_id: {e}")))?,
            ))
        }
        None => Ok(None),
    }
}

async fn exec_get_edge<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
    from: NodeId,
    kind: &EdgeKindKey,
    to: &Endpoint,
) -> Result<Option<Edge>, StorageError> {
    let row = sqlx::query(
        "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
         FROM edges WHERE space_id = ?1 AND from_id = ?2 AND kind = ?3 AND to_kind = ?4 AND to_id = ?5",
    )
    .bind(space_id.as_str())
    .bind(from.to_string())
    .bind(kind.as_str())
    .bind(to.to_kind_tag())
    .bind(to.to_id_string())
    .fetch_optional(exec)
    .await
    .map_err(map_sqlx_err)?;
    row.map(|r| decode_edge(space_id, &r)).transpose()
}

async fn exec_list_edges_out<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
    from: NodeId,
    kind: Option<&EdgeKindKey>,
) -> Result<Vec<Edge>, StorageError> {
    let rows = if let Some(k) = kind {
        sqlx::query(
            "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
             FROM edges WHERE space_id = ?1 AND from_id = ?2 AND kind = ?3",
        )
        .bind(space_id.as_str())
        .bind(from.to_string())
        .bind(k.as_str())
        .fetch_all(exec)
        .await
        .map_err(map_sqlx_err)?
    } else {
        sqlx::query(
            "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
             FROM edges WHERE space_id = ?1 AND from_id = ?2",
        )
        .bind(space_id.as_str())
        .bind(from.to_string())
        .fetch_all(exec)
        .await
        .map_err(map_sqlx_err)?
    };
    rows.iter().map(|r| decode_edge(space_id, r)).collect()
}

async fn exec_list_edges_in<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
    to: &Endpoint,
    kind: Option<&EdgeKindKey>,
) -> Result<Vec<Edge>, StorageError> {
    let rows = if let Some(k) = kind {
        sqlx::query(
            "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
             FROM edges WHERE space_id = ?1 AND to_kind = ?2 AND to_id = ?3 AND kind = ?4",
        )
        .bind(space_id.as_str())
        .bind(to.to_kind_tag())
        .bind(to.to_id_string())
        .bind(k.as_str())
        .fetch_all(exec)
        .await
        .map_err(map_sqlx_err)?
    } else {
        sqlx::query(
            "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
             FROM edges WHERE space_id = ?1 AND to_kind = ?2 AND to_id = ?3",
        )
        .bind(space_id.as_str())
        .bind(to.to_kind_tag())
        .bind(to.to_id_string())
        .fetch_all(exec)
        .await
        .map_err(map_sqlx_err)?
    };
    rows.iter().map(|r| decode_edge(space_id, r)).collect()
}

async fn exec_list_edges_out_batch<'e, E: SqliteExecutor<'e> + Copy>(
    exec: E,
    space_id: &SpaceId,
    from_ids: &[NodeId],
    kind: Option<&EdgeKindKey>,
) -> Result<Vec<Edge>, StorageError> {
    if from_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for chunk in from_ids.chunks(SQLITE_BATCH_CHUNK) {
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
             FROM edges WHERE space_id = ",
        );
        qb.push_bind(space_id.as_str());
        if let Some(k) = kind {
            qb.push(" AND kind = ");
            qb.push_bind(k.as_str());
        }
        qb.push(" AND from_id IN (");
        let mut sep = qb.separated(", ");
        for id in chunk {
            sep.push_bind(id.to_string());
        }
        sep.push_unseparated(")");
        let rows = qb.build().fetch_all(exec).await.map_err(map_sqlx_err)?;
        for r in &rows {
            out.push(decode_edge(space_id, r)?);
        }
    }
    Ok(out)
}

async fn exec_list_edges_out_batch_tx(
    tx: &mut Transaction<'static, Sqlite>,
    space_id: &SpaceId,
    from_ids: &[NodeId],
    kind: Option<&EdgeKindKey>,
) -> Result<Vec<Edge>, StorageError> {
    if from_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for chunk in from_ids.chunks(SQLITE_BATCH_CHUNK) {
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
             FROM edges WHERE space_id = ",
        );
        qb.push_bind(space_id.as_str());
        if let Some(k) = kind {
            qb.push(" AND kind = ");
            qb.push_bind(k.as_str());
        }
        qb.push(" AND from_id IN (");
        let mut sep = qb.separated(", ");
        for id in chunk {
            sep.push_bind(id.to_string());
        }
        sep.push_unseparated(")");
        let rows = qb.build().fetch_all(&mut **tx).await.map_err(map_sqlx_err)?;
        for r in &rows {
            out.push(decode_edge(space_id, r)?);
        }
    }
    Ok(out)
}

async fn exec_list_edges_in_batch<'e, E: SqliteExecutor<'e> + Copy>(
    exec: E,
    space_id: &SpaceId,
    to_endpoints: &[Endpoint],
    kind: Option<&EdgeKindKey>,
) -> Result<Vec<Edge>, StorageError> {
    if to_endpoints.is_empty() {
        return Ok(Vec::new());
    }
    let mut by_kind: HashMap<&'static str, Vec<String>> = HashMap::new();
    for ep in to_endpoints {
        by_kind
            .entry(ep.to_kind_tag())
            .or_default()
            .push(ep.to_id_string());
    }
    let mut out = Vec::new();
    for (to_kind, ids) in by_kind {
        for chunk in ids.chunks(SQLITE_BATCH_CHUNK) {
            let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
                "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
                 FROM edges WHERE space_id = ",
            );
            qb.push_bind(space_id.as_str());
            qb.push(" AND to_kind = ");
            qb.push_bind(to_kind);
            if let Some(k) = kind {
                qb.push(" AND kind = ");
                qb.push_bind(k.as_str());
            }
            qb.push(" AND to_id IN (");
            let mut sep = qb.separated(", ");
            for id in chunk {
                sep.push_bind(id.as_str());
            }
            sep.push_unseparated(")");
            let rows = qb.build().fetch_all(exec).await.map_err(map_sqlx_err)?;
            for r in &rows {
                out.push(decode_edge(space_id, r)?);
            }
        }
    }
    Ok(out)
}

async fn exec_list_edges_in_batch_tx(
    tx: &mut Transaction<'static, Sqlite>,
    space_id: &SpaceId,
    to_endpoints: &[Endpoint],
    kind: Option<&EdgeKindKey>,
) -> Result<Vec<Edge>, StorageError> {
    if to_endpoints.is_empty() {
        return Ok(Vec::new());
    }
    let mut by_kind: HashMap<&'static str, Vec<String>> = HashMap::new();
    for ep in to_endpoints {
        by_kind
            .entry(ep.to_kind_tag())
            .or_default()
            .push(ep.to_id_string());
    }
    let mut out = Vec::new();
    for (to_kind, ids) in by_kind {
        for chunk in ids.chunks(SQLITE_BATCH_CHUNK) {
            let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
                "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
                 FROM edges WHERE space_id = ",
            );
            qb.push_bind(space_id.as_str());
            qb.push(" AND to_kind = ");
            qb.push_bind(to_kind);
            if let Some(k) = kind {
                qb.push(" AND kind = ");
                qb.push_bind(k.as_str());
            }
            qb.push(" AND to_id IN (");
            let mut sep = qb.separated(", ");
            for id in chunk {
                sep.push_bind(id.as_str());
            }
            sep.push_unseparated(")");
            let rows = qb.build().fetch_all(&mut **tx).await.map_err(map_sqlx_err)?;
            for r in &rows {
                out.push(decode_edge(space_id, r)?);
            }
        }
    }
    Ok(out)
}

async fn exec_get_plugin_state<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
    plugin_id: &PluginId,
    key: &[u8],
    now_ms: i64,
) -> Result<Option<Vec<u8>>, StorageError> {
    let row = sqlx::query(
        "SELECT value FROM plugin_state \
         WHERE space_id = ?1 AND plugin_id = ?2 AND key = ?3 \
           AND (expires_at_ms IS NULL OR expires_at_ms > ?4)",
    )
    .bind(space_id.as_str())
    .bind(plugin_id.as_str())
    .bind(key)
    .bind(now_ms)
    .fetch_optional(exec)
    .await
    .map_err(map_sqlx_err)?;
    Ok(row.map(|r| r.get("value")))
}

async fn exec_scan_plugin_state<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
    plugin_id: &PluginId,
    prefix: &[u8],
    now_ms: i64,
    limit: usize,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
    let upper = prefix_upper_bound(prefix);
    let rows = if let Some(ub) = upper {
        sqlx::query(
            "SELECT key, value FROM plugin_state \
             WHERE space_id = ?1 AND plugin_id = ?2 AND key >= ?3 AND key < ?4 \
               AND (expires_at_ms IS NULL OR expires_at_ms > ?5) \
             ORDER BY key ASC LIMIT ?6",
        )
        .bind(space_id.as_str())
        .bind(plugin_id.as_str())
        .bind(prefix)
        .bind(&ub)
        .bind(now_ms)
        .bind(limit as i64)
        .fetch_all(exec)
        .await
        .map_err(map_sqlx_err)?
    } else {
        sqlx::query(
            "SELECT key, value FROM plugin_state \
             WHERE space_id = ?1 AND plugin_id = ?2 AND key >= ?3 \
               AND (expires_at_ms IS NULL OR expires_at_ms > ?4) \
             ORDER BY key ASC LIMIT ?5",
        )
        .bind(space_id.as_str())
        .bind(plugin_id.as_str())
        .bind(prefix)
        .bind(now_ms)
        .bind(limit as i64)
        .fetch_all(exec)
        .await
        .map_err(map_sqlx_err)?
    };
    Ok(rows
        .into_iter()
        .map(|r| (r.get("key"), r.get("value")))
        .collect())
}

async fn exec_has_blob<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
    digest: Digest,
) -> Result<bool, StorageError> {
    let row = sqlx::query("SELECT 1 FROM blobs WHERE space_id = ?1 AND digest = ?2 LIMIT 1")
        .bind(space_id.as_str())
        .bind(&digest.0[..])
        .fetch_optional(exec)
        .await
        .map_err(map_sqlx_err)?;
    Ok(row.is_some())
}

async fn exec_get_idempotency<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
    key_hash: Digest,
    now_ms: i64,
) -> Result<Option<IdempotencyRecord>, StorageError> {
    let row = sqlx::query(
        "SELECT params_hash, commit_json, expires_at_ms FROM idempotency_keys \
         WHERE space_id = ?1 AND key_hash = ?2 AND expires_at_ms > ?3",
    )
    .bind(space_id.as_str())
    .bind(&key_hash.0[..])
    .bind(now_ms)
    .fetch_optional(exec)
    .await
    .map_err(map_sqlx_err)?;
    match row {
        Some(r) => {
            let pbytes: Vec<u8> = r.get("params_hash");
            let arr: [u8; 32] = pbytes
                .try_into()
                .map_err(|_| StorageError::Backend("corrupt params_hash".into()))?;
            let cjson: String = r.get("commit_json");
            let commit = serde_json::from_str(&cjson)
                .map_err(|e| StorageError::Backend(format!("corrupt commit_json: {e}")))?;
            Ok(Some(IdempotencyRecord {
                key_hash,
                params_hash: Digest(arr),
                commit,
                expires_at_ms: r.get("expires_at_ms"),
            }))
        }
        None => Ok(None),
    }
}

async fn exec_scan_revisions<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
    sql: &'static str,
    bound: u64,
    limit: usize,
) -> Result<Vec<CommittedEntry>, StorageError> {
    let rows = sqlx::query(sql)
        .bind(space_id.as_str())
        .bind(i64::try_from(bound).unwrap_or(i64::MAX))
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(exec)
        .await
        .map_err(map_sqlx_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let s: String = r.get("entry_json");
        let mut entry: CommittedEntry = serde_json::from_str(&s)
            .map_err(|e| StorageError::Backend(format!("corrupt revision json: {e}")))?;
        let redacted: i64 = r.get("redacted");
        if redacted != 0 {
            entry.redacted = true;
            entry.node_diffs.clear();
            entry.edge_diffs.clear();
        }
        out.push(entry);
    }
    Ok(out)
}

#[async_trait]
impl StorageReader for SqlitePoolReader {
    async fn space_meta(&self) -> Result<SpaceMeta, StorageError> {
        exec_space_meta(&self.pool, &self.space_id).await
    }
    async fn get_ontology(&self, version: u64) -> Result<Option<OntologyDocument>, StorageError> {
        exec_get_ontology(&self.pool, &self.space_id, version).await
    }
    async fn get_node(&self, id: NodeId) -> Result<Option<Node>, StorageError> {
        exec_get_node(&self.pool, &self.space_id, id).await
    }
    async fn scan_nodes(
        &self,
        node_type: Option<&TypeKey>,
        after: Option<NodeId>,
        limit: usize,
    ) -> Result<Vec<Node>, StorageError> {
        exec_scan_nodes(&self.pool, &self.space_id, node_type, after, limit).await
    }
    async fn scan_index(
        &self,
        index_name: &str,
        prefix: &[u8],
        after: Option<(&[u8], NodeId)>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, NodeId)>, StorageError> {
        exec_scan_index(&self.pool, &self.space_id, index_name, prefix, after, limit).await
    }
    async fn get_unique_index(
        &self,
        index_name: &str,
        key_tuple: &[u8],
    ) -> Result<Option<NodeId>, StorageError> {
        exec_get_unique_index(&self.pool, &self.space_id, index_name, key_tuple).await
    }
    async fn get_edge(
        &self,
        from: NodeId,
        kind: &EdgeKindKey,
        to: &Endpoint,
    ) -> Result<Option<Edge>, StorageError> {
        exec_get_edge(&self.pool, &self.space_id, from, kind, to).await
    }
    async fn list_edges_out(
        &self,
        from: NodeId,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        exec_list_edges_out(&self.pool, &self.space_id, from, kind).await
    }
    async fn list_edges_in(
        &self,
        to: &Endpoint,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        exec_list_edges_in(&self.pool, &self.space_id, to, kind).await
    }
    async fn list_edges_out_batch(
        &self,
        from_ids: &[NodeId],
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        exec_list_edges_out_batch(&self.pool, &self.space_id, from_ids, kind).await
    }
    async fn list_edges_in_batch(
        &self,
        to_endpoints: &[Endpoint],
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        exec_list_edges_in_batch(&self.pool, &self.space_id, to_endpoints, kind).await
    }
    async fn get_plugin_state(
        &self,
        plugin_id: &PluginId,
        key: &[u8],
        now_ms: i64,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        exec_get_plugin_state(&self.pool, &self.space_id, plugin_id, key, now_ms).await
    }
    async fn scan_plugin_state(
        &self,
        plugin_id: &PluginId,
        prefix: &[u8],
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
        exec_scan_plugin_state(&self.pool, &self.space_id, plugin_id, prefix, now_ms, limit).await
    }
    async fn has_blob(&self, digest: Digest) -> Result<bool, StorageError> {
        exec_has_blob(&self.pool, &self.space_id, digest).await
    }
    async fn get_idempotency(
        &self,
        key_hash: Digest,
        now_ms: i64,
    ) -> Result<Option<IdempotencyRecord>, StorageError> {
        exec_get_idempotency(&self.pool, &self.space_id, key_hash, now_ms).await
    }
    async fn scan_revisions(
        &self,
        after_rev: Revision,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        exec_scan_revisions(&self.pool, &self.space_id, HISTORY_ASC, after_rev.0, limit).await
    }

    async fn scan_revisions_desc(
        &self,
        before_rev: Option<Revision>,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        let upper = before_rev.map_or(u64::MAX, |r| r.0.saturating_sub(1));
        exec_scan_revisions(&self.pool, &self.space_id, HISTORY_DESC, upper, limit).await
    }
}

#[async_trait]
impl StorageReader for SqliteWalSnapshotReader {
    async fn space_meta(&self) -> Result<SpaceMeta, StorageError> {
        Ok(self.space_meta.clone())
    }
    async fn get_ontology(&self, version: u64) -> Result<Option<OntologyDocument>, StorageError> {
        Ok(self
            .get_ontology_arc(version)
            .await?
            .map(|arc| (*arc).clone()))
    }
    async fn get_ontology_arc(
        &self,
        version: u64,
    ) -> Result<Option<Arc<OntologyDocument>>, StorageError> {
        if let Some(cached) = self
            .cache
            .lock()
            .expect("snapshot cache lock")
            .ontologies
            .get(&version)
        {
            return Ok(cached.clone());
        }
        let doc = {
            let mut tx = self.tx.lock().await;
            exec_get_ontology(&mut **tx, &self.space_id, version)
                .await?
                .map(Arc::new)
        };
        self.cache
            .lock()
            .expect("snapshot cache lock")
            .ontologies
            .insert(version, doc.clone());
        Ok(doc)
    }
    async fn get_node(&self, id: NodeId) -> Result<Option<Node>, StorageError> {
        if let Some(cached) = self
            .cache
            .lock()
            .expect("snapshot cache lock")
            .nodes
            .get(&id)
        {
            return Ok(cached.clone());
        }
        let node = {
            let mut tx = self.tx.lock().await;
            exec_get_node(&mut **tx, &self.space_id, id).await?
        };
        let mut cache = self.cache.lock().expect("snapshot cache lock");
        if cache.nodes.len() < SNAPSHOT_NODE_CACHE_LIMIT {
            cache.nodes.insert(id, node.clone());
        }
        Ok(node)
    }
    async fn scan_nodes(
        &self,
        node_type: Option<&TypeKey>,
        after: Option<NodeId>,
        limit: usize,
    ) -> Result<Vec<Node>, StorageError> {
        let mut tx = self.tx.lock().await;
        exec_scan_nodes(&mut **tx, &self.space_id, node_type, after, limit).await
    }
    async fn scan_index(
        &self,
        index_name: &str,
        prefix: &[u8],
        after: Option<(&[u8], NodeId)>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, NodeId)>, StorageError> {
        let mut tx = self.tx.lock().await;
        exec_scan_index(&mut **tx, &self.space_id, index_name, prefix, after, limit).await
    }
    async fn get_unique_index(
        &self,
        index_name: &str,
        key_tuple: &[u8],
    ) -> Result<Option<NodeId>, StorageError> {
        let mut tx = self.tx.lock().await;
        exec_get_unique_index(&mut **tx, &self.space_id, index_name, key_tuple).await
    }
    async fn get_edge(
        &self,
        from: NodeId,
        kind: &EdgeKindKey,
        to: &Endpoint,
    ) -> Result<Option<Edge>, StorageError> {
        let mut tx = self.tx.lock().await;
        exec_get_edge(&mut **tx, &self.space_id, from, kind, to).await
    }
    async fn list_edges_out(
        &self,
        from: NodeId,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        let mut tx = self.tx.lock().await;
        exec_list_edges_out(&mut **tx, &self.space_id, from, kind).await
    }
    async fn list_edges_in(
        &self,
        to: &Endpoint,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        let mut tx = self.tx.lock().await;
        exec_list_edges_in(&mut **tx, &self.space_id, to, kind).await
    }
    async fn list_edges_out_batch(
        &self,
        from_ids: &[NodeId],
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        let mut tx = self.tx.lock().await;
        exec_list_edges_out_batch_tx(&mut tx, &self.space_id, from_ids, kind).await
    }
    async fn list_edges_in_batch(
        &self,
        to_endpoints: &[Endpoint],
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        let mut tx = self.tx.lock().await;
        exec_list_edges_in_batch_tx(&mut tx, &self.space_id, to_endpoints, kind).await
    }
    async fn get_plugin_state(
        &self,
        plugin_id: &PluginId,
        key: &[u8],
        now_ms: i64,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let mut tx = self.tx.lock().await;
        exec_get_plugin_state(&mut **tx, &self.space_id, plugin_id, key, now_ms).await
    }
    async fn scan_plugin_state(
        &self,
        plugin_id: &PluginId,
        prefix: &[u8],
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
        let mut tx = self.tx.lock().await;
        exec_scan_plugin_state(&mut **tx, &self.space_id, plugin_id, prefix, now_ms, limit).await
    }
    async fn has_blob(&self, digest: Digest) -> Result<bool, StorageError> {
        let mut tx = self.tx.lock().await;
        exec_has_blob(&mut **tx, &self.space_id, digest).await
    }
    async fn get_idempotency(
        &self,
        key_hash: Digest,
        now_ms: i64,
    ) -> Result<Option<IdempotencyRecord>, StorageError> {
        let mut tx = self.tx.lock().await;
        exec_get_idempotency(&mut **tx, &self.space_id, key_hash, now_ms).await
    }
    async fn scan_revisions(
        &self,
        after_rev: Revision,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        let mut tx = self.tx.lock().await;
        exec_scan_revisions(&mut **tx, &self.space_id, HISTORY_ASC, after_rev.0, limit).await
    }

    async fn scan_revisions_desc(
        &self,
        before_rev: Option<Revision>,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        let mut tx = self.tx.lock().await;
        let upper = before_rev.map_or(u64::MAX, |r| r.0.saturating_sub(1));
        exec_scan_revisions(&mut **tx, &self.space_id, HISTORY_DESC, upper, limit).await
    }
}

#[async_trait]
impl StorageDriver for SqliteStorageDriver {
    async fn init_space(
        &self,
        space: &SpaceMeta,
        ontology: &OntologyDocument,
        ontology_digest: Digest,
    ) -> Result<(), StorageError> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_sqlx_err)?;

        let exists = sqlx::query("SELECT 1 FROM spaces WHERE space_id = ?1")
            .bind(space.space_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        if exists.is_some() {
            return Err(StorageError::AlreadyExists(format!(
                "space '{}' already exists",
                space.space_id
            )));
        }

        sqlx::query(
            "INSERT INTO spaces (space_id, incarnation, head_rev, history_floor, ontology_rev, \
             last_commit_ts_ms, writer_epoch, writer_holder, lease_expires_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(space.space_id.as_str())
        .bind(space.incarnation.to_string())
        .bind(space.head_rev.0 as i64)
        .bind(space.history_floor.0 as i64)
        .bind(space.ontology_rev as i64)
        .bind(space.last_commit_ts_ms)
        .bind(space.writer_epoch.0 as i64)
        .bind(space.writer_holder.as_deref())
        .bind(space.lease_expires_at_ms)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let doc_json = serde_json::to_string(ontology)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        sqlx::query(
            "INSERT INTO ontologies (space_id, version, doc_json, digest, applied_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(space.space_id.as_str())
        .bind(space.ontology_rev as i64)
        .bind(&doc_json)
        .bind(&ontology_digest.0[..])
        .bind(space.last_commit_ts_ms)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn get_space_meta(&self, space_id: &SpaceId) -> Result<Option<SpaceMeta>, StorageError> {
        fetch_space_meta(&self.pool, space_id).await
    }

    async fn list_spaces(&self) -> Result<Vec<SpaceMeta>, StorageError> {
        let rows = sqlx::query(
            "SELECT space_id, incarnation, head_rev, history_floor, ontology_rev, \
             last_commit_ts_ms, writer_epoch, writer_holder, lease_expires_at_ms \
             FROM spaces ORDER BY space_id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter().map(decode_space_meta).collect()
    }

    async fn acquire_writer_epoch(
        &self,
        space_id: &SpaceId,
        holder_id: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<Epoch, StorageError> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_sqlx_err)?;
        let row = sqlx::query("SELECT writer_epoch FROM spaces WHERE space_id = ?1")
            .bind(space_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx_err)?
            .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;
        let current: i64 = row.get("writer_epoch");
        let next = (current as u64) + 1;
        sqlx::query(
            "UPDATE spaces SET writer_epoch = ?1, writer_holder = ?2, lease_expires_at_ms = ?3 \
             WHERE space_id = ?4",
        )
        .bind(next as i64)
        .bind(holder_id)
        .bind(now_ms + ttl_ms)
        .bind(space_id.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(Epoch(next))
    }

    async fn snapshot(&self, space_id: &SpaceId) -> Result<Box<dyn StorageReader>, StorageError> {
        if self.wal_mode {
            let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
            // Issuing the first SELECT inside BEGIN DEFERRED pins SQLite's WAL read mark
            // to this exact point-in-time snapshot and caches SpaceMeta for its lifetime.
            let Some(space_meta) = fetch_space_meta_exec(&mut *tx, space_id).await? else {
                return Err(StorageError::NotFound(format!(
                    "space '{space_id}' not found"
                )));
            };
            Ok(Box::new(SqliteWalSnapshotReader {
                tx: Mutex::new(tx),
                space_id: space_id.clone(),
                space_meta,
                cache: StdMutex::new(SnapshotReadCache::default()),
            }))
        } else {
            if fetch_space_meta(&self.pool, space_id).await?.is_none() {
                return Err(StorageError::NotFound(format!(
                    "space '{space_id}' not found"
                )));
            }
            Ok(Box::new(SqlitePoolReader {
                pool: self.pool.clone(),
                space_id: space_id.clone(),
            }))
        }
    }

    async fn commit(
        &self,
        space_id: &SpaceId,
        epoch: Epoch,
        batch: CommitBatch,
    ) -> Result<Revision, StorageError> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_sqlx_err)?;

        let row = sqlx::query(
            "SELECT head_rev, ontology_rev, last_commit_ts_ms, writer_epoch \
             FROM spaces WHERE space_id = ?1",
        )
        .bind(space_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;

        let actual_epoch = row.get::<i64, _>("writer_epoch") as u64;
        let actual_head = Revision(row.get::<i64, _>("head_rev") as u64);
        let actual_ont = row.get::<i64, _>("ontology_rev") as u64;
        let last_ts = row.get::<i64, _>("last_commit_ts_ms");

        if actual_epoch != epoch.0 {
            return Err(StorageError::Fenced {
                expected: epoch.0,
                actual: actual_epoch,
            });
        }
        if actual_head != batch.expected_head_rev {
            return Err(StorageError::Conflict(format!(
                "head_rev mismatch: expected {}, actual {}",
                batch.expected_head_rev, actual_head
            )));
        }
        if actual_ont != batch.expected_ontology_rev {
            return Err(StorageError::Conflict(format!(
                "ontology_rev mismatch: expected {}, actual {}",
                batch.expected_ontology_rev, actual_ont
            )));
        }

        for nid in &batch.delete_nodes {
            sqlx::query("DELETE FROM nodes WHERE space_id = ?1 AND id = ?2")
                .bind(space_id.as_str())
                .bind(nid.to_string())
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        }

        for node in &batch.put_nodes {
            let fjson = serde_json::to_string(&node.fields)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            sqlx::query(
                "INSERT INTO nodes (space_id, id, node_type, fields_json, rev, created_at_ms, updated_at_ms, created_by) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                 ON CONFLICT(space_id, id) DO UPDATE SET \
                   fields_json = excluded.fields_json, \
                   rev = excluded.rev, \
                   updated_at_ms = excluded.updated_at_ms",
            )
            .bind(space_id.as_str())
            .bind(node.id.to_string())
            .bind(node.node_type.as_str())
            .bind(&fjson)
            .bind(node.rev.0 as i64)
            .bind(node.created_at_ms)
            .bind(node.updated_at_ms)
            .bind(node.created_by.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }

        for (from, kind, to) in &batch.delete_edges {
            sqlx::query(
                "DELETE FROM edges WHERE space_id = ?1 AND from_id = ?2 AND kind = ?3 AND to_kind = ?4 AND to_id = ?5",
            )
            .bind(space_id.as_str())
            .bind(from.to_string())
            .bind(kind.as_str())
            .bind(to.to_kind_tag())
            .bind(to.to_id_string())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }

        for edge in &batch.put_edges {
            let pjson = serde_json::to_string(&edge.props)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            sqlx::query(
                "INSERT INTO edges (space_id, from_id, kind, to_kind, to_id, props_json, rev, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                 ON CONFLICT(space_id, from_id, kind, to_kind, to_id) DO UPDATE SET \
                   props_json = excluded.props_json, \
                   rev = excluded.rev",
            )
            .bind(space_id.as_str())
            .bind(edge.from.to_string())
            .bind(edge.kind.as_str())
            .bind(edge.to.to_kind_tag())
            .bind(edge.to.to_id_string())
            .bind(&pjson)
            .bind(edge.rev.0 as i64)
            .bind(edge.created_at_ms)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }

        for nid in &batch.delete_indexes_for_nodes {
            sqlx::query("DELETE FROM node_indexes WHERE space_id = ?1 AND node_id = ?2")
                .bind(space_id.as_str())
                .bind(nid.to_string())
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        }

        for idx in &batch.put_indexes {
            let res = sqlx::query(
                "INSERT INTO node_indexes (space_id, index_name, key_tuple, node_id, is_unique) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .bind(space_id.as_str())
            .bind(idx.index_name.as_str())
            .bind(&idx.key_tuple)
            .bind(idx.node_id.to_string())
            .bind(if idx.unique { 1i64 } else { 0i64 })
            .execute(&mut *tx)
            .await;
            if let Err(err) = res {
                if is_unique_violation(&err) {
                    return Err(StorageError::UniqueIndexViolation {
                        index_name: idx.index_name.to_string(),
                    });
                }
                return Err(map_sqlx_err(err));
            }
        }

        for op in &batch.plugin_state_ops {
            match op {
                PluginStateOp::Set {
                    plugin_id,
                    key,
                    value,
                    expires_at_ms,
                } => {
                    sqlx::query(
                        "INSERT INTO plugin_state (space_id, plugin_id, key, value, expires_at_ms) \
                         VALUES (?1, ?2, ?3, ?4, ?5) \
                         ON CONFLICT(space_id, plugin_id, key) DO UPDATE SET \
                           value = excluded.value, \
                           expires_at_ms = excluded.expires_at_ms",
                    )
                    .bind(space_id.as_str())
                    .bind(plugin_id.as_str())
                    .bind(key)
                    .bind(value)
                    .bind(*expires_at_ms)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_sqlx_err)?;
                }
                PluginStateOp::Delete { plugin_id, key } => {
                    sqlx::query(
                        "DELETE FROM plugin_state WHERE space_id = ?1 AND plugin_id = ?2 AND key = ?3",
                    )
                    .bind(space_id.as_str())
                    .bind(plugin_id.as_str())
                    .bind(key)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_sqlx_err)?;
                }
            }
        }

        for digest in &batch.pin_blobs {
            let res = sqlx::query(
                "UPDATE blobs SET pinned = 1 WHERE space_id = ?1 AND digest = ?2",
            )
            .bind(space_id.as_str())
            .bind(&digest.0[..])
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            if res.rows_affected() == 0 {
                return Err(StorageError::NotFound(format!(
                    "blob {digest} not found in space '{space_id}'"
                )));
            }
        }

        let mut next_ont_rev = actual_ont;
        if let Some((ver, doc, digest)) = &batch.new_ontology {
            let djson = serde_json::to_string(doc)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            sqlx::query(
                "INSERT INTO ontologies (space_id, version, doc_json, digest, applied_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .bind(space_id.as_str())
            .bind(*ver as i64)
            .bind(&djson)
            .bind(&digest.0[..])
            .bind(batch.commit_ts_ms)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            next_ont_rev = *ver;
        }

        let new_rev = batch.expected_head_rev.next();
        let entry_json = serde_json::to_string(&batch.entry)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        sqlx::query(
            "INSERT INTO revisions (space_id, rev, entry_json, redacted) VALUES (?1, ?2, ?3, 0)",
        )
        .bind(space_id.as_str())
        .bind(new_rev.0 as i64)
        .bind(&entry_json)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if let Some(idem) = &batch.idempotency {
            let cjson = serde_json::to_string(&idem.commit)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            sqlx::query(
                "INSERT OR REPLACE INTO idempotency_keys (space_id, key_hash, params_hash, commit_json, expires_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .bind(space_id.as_str())
            .bind(&idem.key_hash.0[..])
            .bind(&idem.params_hash.0[..])
            .bind(&cjson)
            .bind(idem.expires_at_ms)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }

        sqlx::query(
            "UPDATE spaces SET head_rev = ?1, ontology_rev = ?2, last_commit_ts_ms = ?3 \
             WHERE space_id = ?4",
        )
        .bind(new_rev.0 as i64)
        .bind(next_ont_rev as i64)
        .bind(batch.commit_ts_ms.max(last_ts))
        .bind(space_id.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(new_rev)
    }

    async fn redact_revision(
        &self,
        space_id: &SpaceId,
        epoch: Epoch,
        rev: Revision,
    ) -> Result<(), StorageError> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_sqlx_err)?;
        let row = sqlx::query("SELECT writer_epoch FROM spaces WHERE space_id = ?1")
            .bind(space_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx_err)?
            .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;
        let actual_epoch = row.get::<i64, _>("writer_epoch") as u64;
        if actual_epoch != epoch.0 {
            return Err(StorageError::Fenced {
                expected: epoch.0,
                actual: actual_epoch,
            });
        }
        let rev_row = sqlx::query(
            "SELECT entry_json FROM revisions WHERE space_id = ?1 AND rev = ?2",
        )
        .bind(space_id.as_str())
        .bind(rev.0 as i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or_else(|| StorageError::NotFound(format!("revision {rev} not found")))?;

        let mut entry: CommittedEntry = serde_json::from_str(&rev_row.get::<String, _>("entry_json"))
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        entry.redacted = true;
        entry.node_diffs.clear();
        entry.edge_diffs.clear();
        let redacted_json =
            serde_json::to_string(&entry).map_err(|e| StorageError::Backend(e.to_string()))?;

        sqlx::query(
            "UPDATE revisions SET entry_json = ?1, redacted = 1 WHERE space_id = ?2 AND rev = ?3",
        )
        .bind(&redacted_json)
        .bind(space_id.as_str())
        .bind(rev.0 as i64)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn put_blob(
        &self,
        space_id: &SpaceId,
        digest: Digest,
        bytes: Bytes,
        created_at_ms: i64,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT OR IGNORE INTO blobs (space_id, digest, bytes, created_at_ms, pinned) \
             VALUES (?1, ?2, ?3, ?4, 0)",
        )
        .bind(space_id.as_str())
        .bind(&digest.0[..])
        .bind(bytes.as_ref())
        .bind(created_at_ms)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn get_blob(
        &self,
        space_id: &SpaceId,
        digest: Digest,
    ) -> Result<Option<Bytes>, StorageError> {
        let row = sqlx::query("SELECT bytes FROM blobs WHERE space_id = ?1 AND digest = ?2")
            .bind(space_id.as_str())
            .bind(&digest.0[..])
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(row.map(|r| Bytes::from(r.get::<Vec<u8>, _>("bytes"))))
    }

    async fn sweep_unpinned_blobs(
        &self,
        space_id: &SpaceId,
        older_than_ms: i64,
    ) -> Result<u64, StorageError> {
        let res = sqlx::query(
            "DELETE FROM blobs WHERE space_id = ?1 AND pinned = 0 AND created_at_ms < ?2",
        )
        .bind(space_id.as_str())
        .bind(older_than_ms)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected())
    }
}

async fn fetch_space_meta(
    pool: &SqlitePool,
    space_id: &SpaceId,
) -> Result<Option<SpaceMeta>, StorageError> {
    fetch_space_meta_exec(pool, space_id).await
}

async fn fetch_space_meta_exec<'e, E: SqliteExecutor<'e>>(
    exec: E,
    space_id: &SpaceId,
) -> Result<Option<SpaceMeta>, StorageError> {
    let row = sqlx::query(
        "SELECT space_id, incarnation, head_rev, history_floor, ontology_rev, \
         last_commit_ts_ms, writer_epoch, writer_holder, lease_expires_at_ms \
         FROM spaces WHERE space_id = ?1",
    )
    .bind(space_id.as_str())
    .fetch_optional(exec)
    .await
    .map_err(map_sqlx_err)?;
    row.as_ref().map(decode_space_meta).transpose()
}

fn decode_space_meta(r: &sqlx::sqlite::SqliteRow) -> Result<SpaceMeta, StorageError> {
    let space_id_s: String = r.get("space_id");
    let inc_s: String = r.get("incarnation");
    let holder: Option<String> = r.get("writer_holder");
    Ok(SpaceMeta {
        space_id: SpaceId::parse(&space_id_s).map_err(|e| StorageError::Backend(e.message))?,
        incarnation: Incarnation(
            inc_s
                .parse()
                .map_err(|e| StorageError::Backend(format!("corrupt incarnation: {e}")))?,
        ),
        head_rev: Revision(r.get::<i64, _>("head_rev") as u64),
        history_floor: Revision(r.get::<i64, _>("history_floor") as u64),
        ontology_rev: r.get::<i64, _>("ontology_rev") as u64,
        last_commit_ts_ms: r.get("last_commit_ts_ms"),
        writer_epoch: Epoch(r.get::<i64, _>("writer_epoch") as u64),
        writer_holder: holder.map(CompactString::from),
        lease_expires_at_ms: r.get("lease_expires_at_ms"),
    })
}

fn decode_node(space_id: &SpaceId, r: &sqlx::sqlite::SqliteRow) -> Result<Node, StorageError> {
    let id_s: String = r.get("id");
    let nt_s: String = r.get("node_type");
    let fjson: String = r.get("fields_json");
    let created_by_s: String = r.get("created_by");
    Ok(Node {
        id: id_s
            .parse()
            .map_err(|e| StorageError::Backend(format!("corrupt node_id: {e}")))?,
        space_id: space_id.clone(),
        node_type: TypeKey::from(nt_s.as_str()),
        fields: serde_json::from_str(&fjson)
            .map_err(|e| StorageError::Backend(format!("corrupt fields_json: {e}")))?,
        rev: Revision(r.get::<i64, _>("rev") as u64),
        created_at_ms: r.get("created_at_ms"),
        updated_at_ms: r.get("updated_at_ms"),
        created_by: plug_model::ActorId(CompactString::from(created_by_s)),
    })
}

fn decode_edge(space_id: &SpaceId, r: &sqlx::sqlite::SqliteRow) -> Result<Edge, StorageError> {
    let from_s: String = r.get("from_id");
    let kind_s: String = r.get("kind");
    let to_kind: String = r.get("to_kind");
    let to_id: String = r.get("to_id");
    let pjson: String = r.get("props_json");
    Ok(Edge {
        space_id: space_id.clone(),
        from: from_s
            .parse()
            .map_err(|e| StorageError::Backend(format!("corrupt from_id: {e}")))?,
        kind: EdgeKindKey::from(kind_s.as_str()),
        to: Endpoint::from_parts(&to_kind, &to_id).map_err(|e| StorageError::Backend(e.message))?,
        props: serde_json::from_str(&pjson)
            .map_err(|e| StorageError::Backend(format!("corrupt props_json: {e}")))?,
        rev: Revision(r.get::<i64, _>("rev") as u64),
        created_at_ms: r.get("created_at_ms"),
    })
}

fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    if prefix.is_empty() {
        return None;
    }
    for i in (0..prefix.len()).rev() {
        if prefix[i] < 0xFF {
            let mut ub = prefix[..=i].to_vec();
            ub[i] += 1;
            return Some(ub);
        }
    }
    None
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = err {
        return db_err.is_unique_violation();
    }
    false
}

fn map_sqlx_err(err: sqlx::Error) -> StorageError {
    StorageError::Backend(err.to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[tokio::test]
    async fn sqlite_wal_passes_full_conformance_suite() {
        let dir = std::env::temp_dir().join(format!("plug-sqlite-test-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("plug.db");
        let driver = Arc::new(SqliteStorageDriver::open_path(&db_path).await.unwrap());
        plug_kernel::conformance::run_storage_conformance_suite(driver).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sqlite_in_memory_passes_full_conformance_suite() {
        let driver = Arc::new(SqliteStorageDriver::open_in_memory().await.unwrap());
        plug_kernel::conformance::run_storage_conformance_suite(driver).await;
    }

    #[tokio::test]
    async fn sqlite_wal_handles_concurrent_writers_gaplessly() {
        let dir = std::env::temp_dir().join(format!("plug-sqlite-conc-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&dir).unwrap();
        let driver = Arc::new(SqliteStorageDriver::open_path(dir.join("plug.db")).await.unwrap());
        let kernel = Arc::new(plug_kernel::Kernel::new(
            driver,
            vec![],
            vec![Arc::new(plug_kernel::AllowAllAuthorization)],
            vec![],
            vec![],
        ));
        let actor = plug_plugin_api::ActorContext::anonymous();
        let space = SpaceId::parse("wal-conc").unwrap();
        let mut doc = OntologyDocument::empty();
        doc.node_types.insert(
            TypeKey::from("job"),
            plug_model::NodeTypeDef {
                display_name: "Job".into(),
                compose: vec![],
                fields_schema: serde_json::json!({ "type": "object" }),
                indexes: vec![],
            },
        );
        kernel
            .create_space(&actor, space.clone(), doc, None)
            .await
            .unwrap();

        let mut handles = Vec::new();
        for i in 0..25 {
            let k = kernel.clone();
            let a = actor.clone();
            let s = space.clone();
            handles.push(tokio::spawn(async move {
                k.apply_tx(
                    &a,
                    &s,
                    plug_model::ChangeSet {
                        ops: vec![plug_model::Op::CreateNode {
                            temp_key: None,
                            node_type: TypeKey::from("job"),
                            fields: serde_json::json!({ "n": i }).as_object().unwrap().clone(),
                        }],
                        expect: vec![],
                    },
                    None,
                    false,
                )
                .await
                .unwrap()
                .revision
                .0
            }));
        }
        let mut revs = Vec::new();
        for h in handles {
            revs.push(h.await.unwrap());
        }
        revs.sort_unstable();
        assert_eq!(revs, (1..=25).collect::<Vec<u64>>());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
