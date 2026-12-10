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
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, Row, Transaction};
use tokio::sync::Mutex;

const HISTORY_ASC: &str = "SELECT entry_json, redacted FROM revisions
    WHERE space_id = $1 AND rev > $2 ORDER BY rev ASC LIMIT $3";
const HISTORY_DESC: &str = "SELECT entry_json, redacted FROM revisions
    WHERE space_id = $1 AND rev <= $2 ORDER BY rev DESC LIMIT $3";

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS spaces (
    space_id            TEXT PRIMARY KEY,
    incarnation         TEXT NOT NULL,
    head_rev            BIGINT NOT NULL,
    history_floor       BIGINT NOT NULL,
    ontology_rev        BIGINT NOT NULL,
    last_commit_ts_ms   BIGINT NOT NULL,
    writer_epoch        BIGINT NOT NULL,
    writer_holder       TEXT,
    lease_expires_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS ontologies (
    space_id       TEXT NOT NULL,
    version        BIGINT NOT NULL,
    doc_json       JSONB NOT NULL,
    digest         BYTEA NOT NULL,
    applied_at_ms  BIGINT NOT NULL,
    PRIMARY KEY (space_id, version)
);

CREATE TABLE IF NOT EXISTS nodes (
    space_id       TEXT NOT NULL,
    id             TEXT NOT NULL,
    node_type      TEXT NOT NULL,
    fields_json    JSONB NOT NULL,
    rev            BIGINT NOT NULL,
    created_at_ms  BIGINT NOT NULL,
    updated_at_ms  BIGINT NOT NULL,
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
    props_json     JSONB NOT NULL,
    rev            BIGINT NOT NULL,
    created_at_ms  BIGINT NOT NULL,
    PRIMARY KEY (space_id, from_id, kind, to_kind, to_id)
);
CREATE INDEX IF NOT EXISTS idx_edges_reverse ON edges (space_id, to_kind, to_id, kind, from_id);

CREATE TABLE IF NOT EXISTS node_indexes (
    space_id       TEXT NOT NULL,
    index_name     TEXT NOT NULL,
    key_tuple      BYTEA NOT NULL,
    node_id        TEXT NOT NULL,
    is_unique      BOOLEAN NOT NULL,
    PRIMARY KEY (space_id, index_name, key_tuple, node_id)
);
CREATE INDEX IF NOT EXISTS idx_node_indexes_by_node ON node_indexes (space_id, node_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_node_indexes_unique
    ON node_indexes (space_id, index_name, key_tuple)
    WHERE is_unique = TRUE;

CREATE TABLE IF NOT EXISTS revisions (
    space_id       TEXT NOT NULL,
    rev            BIGINT NOT NULL,
    entry_json     JSONB NOT NULL,
    redacted       BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (space_id, rev)
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    space_id       TEXT NOT NULL,
    key_hash       BYTEA NOT NULL,
    params_hash    BYTEA NOT NULL,
    commit_json    JSONB NOT NULL,
    expires_at_ms  BIGINT NOT NULL,
    PRIMARY KEY (space_id, key_hash)
);

CREATE TABLE IF NOT EXISTS blobs (
    space_id       TEXT NOT NULL,
    digest         BYTEA NOT NULL,
    bytes          BYTEA NOT NULL,
    created_at_ms  BIGINT NOT NULL,
    pinned         BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (space_id, digest)
);

CREATE TABLE IF NOT EXISTS plugin_state (
    space_id       TEXT NOT NULL,
    plugin_id      TEXT NOT NULL,
    key            BYTEA NOT NULL,
    value          BYTEA NOT NULL,
    expires_at_ms  BIGINT,
    PRIMARY KEY (space_id, plugin_id, key)
);
"#;

#[derive(Clone)]
pub struct PostgresStorageDriver {
    pool: PgPool,
}

impl PostgresStorageDriver {
    pub async fn connect(database_url: &str) -> Result<Self, StorageError> {
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect(database_url)
            .await
            .map_err(map_sqlx_err)?;
        let driver = Self { pool };
        driver.migrate().await?;
        Ok(driver)
    }

    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn migrate(&self) -> Result<(), StorageError> {
        sqlx::raw_sql(SCHEMA_SQL)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(())
    }
}

/// True MVCC point-in-time read-only snapshot (`REPEATABLE READ READ ONLY`).
struct PgSnapshotReader {
    tx: Mutex<Transaction<'static, Postgres>>,
    space_id: SpaceId,
}

#[async_trait]
impl StorageReader for PgSnapshotReader {
    async fn space_meta(&self) -> Result<SpaceMeta, StorageError> {
        let mut tx = self.tx.lock().await;
        let row = sqlx::query(
            "SELECT space_id, incarnation, head_rev, history_floor, ontology_rev, \
             last_commit_ts_ms, writer_epoch, writer_holder, lease_expires_at_ms \
             FROM spaces WHERE space_id = $1",
        )
        .bind(self.space_id.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or_else(|| StorageError::NotFound(format!("space '{}' not found", self.space_id)))?;
        decode_space_meta(&row)
    }

    async fn get_ontology(&self, version: u64) -> Result<Option<OntologyDocument>, StorageError> {
        let mut tx = self.tx.lock().await;
        let row = sqlx::query(
            "SELECT doc_json FROM ontologies WHERE space_id = $1 AND version = $2",
        )
        .bind(self.space_id.as_str())
        .bind(version as i64)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
        match row {
            Some(r) => {
                let val: serde_json::Value = r.get("doc_json");
                let doc = serde_json::from_value(val)
                    .map_err(|e| StorageError::Backend(format!("corrupt ontology json: {e}")))?;
                Ok(Some(doc))
            }
            None => Ok(None),
        }
    }

    async fn get_node(&self, id: NodeId) -> Result<Option<Node>, StorageError> {
        let mut tx = self.tx.lock().await;
        let row = sqlx::query(
            "SELECT id, node_type, fields_json, rev, created_at_ms, updated_at_ms, created_by \
             FROM nodes WHERE space_id = $1 AND id = $2",
        )
        .bind(self.space_id.as_str())
        .bind(id.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
        row.as_ref().map(|r| decode_node(&self.space_id, r)).transpose()
    }

    async fn scan_nodes(
        &self,
        node_type: Option<&TypeKey>,
        after: Option<NodeId>,
        limit: usize,
    ) -> Result<Vec<Node>, StorageError> {
        let mut tx = self.tx.lock().await;
        let after_str = after.map(|id| id.to_string()).unwrap_or_default();
        let rows = if let Some(nt) = node_type {
            sqlx::query(
                "SELECT id, node_type, fields_json, rev, created_at_ms, updated_at_ms, created_by \
                 FROM nodes WHERE space_id = $1 AND node_type = $2 AND id > $3 \
                 ORDER BY id ASC LIMIT $4",
            )
            .bind(self.space_id.as_str())
            .bind(nt.as_str())
            .bind(&after_str)
            .bind(limit as i64)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?
        } else {
            sqlx::query(
                "SELECT id, node_type, fields_json, rev, created_at_ms, updated_at_ms, created_by \
                 FROM nodes WHERE space_id = $1 AND id > $2 \
                 ORDER BY id ASC LIMIT $3",
            )
            .bind(self.space_id.as_str())
            .bind(&after_str)
            .bind(limit as i64)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?
        };
        rows.iter().map(|r| decode_node(&self.space_id, r)).collect()
    }

    async fn scan_index(
        &self,
        index_name: &str,
        prefix: &[u8],
        after: Option<(&[u8], NodeId)>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, NodeId)>, StorageError> {
        let mut tx = self.tx.lock().await;
        let upper = prefix_upper_bound(prefix);
        let rows = match (after, upper) {
            (Some((after_t, after_id)), Some(ub)) => {
                sqlx::query(
                    "SELECT key_tuple, node_id FROM node_indexes \
                     WHERE space_id = $1 AND index_name = $2 \
                       AND key_tuple >= $3 AND key_tuple < $4 \
                       AND (key_tuple > $5 OR (key_tuple = $5 AND node_id > $6)) \
                     ORDER BY key_tuple ASC, node_id ASC LIMIT $7",
                )
                .bind(self.space_id.as_str())
                .bind(index_name)
                .bind(prefix)
                .bind(&ub)
                .bind(after_t)
                .bind(after_id.to_string())
                .bind(limit as i64)
                .fetch_all(&mut **tx)
                .await
                .map_err(map_sqlx_err)?
            }
            (Some((after_t, after_id)), None) => {
                sqlx::query(
                    "SELECT key_tuple, node_id FROM node_indexes \
                     WHERE space_id = $1 AND index_name = $2 \
                       AND key_tuple >= $3 \
                       AND (key_tuple > $4 OR (key_tuple = $4 AND node_id > $5)) \
                     ORDER BY key_tuple ASC, node_id ASC LIMIT $6",
                )
                .bind(self.space_id.as_str())
                .bind(index_name)
                .bind(prefix)
                .bind(after_t)
                .bind(after_id.to_string())
                .bind(limit as i64)
                .fetch_all(&mut **tx)
                .await
                .map_err(map_sqlx_err)?
            }
            (None, Some(ub)) => {
                sqlx::query(
                    "SELECT key_tuple, node_id FROM node_indexes \
                     WHERE space_id = $1 AND index_name = $2 \
                       AND key_tuple >= $3 AND key_tuple < $4 \
                     ORDER BY key_tuple ASC, node_id ASC LIMIT $5",
                )
                .bind(self.space_id.as_str())
                .bind(index_name)
                .bind(prefix)
                .bind(&ub)
                .bind(limit as i64)
                .fetch_all(&mut **tx)
                .await
                .map_err(map_sqlx_err)?
            }
            (None, None) => {
                sqlx::query(
                    "SELECT key_tuple, node_id FROM node_indexes \
                     WHERE space_id = $1 AND index_name = $2 \
                       AND key_tuple >= $3 \
                     ORDER BY key_tuple ASC, node_id ASC LIMIT $4",
                )
                .bind(self.space_id.as_str())
                .bind(index_name)
                .bind(prefix)
                .bind(limit as i64)
                .fetch_all(&mut **tx)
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

    async fn get_unique_index(
        &self,
        index_name: &str,
        key_tuple: &[u8],
    ) -> Result<Option<NodeId>, StorageError> {
        let mut tx = self.tx.lock().await;
        let row = sqlx::query(
            "SELECT node_id FROM node_indexes \
             WHERE space_id = $1 AND index_name = $2 AND key_tuple = $3 AND is_unique = TRUE LIMIT 1",
        )
        .bind(self.space_id.as_str())
        .bind(index_name)
        .bind(key_tuple)
        .fetch_optional(&mut **tx)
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

    async fn get_edge(
        &self,
        from: NodeId,
        kind: &EdgeKindKey,
        to: &Endpoint,
    ) -> Result<Option<Edge>, StorageError> {
        let mut tx = self.tx.lock().await;
        let row = sqlx::query(
            "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
             FROM edges WHERE space_id = $1 AND from_id = $2 AND kind = $3 AND to_kind = $4 AND to_id = $5",
        )
        .bind(self.space_id.as_str())
        .bind(from.to_string())
        .bind(kind.as_str())
        .bind(to.to_kind_tag())
        .bind(to.to_id_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
        row.as_ref().map(|r| decode_edge(&self.space_id, r)).transpose()
    }

    async fn list_edges_out(
        &self,
        from: NodeId,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        let mut tx = self.tx.lock().await;
        let rows = if let Some(k) = kind {
            sqlx::query(
                "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
                 FROM edges WHERE space_id = $1 AND from_id = $2 AND kind = $3",
            )
            .bind(self.space_id.as_str())
            .bind(from.to_string())
            .bind(k.as_str())
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?
        } else {
            sqlx::query(
                "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
                 FROM edges WHERE space_id = $1 AND from_id = $2",
            )
            .bind(self.space_id.as_str())
            .bind(from.to_string())
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?
        };
        rows.iter().map(|r| decode_edge(&self.space_id, r)).collect()
    }

    async fn list_edges_in(
        &self,
        to: &Endpoint,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        let mut tx = self.tx.lock().await;
        let rows = if let Some(k) = kind {
            sqlx::query(
                "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
                 FROM edges WHERE space_id = $1 AND to_kind = $2 AND to_id = $3 AND kind = $4",
            )
            .bind(self.space_id.as_str())
            .bind(to.to_kind_tag())
            .bind(to.to_id_string())
            .bind(k.as_str())
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?
        } else {
            sqlx::query(
                "SELECT from_id, kind, to_kind, to_id, props_json, rev, created_at_ms \
                 FROM edges WHERE space_id = $1 AND to_kind = $2 AND to_id = $3",
            )
            .bind(self.space_id.as_str())
            .bind(to.to_kind_tag())
            .bind(to.to_id_string())
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?
        };
        rows.iter().map(|r| decode_edge(&self.space_id, r)).collect()
    }

    async fn get_plugin_state(
        &self,
        plugin_id: &PluginId,
        key: &[u8],
        now_ms: i64,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let mut tx = self.tx.lock().await;
        let row = sqlx::query(
            "SELECT value FROM plugin_state \
             WHERE space_id = $1 AND plugin_id = $2 AND key = $3 \
               AND (expires_at_ms IS NULL OR expires_at_ms > $4)",
        )
        .bind(self.space_id.as_str())
        .bind(plugin_id.as_str())
        .bind(key)
        .bind(now_ms)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.map(|r| r.get("value")))
    }

    async fn scan_plugin_state(
        &self,
        plugin_id: &PluginId,
        prefix: &[u8],
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
        let mut tx = self.tx.lock().await;
        let upper = prefix_upper_bound(prefix);
        let rows = if let Some(ub) = upper {
            sqlx::query(
                "SELECT key, value FROM plugin_state \
                 WHERE space_id = $1 AND plugin_id = $2 AND key >= $3 AND key < $4 \
                   AND (expires_at_ms IS NULL OR expires_at_ms > $5) \
                 ORDER BY key ASC LIMIT $6",
            )
            .bind(self.space_id.as_str())
            .bind(plugin_id.as_str())
            .bind(prefix)
            .bind(&ub)
            .bind(now_ms)
            .bind(limit as i64)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?
        } else {
            sqlx::query(
                "SELECT key, value FROM plugin_state \
                 WHERE space_id = $1 AND plugin_id = $2 AND key >= $3 \
                   AND (expires_at_ms IS NULL OR expires_at_ms > $4) \
                 ORDER BY key ASC LIMIT $5",
            )
            .bind(self.space_id.as_str())
            .bind(plugin_id.as_str())
            .bind(prefix)
            .bind(now_ms)
            .bind(limit as i64)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?
        };
        Ok(rows
            .into_iter()
            .map(|r| (r.get("key"), r.get("value")))
            .collect())
    }

    async fn has_blob(&self, digest: Digest) -> Result<bool, StorageError> {
        let mut tx = self.tx.lock().await;
        let row = sqlx::query(
            "SELECT 1 FROM blobs WHERE space_id = $1 AND digest = $2 LIMIT 1",
        )
        .bind(self.space_id.as_str())
        .bind(&digest.0[..])
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.is_some())
    }

    async fn get_idempotency(
        &self,
        key_hash: Digest,
        now_ms: i64,
    ) -> Result<Option<IdempotencyRecord>, StorageError> {
        let mut tx = self.tx.lock().await;
        let row = sqlx::query(
            "SELECT params_hash, commit_json, expires_at_ms FROM idempotency_keys \
             WHERE space_id = $1 AND key_hash = $2 AND expires_at_ms > $3",
        )
        .bind(self.space_id.as_str())
        .bind(&key_hash.0[..])
        .bind(now_ms)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
        match row {
            Some(r) => {
                let pbytes: Vec<u8> = r.get("params_hash");
                let arr: [u8; 32] = pbytes
                    .try_into()
                    .map_err(|_| StorageError::Backend("corrupt params_hash".into()))?;
                let cval: serde_json::Value = r.get("commit_json");
                let commit = serde_json::from_value(cval)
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

    async fn scan_revisions(
        &self,
        after_rev: Revision,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        self.history_range(HISTORY_ASC, after_rev.0, limit).await
    }

    async fn scan_revisions_desc(
        &self,
        before_rev: Option<Revision>,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        let upper = before_rev.map_or(u64::MAX, |r| r.0.saturating_sub(1));
        self.history_range(HISTORY_DESC, upper, limit).await
    }
}

impl PgSnapshotReader {
    async fn history_range(
        &self,
        sql: &'static str,
        bound: u64,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        let mut tx = self.tx.lock().await;
        let rows = sqlx::query(sql)
            .bind(self.space_id.as_str())
            .bind(i64::try_from(bound).unwrap_or(i64::MAX))
            .bind(i64::try_from(limit).unwrap_or(i64::MAX))
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let val: serde_json::Value = r.get("entry_json");
            let mut entry: CommittedEntry = serde_json::from_value(val)
                .map_err(|e| StorageError::Backend(format!("corrupt revision json: {e}")))?;
            if r.get::<bool, _>("redacted") {
                entry.redacted = true;
                entry.node_diffs.clear();
                entry.edge_diffs.clear();
            }
            out.push(entry);
        }
        Ok(out)
    }
}

#[async_trait]
impl StorageDriver for PostgresStorageDriver {
    async fn init_space(
        &self,
        space: &SpaceMeta,
        ontology: &OntologyDocument,
        ontology_digest: Digest,
    ) -> Result<(), StorageError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let exists = sqlx::query("SELECT 1 FROM spaces WHERE space_id = $1")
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
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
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

        let doc_val = serde_json::to_value(ontology)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        sqlx::query(
            "INSERT INTO ontologies (space_id, version, doc_json, digest, applied_at_ms) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(space.space_id.as_str())
        .bind(space.ontology_rev as i64)
        .bind(sqlx::types::Json(&doc_val))
        .bind(&ontology_digest.0[..])
        .bind(space.last_commit_ts_ms)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn get_space_meta(&self, space_id: &SpaceId) -> Result<Option<SpaceMeta>, StorageError> {
        let row = sqlx::query(
            "SELECT space_id, incarnation, head_rev, history_floor, ontology_rev, \
             last_commit_ts_ms, writer_epoch, writer_holder, lease_expires_at_ms \
             FROM spaces WHERE space_id = $1",
        )
        .bind(space_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row.as_ref().map(decode_space_meta).transpose()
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
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let row = sqlx::query("SELECT writer_epoch FROM spaces WHERE space_id = $1 FOR UPDATE")
            .bind(space_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx_err)?
            .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;
        let next = (row.get::<i64, _>("writer_epoch") as u64) + 1;
        sqlx::query(
            "UPDATE spaces SET writer_epoch = $1, writer_holder = $2, lease_expires_at_ms = $3 \
             WHERE space_id = $4",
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
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

        let exists = sqlx::query("SELECT 1 FROM spaces WHERE space_id = $1")
            .bind(space_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        if exists.is_none() {
            return Err(StorageError::NotFound(format!(
                "space '{space_id}' not found"
            )));
        }
        Ok(Box::new(PgSnapshotReader {
            tx: Mutex::new(tx),
            space_id: space_id.clone(),
        }))
    }

    async fn commit(
        &self,
        space_id: &SpaceId,
        epoch: Epoch,
        batch: CommitBatch,
    ) -> Result<Revision, StorageError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        // Row-level lock on spaces enforces G1 + G5 fencing cleanly.
        let row = sqlx::query(
            "SELECT head_rev, ontology_rev, last_commit_ts_ms, writer_epoch \
             FROM spaces WHERE space_id = $1 FOR UPDATE",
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
            sqlx::query("DELETE FROM nodes WHERE space_id = $1 AND id = $2")
                .bind(space_id.as_str())
                .bind(nid.to_string())
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        }

        for node in &batch.put_nodes {
            let fval = serde_json::Value::Object(node.fields.clone());
            sqlx::query(
                "INSERT INTO nodes (space_id, id, node_type, fields_json, rev, created_at_ms, updated_at_ms, created_by) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                 ON CONFLICT (space_id, id) DO UPDATE SET \
                   fields_json = EXCLUDED.fields_json, \
                   rev = EXCLUDED.rev, \
                   updated_at_ms = EXCLUDED.updated_at_ms",
            )
            .bind(space_id.as_str())
            .bind(node.id.to_string())
            .bind(node.node_type.as_str())
            .bind(sqlx::types::Json(&fval))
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
                "DELETE FROM edges WHERE space_id = $1 AND from_id = $2 AND kind = $3 AND to_kind = $4 AND to_id = $5",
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
            let pval = serde_json::Value::Object(edge.props.clone());
            sqlx::query(
                "INSERT INTO edges (space_id, from_id, kind, to_kind, to_id, props_json, rev, created_at_ms) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                 ON CONFLICT (space_id, from_id, kind, to_kind, to_id) DO UPDATE SET \
                   props_json = EXCLUDED.props_json, \
                   rev = EXCLUDED.rev",
            )
            .bind(space_id.as_str())
            .bind(edge.from.to_string())
            .bind(edge.kind.as_str())
            .bind(edge.to.to_kind_tag())
            .bind(edge.to.to_id_string())
            .bind(sqlx::types::Json(&pval))
            .bind(edge.rev.0 as i64)
            .bind(edge.created_at_ms)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }

        for nid in &batch.delete_indexes_for_nodes {
            sqlx::query("DELETE FROM node_indexes WHERE space_id = $1 AND node_id = $2")
                .bind(space_id.as_str())
                .bind(nid.to_string())
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        }

        for idx in &batch.put_indexes {
            let res = sqlx::query(
                "INSERT INTO node_indexes (space_id, index_name, key_tuple, node_id, is_unique) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(space_id.as_str())
            .bind(idx.index_name.as_str())
            .bind(&idx.key_tuple)
            .bind(idx.node_id.to_string())
            .bind(idx.unique)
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
                         VALUES ($1, $2, $3, $4, $5) \
                         ON CONFLICT (space_id, plugin_id, key) DO UPDATE SET \
                           value = EXCLUDED.value, \
                           expires_at_ms = EXCLUDED.expires_at_ms",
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
                        "DELETE FROM plugin_state WHERE space_id = $1 AND plugin_id = $2 AND key = $3",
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
                "UPDATE blobs SET pinned = TRUE WHERE space_id = $1 AND digest = $2",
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
            let dval = serde_json::to_value(doc)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            sqlx::query(
                "INSERT INTO ontologies (space_id, version, doc_json, digest, applied_at_ms) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(space_id.as_str())
            .bind(*ver as i64)
            .bind(sqlx::types::Json(&dval))
            .bind(&digest.0[..])
            .bind(batch.commit_ts_ms)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            next_ont_rev = *ver;
        }

        let new_rev = batch.expected_head_rev.next();
        let entry_val = serde_json::to_value(&batch.entry)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        sqlx::query(
            "INSERT INTO revisions (space_id, rev, entry_json, redacted) VALUES ($1, $2, $3, FALSE)",
        )
        .bind(space_id.as_str())
        .bind(new_rev.0 as i64)
        .bind(sqlx::types::Json(&entry_val))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if let Some(idem) = &batch.idempotency {
            let cval = serde_json::to_value(&idem.commit)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            sqlx::query(
                "INSERT INTO idempotency_keys (space_id, key_hash, params_hash, commit_json, expires_at_ms) \
                 VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT (space_id, key_hash) DO UPDATE SET \
                   params_hash = EXCLUDED.params_hash, \
                   commit_json = EXCLUDED.commit_json, \
                   expires_at_ms = EXCLUDED.expires_at_ms",
            )
            .bind(space_id.as_str())
            .bind(&idem.key_hash.0[..])
            .bind(&idem.params_hash.0[..])
            .bind(sqlx::types::Json(&cval))
            .bind(idem.expires_at_ms)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }

        sqlx::query(
            "UPDATE spaces SET head_rev = $1, ontology_rev = $2, last_commit_ts_ms = $3 \
             WHERE space_id = $4",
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
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let row = sqlx::query("SELECT writer_epoch FROM spaces WHERE space_id = $1 FOR UPDATE")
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
            "SELECT entry_json FROM revisions WHERE space_id = $1 AND rev = $2 FOR UPDATE",
        )
        .bind(space_id.as_str())
        .bind(rev.0 as i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or_else(|| StorageError::NotFound(format!("revision {rev} not found")))?;

        let mut entry: CommittedEntry =
            serde_json::from_value(rev_row.get::<serde_json::Value, _>("entry_json"))
                .map_err(|e| StorageError::Backend(e.to_string()))?;
        entry.redacted = true;
        entry.node_diffs.clear();
        entry.edge_diffs.clear();
        let redacted_val =
            serde_json::to_value(&entry).map_err(|e| StorageError::Backend(e.to_string()))?;

        sqlx::query(
            "UPDATE revisions SET entry_json = $1, redacted = TRUE WHERE space_id = $2 AND rev = $3",
        )
        .bind(sqlx::types::Json(&redacted_val))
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
        // Stage only for an existing Space, including on idempotent re-uploads.
        sqlx::query(
            "WITH target AS (SELECT space_id FROM spaces WHERE space_id = $1), \
             uploaded AS (INSERT INTO blobs (space_id, digest, bytes, created_at_ms, pinned) \
                          SELECT space_id, $2, $3, $4, FALSE FROM target \
                          ON CONFLICT (space_id, digest) DO NOTHING) \
             SELECT space_id FROM target",
        )
        .bind(space_id.as_str())
        .bind(&digest.0[..])
        .bind(bytes.as_ref())
        .bind(created_at_ms)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;
        Ok(())
    }

    async fn get_blob(
        &self,
        space_id: &SpaceId,
        digest: Digest,
    ) -> Result<Option<Bytes>, StorageError> {
        let row = sqlx::query(
            "SELECT b.bytes FROM spaces s LEFT JOIN blobs b ON b.space_id = s.space_id \
             AND b.digest = $2 WHERE s.space_id = $1",
        )
        .bind(space_id.as_str())
        .bind(&digest.0[..])
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;
        Ok(row.get::<Option<Vec<u8>>, _>("bytes").map(Bytes::from))
    }

    async fn sweep_unpinned_blobs(
        &self,
        space_id: &SpaceId,
        older_than_ms: i64,
    ) -> Result<u64, StorageError> {
        let count: i64 = sqlx::query_scalar(
            "WITH target AS (SELECT space_id FROM spaces WHERE space_id = $1), \
             swept AS (DELETE FROM blobs USING target WHERE blobs.space_id = target.space_id \
                       AND pinned = FALSE AND created_at_ms < $2 RETURNING 1) \
             SELECT (SELECT COUNT(*) FROM swept) FROM target",
        )
        .bind(space_id.as_str())
        .bind(older_than_ms)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;
        Ok(count as u64)
    }
}

fn decode_space_meta(r: &sqlx::postgres::PgRow) -> Result<SpaceMeta, StorageError> {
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

fn decode_node(space_id: &SpaceId, r: &sqlx::postgres::PgRow) -> Result<Node, StorageError> {
    let id_s: String = r.get("id");
    let nt_s: String = r.get("node_type");
    let fval: serde_json::Value = r.get("fields_json");
    let fields = fval
        .as_object()
        .cloned()
        .ok_or_else(|| StorageError::Backend("corrupt fields_json: expected object".into()))?;
    let created_by_s: String = r.get("created_by");
    Ok(Node {
        id: id_s
            .parse()
            .map_err(|e| StorageError::Backend(format!("corrupt node_id: {e}")))?,
        space_id: space_id.clone(),
        node_type: TypeKey::from(nt_s.as_str()),
        fields,
        rev: Revision(r.get::<i64, _>("rev") as u64),
        created_at_ms: r.get("created_at_ms"),
        updated_at_ms: r.get("updated_at_ms"),
        created_by: plug_model::ActorId(CompactString::from(created_by_s)),
    })
}

fn decode_edge(space_id: &SpaceId, r: &sqlx::postgres::PgRow) -> Result<Edge, StorageError> {
    let from_s: String = r.get("from_id");
    let kind_s: String = r.get("kind");
    let to_kind: String = r.get("to_kind");
    let to_id: String = r.get("to_id");
    let pval: serde_json::Value = r.get("props_json");
    let props = pval
        .as_object()
        .cloned()
        .ok_or_else(|| StorageError::Backend("corrupt props_json: expected object".into()))?;
    Ok(Edge {
        space_id: space_id.clone(),
        from: from_s
            .parse()
            .map_err(|e| StorageError::Backend(format!("corrupt from_id: {e}")))?,
        kind: EdgeKindKey::from(kind_s.as_str()),
        to: Endpoint::from_parts(&to_kind, &to_id).map_err(|e| StorageError::Backend(e.message))?,
        props,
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

    /// Runs the full conformance suite against PostgreSQL when `PLUG_TEST_POSTGRES_URL` is set.
    #[tokio::test]
    async fn postgres_passes_full_conformance_suite_when_configured() {
        let Ok(url) = std::env::var("PLUG_TEST_POSTGRES_URL") else {
            return;
        };
        let driver = Arc::new(PostgresStorageDriver::connect(&url).await.unwrap());
        plug_kernel::conformance::run_storage_conformance_suite(driver).await;
    }
}
