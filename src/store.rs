//! SQLite WAL store for qlog traces and zstd-compressed hexane columnar chunks.

use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::codec::{
    ChunkCodec, EncodedChunk, JSON_SEQ_RS, decode_chunk_to_json_lines, deserialize_chunk,
    serialize_chunk,
};

/// Metadata attached to a captured qlog trace (versions, commits, host, flavor, etc.).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceMeta {
    pub cid: Option<String>,
    pub side: Option<String>,
    pub host: Option<String>,
    pub flavor: Option<String>,
    pub role: Option<String>,
    pub iroh_version: Option<String>,
    pub iroh_commit: Option<String>,
    pub noq_version: Option<String>,
    pub noq_commit: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

impl TraceMeta {
    pub fn is_empty(&self) -> bool {
        self.cid.is_none()
            && self.side.is_none()
            && self.host.is_none()
            && self.flavor.is_none()
            && self.role.is_none()
            && self.iroh_version.is_none()
            && self.iroh_commit.is_none()
            && self.noq_version.is_none()
            && self.noq_commit.is_none()
            && self.extra.is_empty()
    }
}

/// Summary row returned by [`SqliteStore::list_traces`].
#[derive(Debug, Clone)]
pub struct TraceSummary {
    pub id: i64,
    pub started_ms: i64,
    pub ended_ms: Option<i64>,
    pub meta: TraceMeta,
    pub event_count: i64,
    pub chunk_count: i64,
    pub raw_bytes: i64,
    pub compressed_bytes: i64,
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS traces (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    started_ms       INTEGER NOT NULL,
    ended_ms         INTEGER,
    cid              TEXT,
    side             TEXT,
    host             TEXT,
    flavor           TEXT,
    role             TEXT,
    iroh_version     TEXT,
    iroh_commit      TEXT,
    noq_version      TEXT,
    noq_commit       TEXT,
    meta_json        TEXT,
    header_json      TEXT NOT NULL,
    event_count      INTEGER NOT NULL DEFAULT 0,
    raw_bytes        INTEGER NOT NULL DEFAULT 0,
    compressed_bytes INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS chunks (
    trace_id         INTEGER NOT NULL REFERENCES traces(id) ON DELETE CASCADE,
    chunk_seq        INTEGER NOT NULL,
    start_time_us    INTEGER NOT NULL,
    end_time_us      INTEGER NOT NULL,
    event_count      INTEGER NOT NULL,
    codec            INTEGER NOT NULL,
    raw_bytes        INTEGER NOT NULL,
    data             BLOB NOT NULL,
    PRIMARY KEY (trace_id, chunk_seq)
);

CREATE INDEX IF NOT EXISTS idx_traces_started ON traces(started_ms);
CREATE INDEX IF NOT EXISTS idx_traces_flavor  ON traces(flavor, iroh_commit);
"#;

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub struct SqliteStore {
    conn: Connection,
    path: PathBuf,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create parent dir for {}", path.display()))?;
        }

        let conn = Connection::open(&path)
            .with_context(|| format!("open sqlite db at {}", path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))?;

        // Concurrent opens of a fresh DB can briefly hit SQLITE_BUSY during WAL
        // mode transition / schema creation even with busy_timeout set.
        let init_sql = format!(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             {SCHEMA_SQL}"
        );
        for attempt in 0..25u32 {
            match conn.execute_batch(&init_sql) {
                Ok(()) => break,
                Err(rusqlite::Error::SqliteFailure(err, _))
                    if matches!(
                        err.code,
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                    ) && attempt < 24 =>
                {
                    std::thread::sleep(Duration::from_millis(10 + u64::from(attempt) * 10));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Self { conn, path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Insert a new trace header and return its `trace_id`.
    pub fn create_trace(&self, header_json: &str, meta: &TraceMeta, started_ms: i64) -> Result<i64> {
        let meta_json = if meta.extra.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&meta.extra)?)
        };
        self.conn.execute(
            "INSERT INTO traces (
                started_ms, cid, side, host, flavor, role,
                iroh_version, iroh_commit, noq_version, noq_commit,
                meta_json, header_json, raw_bytes
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                started_ms,
                meta.cid,
                meta.side,
                meta.host,
                meta.flavor,
                meta.role,
                meta.iroh_version,
                meta.iroh_commit,
                meta.noq_version,
                meta.noq_commit,
                meta_json,
                header_json,
                header_json.len() as i64,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Append one encoded chunk to an existing trace.
    pub fn append_chunk(
        &mut self,
        trace_id: i64,
        chunk_seq: u32,
        chunk: &EncodedChunk,
        raw_bytes: usize,
        zstd_level: Option<i32>,
    ) -> Result<usize> {
        let (codec, blob) = serialize_chunk(chunk, zstd_level)?;
        let blob_len = blob.len();

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO chunks (
                trace_id, chunk_seq, start_time_us, end_time_us,
                event_count, codec, raw_bytes, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                trace_id,
                chunk_seq as i64,
                chunk.start_time_us,
                chunk.end_time_us,
                chunk.event_count as i64,
                codec as u8 as i64,
                raw_bytes as i64,
                blob,
            ],
        )?;
        tx.execute(
            "UPDATE traces
             SET event_count = event_count + ?1,
                 raw_bytes = raw_bytes + ?2,
                 compressed_bytes = compressed_bytes + ?3
             WHERE id = ?4",
            params![
                chunk.event_count as i64,
                raw_bytes as i64,
                blob_len as i64,
                trace_id,
            ],
        )?;
        tx.commit()?;
        Ok(blob_len)
    }

    /// Mark a trace finished with its end timestamp.
    pub fn finish_trace(&self, trace_id: i64, ended_ms: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE traces SET ended_ms = ?1 WHERE id = ?2",
            params![ended_ms, trace_id],
        )?;
        Ok(())
    }

    /// Delete oldest traces until total `compressed_bytes` is at most `max_bytes`.
    /// Returns the number of traces pruned.
    pub fn prune_to_max_bytes(&mut self, max_bytes: u64) -> Result<usize> {
        let total: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(compressed_bytes), 0) FROM traces",
                [],
                |r| r.get(0),
            )?;
        if (total as u64) <= max_bytes {
            return Ok(0);
        }

        let mut remaining = total as u64;
        let mut to_delete = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT id, compressed_bytes FROM traces
                 WHERE ended_ms IS NOT NULL
                 ORDER BY started_ms ASC, id ASC",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                if remaining <= max_bytes {
                    break;
                }
                let id: i64 = row.get(0)?;
                let sz: i64 = row.get(1)?;
                to_delete.push(id);
                remaining = remaining.saturating_sub(sz.max(0) as u64);
            }
        }

        if to_delete.is_empty() {
            return Ok(0);
        }

        let tx = self.conn.transaction()?;
        for id in &to_delete {
            tx.execute("DELETE FROM traces WHERE id = ?1", params![id])?;
        }
        tx.commit()?;
        Ok(to_delete.len())
    }

    pub fn list_traces(&self, limit: usize) -> Result<Vec<TraceSummary>> {
        let mut stmt = self.conn.prepare(
            "SELECT
                t.id, t.started_ms, t.ended_ms,
                t.cid, t.side, t.host, t.flavor, t.role,
                t.iroh_version, t.iroh_commit, t.noq_version, t.noq_commit,
                t.meta_json, t.event_count, t.raw_bytes, t.compressed_bytes,
                (SELECT COUNT(*) FROM chunks c WHERE c.trace_id = t.id)
             FROM traces t
             ORDER BY t.id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            let meta_json: Option<String> = r.get(12)?;
            let extra = meta_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(s).ok())
                .unwrap_or_default();
            Ok(TraceSummary {
                id: r.get(0)?,
                started_ms: r.get(1)?,
                ended_ms: r.get(2)?,
                meta: TraceMeta {
                    cid: r.get(3)?,
                    side: r.get(4)?,
                    host: r.get(5)?,
                    flavor: r.get(6)?,
                    role: r.get(7)?,
                    iroh_version: r.get(8)?,
                    iroh_commit: r.get(9)?,
                    noq_version: r.get(10)?,
                    noq_commit: r.get(11)?,
                    extra,
                },
                event_count: r.get(13)?,
                raw_bytes: r.get(14)?,
                compressed_bytes: r.get(15)?,
                chunk_count: r.get(16)?,
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Reconstruct a trace as standard qlog JSON-SEQ (RFC 7464).
    ///
    /// If `embed_meta` is true and the trace has metadata, injects it under
    /// `trace.custom_fields.qlog_hexane_meta` in the header record.
    pub fn decode_trace_to_writer(
        &self,
        trace_id: i64,
        mut out: impl Write,
        embed_meta: bool,
    ) -> Result<u64> {
        let row: Option<(String, TraceMeta)> = self
            .conn
            .query_row(
                "SELECT header_json, cid, side, host, flavor, role,
                        iroh_version, iroh_commit, noq_version, noq_commit, meta_json
                 FROM traces WHERE id = ?1",
                params![trace_id],
                |r| {
                    let meta_json: Option<String> = r.get(10)?;
                    let extra = meta_json
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(s).ok())
                        .unwrap_or_default();
                    Ok((
                        r.get(0)?,
                        TraceMeta {
                            cid: r.get(1)?,
                            side: r.get(2)?,
                            host: r.get(3)?,
                            flavor: r.get(4)?,
                            role: r.get(5)?,
                            iroh_version: r.get(6)?,
                            iroh_commit: r.get(7)?,
                            noq_version: r.get(8)?,
                            noq_commit: r.get(9)?,
                            extra,
                        },
                    ))
                },
            )
            .optional()?;

        let (header_json, meta) = row.with_context(|| format!("trace {trace_id} not found"))?;

        let header_to_write = if embed_meta {
            inject_meta_into_header(&header_json, &meta)?
        } else {
            header_json
        };

        out.write_all(&[JSON_SEQ_RS])?;
        out.write_all(header_to_write.as_bytes())?;
        out.write_all(b"\n")?;

        let mut stmt = self.conn.prepare(
            "SELECT codec, data FROM chunks
             WHERE trace_id = ?1
             ORDER BY chunk_seq ASC",
        )?;
        let mut rows = stmt.query(params![trace_id])?;
        let mut total_events = 0u64;
        while let Some(row) = rows.next()? {
            let codec_u8: i64 = row.get(0)?;
            let data: Vec<u8> = row.get(1)?;
            let codec = ChunkCodec::try_from(codec_u8 as u8)?;
            let chunk = deserialize_chunk(codec, &data)?;
            let lines = decode_chunk_to_json_lines(&chunk)?;
            for line in lines {
                out.write_all(&[JSON_SEQ_RS])?;
                out.write_all(line.as_bytes())?;
                out.write_all(b"\n")?;
                total_events += 1;
            }
        }
        out.flush()?;
        Ok(total_events)
    }
}

/// Injects [`TraceMeta`] into a qlog header JSON object under `trace.custom_fields`
/// (or top-level `qlog_hexane_meta` if there is no `trace` object).
pub fn inject_meta_into_header(header_json: &str, meta: &TraceMeta) -> Result<String> {
    if meta.is_empty() {
        return Ok(header_json.to_owned());
    }
    let mut val: serde_json::Value = serde_json::from_str(header_json)?;
    let meta_val = serde_json::to_value(meta)?;
    if let Some(trace_obj) = val.get_mut("trace").and_then(|t| t.as_object_mut()) {
        let cf = trace_obj
            .entry("custom_fields")
            .or_insert_with(|| serde_json::Value::Object(Default::default()));
        if let Some(cf_obj) = cf.as_object_mut() {
            cf_obj.insert("qlog_hexane_meta".to_owned(), meta_val);
        }
    } else if let Some(obj) = val.as_object_mut() {
        obj.insert("qlog_hexane_meta".to_owned(), meta_val);
    }
    Ok(serde_json::to_string(&val)?)
}
