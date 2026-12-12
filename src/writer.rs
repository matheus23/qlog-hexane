//! Non-blocking `std::io::Write` adapter for `noq_proto::QlogConfig`.
//!
//! `QlogHexaneWriter` accepts raw qlog JSON-SEQ bytes on the QUIC thread, copies them
//! into a small buffer, and ships them via a bounded `sync_channel` (`try_send`) to a
//! background thread that parses events into `hexane` columns, zstd-compresses each
//! chunk, and appends it to SQLite WAL.
//!
//! If the background thread falls behind, writes are dropped rather than ever blocking
//! the QUIC hot path.

use std::{
    collections::VecDeque,
    io,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Result, bail};

use crate::{
    codec::{ChunkEncoder, EncodedChunk},
    framing::{DEFAULT_MAX_RECORD_BYTES, JsonSeqParser, validate_header_json},
    store::{SqliteStore, TraceMeta, inject_meta_into_header, now_unix_ms},
};

const MAX_RETRY_CHUNKS: usize = 8;
const PRUNE_EVERY_N_CHUNKS: u64 = 16;

/// Tuning knobs for [`QlogHexaneWriter`].
#[derive(Debug, Clone)]
pub struct WriterConfig {
    /// Path to the SQLite database file.
    pub db_path: PathBuf,
    /// Metadata recorded with this trace (host, flavor, iroh/noq versions & commits, etc.).
    pub meta: TraceMeta,
    /// Also embed `meta` inside the stored qlog trace header's `custom_fields`.
    pub embed_meta_in_header: bool,
    /// Flush a chunk to SQLite once it reaches this many events.
    pub chunk_events: u32,
    /// Flush a partial chunk if it has been buffered for this long (absolute deadline).
    pub flush_interval: Duration,
    /// Zstd compression level (`None` disables zstd, storing raw postcard-wrapped hexane).
    pub zstd_level: Option<i32>,
    /// Optional DB size cap in bytes (compressed chunk payload bytes); oldest finished traces are pruned.
    pub max_db_bytes: Option<u64>,
    /// Bounded channel capacity in batches of raw JSON-SEQ bytes.
    pub channel_capacity: usize,
    /// Local byte buffer threshold before sending a slice over the channel.
    pub write_batch_bytes: usize,
    /// Maximum size in bytes of a single JSON-SEQ record buffered in the worker.
    pub max_record_bytes: usize,
}

impl WriterConfig {
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
            meta: TraceMeta::default(),
            embed_meta_in_header: true,
            chunk_events: 16384,
            flush_interval: Duration::from_secs(30),
            zstd_level: Some(9),
            max_db_bytes: Some(500 * 1024 * 1024),
            channel_capacity: 256,
            write_batch_bytes: 16 * 1024,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
        }
    }
}

#[derive(Default)]
struct WriterStatsInner {
    dropped_writes: AtomicU64,
    dropped_bytes: AtomicU64,
    parse_errors: AtomicU64,
    storage_errors: AtomicU64,
    chunks_written: AtomicU64,
    events_written: AtomicU64,
}

/// Cloneable handle to observe [`QlogHexaneWriter`] counters even after the writer is moved.
#[derive(Clone, Default)]
pub struct WriterStats {
    inner: Arc<WriterStatsInner>,
}

impl WriterStats {
    pub fn dropped_writes(&self) -> u64 {
        self.inner.dropped_writes.load(Ordering::Relaxed)
    }

    pub fn dropped_bytes(&self) -> u64 {
        self.inner.dropped_bytes.load(Ordering::Relaxed)
    }

    pub fn parse_errors(&self) -> u64 {
        self.inner.parse_errors.load(Ordering::Relaxed)
    }

    pub fn storage_errors(&self) -> u64 {
        self.inner.storage_errors.load(Ordering::Relaxed)
    }

    pub fn chunks_written(&self) -> u64 {
        self.inner.chunks_written.load(Ordering::Relaxed)
    }

    pub fn events_written(&self) -> u64 {
        self.inner.events_written.load(Ordering::Relaxed)
    }
}

enum Msg {
    Bytes {
        data: Vec<u8>,
        after_drop: bool,
    },
    Flush {
        ack: Option<SyncSender<Result<()>>>,
    },
}

/// Drop-in `std::io::Write + Send + Sync` writer for `noq_proto::QlogConfig::new`.
pub struct QlogHexaneWriter {
    tx: Option<SyncSender<Msg>>,
    pending: Vec<u8>,
    batch_bytes: usize,
    dropped_since_last_send: bool,
    stats: WriterStats,
    worker: Option<JoinHandle<()>>,
}

impl QlogHexaneWriter {
    pub fn spawn(mut config: WriterConfig) -> Self {
        config.chunk_events = config.chunk_events.max(1);
        config.flush_interval = config.flush_interval.max(Duration::from_millis(10));
        config.max_record_bytes = config.max_record_bytes.max(1024);

        let (tx, rx) = mpsc::sync_channel::<Msg>(config.channel_capacity.max(1));
        let batch_bytes = config.write_batch_bytes.max(1024);
        let stats = WriterStats::default();
        let worker_stats = stats.clone();

        let worker = match thread::Builder::new()
            .name("qlog-hexane".into())
            .spawn(move || run_worker(config, rx, worker_stats))
        {
            Ok(h) => Some(h),
            Err(err) => {
                eprintln!("qlog-hexane: failed to spawn worker thread: {err}");
                stats.inner.storage_errors.fetch_add(1, Ordering::Relaxed);
                None
            }
        };

        Self {
            tx: Some(tx),
            pending: Vec::with_capacity(batch_bytes),
            batch_bytes,
            dropped_since_last_send: false,
            stats,
            worker,
        }
    }

    /// Returns a cloneable stats handle usable even after transferring ownership of the writer.
    pub fn stats(&self) -> WriterStats {
        self.stats.clone()
    }

    pub fn dropped_writes(&self) -> u64 {
        self.stats.dropped_writes()
    }

    pub fn dropped_bytes(&self) -> u64 {
        self.stats.dropped_bytes()
    }

    /// Synchronously flush all buffered bytes and persist the current partial chunk to SQLite.
    ///
    /// Unlike `io::Write::flush` (which is non-blocking for hot paths), this waits for the
    /// background worker to commit and returns any storage error encountered.
    pub fn flush_blocking(&mut self) -> Result<()> {
        self.flush_pending_blocking()?;
        let Some(tx) = self.tx.as_ref() else {
            bail!("qlog-hexane worker already closed");
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        tx.send(Msg::Flush { ack: Some(ack_tx) })
            .map_err(|_| anyhow::anyhow!("qlog-hexane worker disconnected"))?;
        ack_rx
            .recv()
            .map_err(|_| anyhow::anyhow!("qlog-hexane worker exited before flush ack"))?
    }

    fn flush_pending(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let Some(tx) = self.tx.as_ref() else {
            self.pending.clear();
            return;
        };
        let buf = std::mem::replace(&mut self.pending, Vec::with_capacity(self.batch_bytes));
        let len = buf.len() as u64;
        let after_drop = self.dropped_since_last_send;
        match tx.try_send(Msg::Bytes {
            data: buf,
            after_drop,
        }) {
            Ok(()) => {
                self.dropped_since_last_send = false;
            }
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.dropped_since_last_send = true;
                self.stats
                    .inner
                    .dropped_writes
                    .fetch_add(1, Ordering::Relaxed);
                self.stats
                    .inner
                    .dropped_bytes
                    .fetch_add(len, Ordering::Relaxed);
            }
        }
    }

    fn flush_pending_blocking(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let Some(tx) = self.tx.as_ref() else {
            self.pending.clear();
            bail!("qlog-hexane worker already closed");
        };
        let buf = std::mem::replace(&mut self.pending, Vec::with_capacity(self.batch_bytes));
        let after_drop = self.dropped_since_last_send;
        tx.send(Msg::Bytes {
            data: buf,
            after_drop,
        })
        .map_err(|_| anyhow::anyhow!("qlog-hexane worker disconnected"))?;
        self.dropped_since_last_send = false;
        Ok(())
    }
}

impl io::Write for QlogHexaneWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(buf);
        if self.pending.len() >= self.batch_bytes {
            self.flush_pending();
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_pending();
        if let Some(tx) = self.tx.as_ref() {
            let _ = tx.try_send(Msg::Flush { ack: None });
        }
        Ok(())
    }
}

impl Drop for QlogHexaneWriter {
    fn drop(&mut self) {
        self.flush_pending();
        drop(self.tx.take());
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

struct WorkerState {
    config: WriterConfig,
    store: SqliteStore,
    stats: WriterStats,
    header_seen: bool,
    pending_header: Option<String>,
    trace_id: Option<i64>,
    chunk_seq: u32,
    chunk_enc: ChunkEncoder,
    chunk_raw_bytes: usize,
    retry_chunks: VecDeque<(EncodedChunk, usize)>,
}

impl WorkerState {
    fn ensure_trace_created(&mut self) -> Result<()> {
        if self.trace_id.is_some() {
            return Ok(());
        }
        let Some(header) = self.pending_header.as_deref() else {
            return Ok(());
        };
        match self
            .store
            .create_trace(header, &self.config.meta, now_unix_ms())
        {
            Ok(id) => {
                self.trace_id = Some(id);
                self.pending_header = None;
                Ok(())
            }
            Err(err) => {
                self.stats
                    .inner
                    .storage_errors
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!("qlog-hexane: failed to create trace: {err:#}");
                Err(err)
            }
        }
    }

    fn drain_retry_chunks(&mut self) -> Result<()> {
        self.ensure_trace_created()?;
        let Some(tid) = self.trace_id else {
            return Ok(());
        };
        while let Some((chunk, raw)) = self.retry_chunks.pop_front() {
            let events = u64::from(chunk.event_count);
            match self.store.append_chunk(
                tid,
                self.chunk_seq,
                &chunk,
                raw,
                self.config.zstd_level,
            ) {
                Ok(_) => {
                    self.chunk_seq += 1;
                    let written = self
                        .stats
                        .inner
                        .chunks_written
                        .fetch_add(1, Ordering::Relaxed)
                        + 1;
                    self.stats
                        .inner
                        .events_written
                        .fetch_add(events, Ordering::Relaxed);
                    if let Some(max_bytes) = self.config.max_db_bytes
                        && written.is_multiple_of(PRUNE_EVERY_N_CHUNKS)
                        && let Err(err) = self.store.prune_to_max_bytes(max_bytes)
                    {
                        self.stats
                            .inner
                            .storage_errors
                            .fetch_add(1, Ordering::Relaxed);
                        eprintln!("qlog-hexane: periodic prune failed: {err:#}");
                    }
                }
                Err(err) => {
                    self.stats
                        .inner
                        .storage_errors
                        .fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "qlog-hexane: failed to append chunk {}: {err:#}",
                        self.chunk_seq
                    );
                    if self.retry_chunks.len() < MAX_RETRY_CHUNKS {
                        self.retry_chunks.push_front((chunk, raw));
                    } else {
                        self.stats
                            .inner
                            .dropped_bytes
                            .fetch_add(raw as u64, Ordering::Relaxed);
                    }
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    fn flush_chunk(&mut self) -> Result<()> {
        if !self.chunk_enc.is_empty() {
            let enc = std::mem::take(&mut self.chunk_enc);
            let raw = std::mem::take(&mut self.chunk_raw_bytes);
            let chunk = enc.finish();
            if self.retry_chunks.len() >= MAX_RETRY_CHUNKS
                && let Some((_, dropped_raw)) = self.retry_chunks.pop_front()
            {
                self.stats
                    .inner
                    .dropped_bytes
                    .fetch_add(dropped_raw as u64, Ordering::Relaxed);
            }
            self.retry_chunks.push_back((chunk, raw));
        }
        self.drain_retry_chunks()
    }

    fn process_record(&mut self, record: &[u8], raw_wire_len: usize) {
        let Ok(s) = std::str::from_utf8(record) else {
            self.stats
                .inner
                .parse_errors
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let s = s.trim();
        if s.is_empty() {
            return;
        }

        if !self.header_seen {
            if let Err(err) = validate_header_json(s) {
                self.stats
                    .inner
                    .parse_errors
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!("qlog-hexane: {err:#}");
                return;
            }
            self.header_seen = true;
            let header = if self.config.embed_meta_in_header {
                inject_meta_into_header(s, &self.config.meta).unwrap_or_else(|_| s.to_owned())
            } else {
                s.to_owned()
            };
            self.pending_header = Some(header);
            let _ = self.ensure_trace_created();
            return;
        }

        if let Err(err) = self.chunk_enc.push_json_line(s) {
            self.stats
                .inner
                .parse_errors
                .fetch_add(1, Ordering::Relaxed);
            eprintln!("qlog-hexane: failed to encode event: {err:#}");
            return;
        }
        self.chunk_raw_bytes += raw_wire_len;

        if self.chunk_enc.len() >= self.config.chunk_events {
            let _ = self.flush_chunk();
        }
    }
}

fn run_worker(config: WriterConfig, rx: mpsc::Receiver<Msg>, stats: WriterStats) {
    let store = match SqliteStore::open(&config.db_path) {
        Ok(s) => s,
        Err(err) => {
            stats.inner.storage_errors.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "qlog-hexane: failed to open {}: {err:#}",
                config.db_path.display()
            );
            return;
        }
    };

    let flush_interval = config.flush_interval;
    let max_record_bytes = config.max_record_bytes;
    let mut state = WorkerState {
        config,
        store,
        stats,
        header_seen: false,
        pending_header: None,
        trace_id: None,
        chunk_seq: 0,
        chunk_enc: ChunkEncoder::new(),
        chunk_raw_bytes: 0,
        retry_chunks: VecDeque::new(),
    };

    let mut parser = JsonSeqParser::new(max_record_bytes);
    let mut next_flush = Instant::now() + flush_interval;

    loop {
        let timeout = next_flush.saturating_duration_since(Instant::now());
        match rx.recv_timeout(timeout) {
            Ok(Msg::Bytes { data, after_drop }) => {
                if after_drop {
                    parser.resync_after_drop();
                }
                let prev_discarded = parser.discarded_resync_bytes();
                let prev_oversize = parser.dropped_oversize_records();
                parser.push_bytes(&data, |rec, raw_len| {
                    state.process_record(rec, raw_len);
                });
                let delta_discarded = parser.discarded_resync_bytes() - prev_discarded;
                if delta_discarded > 0 {
                    state
                        .stats
                        .inner
                        .dropped_bytes
                        .fetch_add(delta_discarded, Ordering::Relaxed);
                }
                let delta_oversize = parser.dropped_oversize_records() - prev_oversize;
                if delta_oversize > 0 {
                    state
                        .stats
                        .inner
                        .parse_errors
                        .fetch_add(delta_oversize, Ordering::Relaxed);
                }

                if Instant::now() >= next_flush {
                    let _ = state.flush_chunk();
                    next_flush = Instant::now() + flush_interval;
                }
            }
            Ok(Msg::Flush { ack }) => {
                let res = state.flush_chunk();
                next_flush = Instant::now() + flush_interval;
                if let Some(ack_tx) = ack {
                    let _ = ack_tx.send(res);
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                let _ = state.flush_chunk();
                next_flush = Instant::now() + flush_interval;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    parser.finish(|rec, raw_len| {
        state.process_record(rec, raw_len);
    });
    let _ = state.flush_chunk();

    if let Some(tid) = state.trace_id
        && let Err(err) = state.store.finish_trace(tid, now_unix_ms())
    {
        state
            .stats
            .inner
            .storage_errors
            .fetch_add(1, Ordering::Relaxed);
        eprintln!("qlog-hexane: failed to finish trace {tid}: {err:#}");
    }
    if let Some(max_bytes) = state.config.max_db_bytes
        && let Err(err) = state.store.prune_to_max_bytes(max_bytes)
    {
        state
            .stats
            .inner
            .storage_errors
            .fetch_add(1, Ordering::Relaxed);
        eprintln!("qlog-hexane: failed to prune db: {err:#}");
    }
}
