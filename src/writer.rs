//! Non-blocking `std::io::Write` adapter for `noq_proto::QlogConfig`.
//!
//! `QlogHexaneWriter` accepts raw qlog JSON-SEQ bytes on the QUIC thread, copies them
//! into a small buffer, and ships them via a bounded `sync_channel` (`try_send`) to a
//! dedicated background thread that parses events into `hexane` columns, zstd-compresses
//! each chunk, and appends it to SQLite WAL.
//!
//! If the background thread falls behind, writes are dropped rather than ever blocking
//! the QUIC hot path.

use std::{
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

use crate::{
    codec::{ChunkEncoder, JSON_SEQ_RS},
    store::{SqliteStore, TraceMeta, inject_meta_into_header, now_unix_ms},
};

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
    /// Flush a partial chunk if it has been buffered for this long.
    pub flush_interval: Duration,
    /// Zstd compression level (`None` disables zstd, storing raw postcard-wrapped hexane).
    pub zstd_level: Option<i32>,
    /// Optional DB size cap in bytes (compressed trace bytes); oldest finished traces are pruned.
    pub max_db_bytes: Option<u64>,
    /// Bounded channel capacity in chunks of raw JSON-SEQ bytes.
    pub channel_capacity: usize,
    /// Local byte buffer threshold before sending a slice over the channel.
    pub write_batch_bytes: usize,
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
        }
    }
}

enum Msg {
    Bytes { data: Vec<u8>, after_drop: bool },
    Flush,
}

/// Drop-in `std::io::Write + Send + Sync` writer for `noq_proto::QlogConfig::new`.
pub struct QlogHexaneWriter {
    tx: Option<SyncSender<Msg>>,
    pending: Vec<u8>,
    batch_bytes: usize,
    dropped_since_last_send: bool,
    dropped_writes: Arc<AtomicU64>,
    dropped_bytes: Arc<AtomicU64>,
    worker: Option<JoinHandle<()>>,
}

impl QlogHexaneWriter {
    pub fn spawn(config: WriterConfig) -> Self {
        let (tx, rx) = mpsc::sync_channel::<Msg>(config.channel_capacity.max(1));
        let batch_bytes = config.write_batch_bytes.max(1024);
        let dropped_writes = Arc::new(AtomicU64::new(0));
        let dropped_bytes = Arc::new(AtomicU64::new(0));

        let worker = thread::Builder::new()
            .name("qlog-hexane".into())
            .spawn(move || run_worker(config, rx))
            .ok();

        Self {
            tx: Some(tx),
            pending: Vec::with_capacity(batch_bytes),
            batch_bytes,
            dropped_since_last_send: false,
            dropped_writes,
            dropped_bytes,
            worker,
        }
    }

    pub fn dropped_writes(&self) -> u64 {
        self.dropped_writes.load(Ordering::Relaxed)
    }

    pub fn dropped_bytes(&self) -> u64 {
        self.dropped_bytes.load(Ordering::Relaxed)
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
                self.dropped_writes.fetch_add(1, Ordering::Relaxed);
                self.dropped_bytes.fetch_add(len, Ordering::Relaxed);
            }
        }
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
            let _ = tx.try_send(Msg::Flush);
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

fn run_worker(config: WriterConfig, rx: mpsc::Receiver<Msg>) {
    let mut store = match SqliteStore::open(&config.db_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("qlog-hexane: failed to open {}: {err:#}", config.db_path.display());
            return;
        }
    };

    let mut line_buf = Vec::<u8>::with_capacity(8192);
    let mut trace_id: Option<i64> = None;
    let mut chunk_seq: u32 = 0;
    let mut chunk_enc = ChunkEncoder::new();
    let mut chunk_raw_bytes: usize = 0;
    let mut last_flush = Instant::now();

    let flush_chunk = |store: &mut SqliteStore,
                           trace_id: Option<i64>,
                           chunk_seq: &mut u32,
                           chunk_enc: &mut ChunkEncoder,
                           chunk_raw_bytes: &mut usize| {
        if chunk_enc.is_empty() {
            return;
        }
        let Some(tid) = trace_id else {
            return;
        };
        let enc = std::mem::take(chunk_enc);
        let raw = std::mem::take(chunk_raw_bytes);
        let chunk = enc.finish();
        if let Err(err) = store.append_chunk(tid, *chunk_seq, &chunk, raw, config.zstd_level) {
            eprintln!("qlog-hexane: failed to append chunk {}: {err:#}", *chunk_seq);
        } else {
            *chunk_seq += 1;
        }
    };

    let process_line = |raw_line: &[u8],
                            store: &mut SqliteStore,
                            trace_id: &mut Option<i64>,
                            chunk_seq: &mut u32,
                            chunk_enc: &mut ChunkEncoder,
                            chunk_raw_bytes: &mut usize,
                            last_flush: &mut Instant| {
        // Strip leading RFC 7464 record separator (0x1e) and whitespace.
        let trimmed = raw_line
            .strip_prefix(&[JSON_SEQ_RS])
            .unwrap_or(raw_line);
        let Ok(s) = std::str::from_utf8(trimmed) else {
            return;
        };
        let s = s.trim();
        if s.is_empty() {
            return;
        }

        if trace_id.is_none() {
            let header = if config.embed_meta_in_header {
                inject_meta_into_header(s, &config.meta).unwrap_or_else(|_| s.to_owned())
            } else {
                s.to_owned()
            };
            match store.create_trace(&header, &config.meta, now_unix_ms()) {
                Ok(id) => *trace_id = Some(id),
                Err(err) => {
                    eprintln!("qlog-hexane: failed to create trace: {err:#}");
                }
            }
            return;
        }

        if let Err(err) = chunk_enc.push_json_line(s) {
            eprintln!("qlog-hexane: failed to encode event: {err:#}");
            return;
        }
        *chunk_raw_bytes += raw_line.len() + 1;

        if chunk_enc.len() >= config.chunk_events {
            flush_chunk(store, *trace_id, chunk_seq, chunk_enc, chunk_raw_bytes);
            *last_flush = Instant::now();
        }
    };

    let mut resync_to_newline = false;
    loop {
        match rx.recv_timeout(config.flush_interval) {
            Ok(Msg::Bytes { data, after_drop }) => {
                if after_drop {
                    line_buf.clear();
                    resync_to_newline = true;
                }
                for &b in &data {
                    if resync_to_newline {
                        if b == b'\n' {
                            resync_to_newline = false;
                        }
                        continue;
                    }
                    if b == b'\n' {
                        process_line(
                            &line_buf,
                            &mut store,
                            &mut trace_id,
                            &mut chunk_seq,
                            &mut chunk_enc,
                            &mut chunk_raw_bytes,
                            &mut last_flush,
                        );
                        line_buf.clear();
                    } else {
                        line_buf.push(b);
                    }
                }
            }
            Ok(Msg::Flush) => {
                if last_flush.elapsed() >= config.flush_interval {
                    flush_chunk(
                        &mut store,
                        trace_id,
                        &mut chunk_seq,
                        &mut chunk_enc,
                        &mut chunk_raw_bytes,
                    );
                    last_flush = Instant::now();
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                flush_chunk(
                    &mut store,
                    trace_id,
                    &mut chunk_seq,
                    &mut chunk_enc,
                    &mut chunk_raw_bytes,
                );
                last_flush = Instant::now();
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    // Flush any trailing line without newline and final partial chunk.
    if !line_buf.is_empty() {
        process_line(
            &line_buf,
            &mut store,
            &mut trace_id,
            &mut chunk_seq,
            &mut chunk_enc,
            &mut chunk_raw_bytes,
            &mut last_flush,
        );
    }
    flush_chunk(
        &mut store,
        trace_id,
        &mut chunk_seq,
        &mut chunk_enc,
        &mut chunk_raw_bytes,
    );

    if let Some(tid) = trace_id {
        let _ = store.finish_trace(tid, now_unix_ms());
    }
    if let Some(max_bytes) = config.max_db_bytes {
        let _ = store.prune_to_max_bytes(max_bytes);
    }
}
