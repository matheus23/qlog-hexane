use std::{
    fs::File,
    io::{self, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use qlog_hexane::{
    ChunkEncoder, JsonSeqParser, SqliteStore, TraceMeta, decode_chunk_to_json_lines,
    deserialize_chunk, inject_meta_into_header, now_unix_ms, serialize_postcard_bytes,
    validate_header_json,
};

#[derive(Parser, Debug)]
#[command(
    name = "qlog-hexane",
    about = "Losslessly transcode qlog JSON-SEQ into compressed hexane columnar chunks in SQLite"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Encode a qlog JSON-SEQ file (or stdin with '-') into a SQLite database
    Encode(Box<EncodeArgs>),
    /// Decode a trace from SQLite back to standard qlog JSON-SEQ
    Decode {
        /// Trace ID from `list`
        trace_id: i64,
        /// SQLite database path
        #[arg(long)]
        db: PathBuf,
        /// Output file path (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Inject stored metadata into trace.custom_fields.qlog_hexane_meta
        #[arg(long, default_value_t = false)]
        embed_meta: bool,
    },
    /// List stored traces and compression stats
    List {
        #[arg(long)]
        db: PathBuf,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Prune oldest finished traces to stay under a compressed-byte budget
    Prune {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        max_mb: u64,
        /// Mark unfinished traces older than this many hours as finished before pruning
        #[arg(long)]
        finalize_abandoned_hours: Option<u64>,
    },
    /// Benchmark raw qlog vs raw+zstd vs hexane vs hexane+zstd and verify lossless round-trip
    Bench {
        /// Input .qlog file path
        input: PathBuf,
        #[arg(long, default_value_t = 16384)]
        chunk_events: u32,
        #[arg(long, default_value_t = 9)]
        zstd_level: i32,
        /// Print top per-column byte breakdown (independent per-column zstd estimate)
        #[arg(long, default_value_t = false)]
        breakdown: bool,
    },
}

#[derive(clap::Args, Debug)]
struct EncodeArgs {
    /// Input .qlog file path, or '-' for stdin
    input: String,
    /// Target SQLite database path
    #[arg(long)]
    db: PathBuf,
    /// Events per hexane chunk
    #[arg(long, default_value_t = 16384)]
    chunk_events: u32,
    /// Zstd level (0 = disable zstd, store raw hexane)
    #[arg(long, default_value_t = 9)]
    zstd_level: i32,
    /// Embed metadata into the trace header's custom_fields
    #[arg(long, default_value_t = false)]
    embed_meta: bool,
    #[arg(long)]
    cid: Option<String>,
    #[arg(long)]
    side: Option<String>,
    #[arg(long)]
    host: Option<String>,
    #[arg(long)]
    flavor: Option<String>,
    #[arg(long)]
    role: Option<String>,
    #[arg(long)]
    iroh_version: Option<String>,
    #[arg(long)]
    iroh_commit: Option<String>,
    #[arg(long)]
    noq_version: Option<String>,
    #[arg(long)]
    noq_commit: Option<String>,
    /// Extra metadata entries as key=value (repeatable)
    #[arg(long = "meta", value_name = "KEY=VAL")]
    extra: Vec<String>,
}

fn parse_extra(items: &[String]) -> Result<std::collections::BTreeMap<String, String>> {
    let mut map = std::collections::BTreeMap::new();
    for item in items {
        let Some((k, v)) = item.split_once('=') else {
            bail!("--meta entry must be KEY=VAL, got '{item}'");
        };
        map.insert(k.to_owned(), v.to_owned());
    }
    Ok(map)
}

fn short_commit(c: &str) -> String {
    c.chars().take(7).collect()
}

fn same_file_or_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b))
        && ca == cb
    {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b))
            && ma.dev() == mb.dev()
            && ma.ino() == mb.ino()
        {
            return true;
        }
    }
    false
}

fn ensure_output_not_db_file(output: &Path, db: &Path) -> Result<()> {
    let mut forbidden = vec![db.to_path_buf()];
    let mut wal = db.as_os_str().to_os_string();
    wal.push("-wal");
    forbidden.push(PathBuf::from(wal));
    let mut shm = db.as_os_str().to_os_string();
    shm.push("-shm");
    forbidden.push(PathBuf::from(shm));

    for target in &forbidden {
        if same_file_or_path(output, target) {
            bail!(
                "refusing to overwrite SQLite database or sidecar file: {}",
                output.display()
            );
        }
    }
    Ok(())
}

fn sibling_temp_path(dest: &Path) -> PathBuf {
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("qlog-output");
    let pid = std::process::id();
    let ts = now_unix_ms();
    let tmp_name = format!(".{file_name}.qlog-hexane-tmp-{pid}-{ts}");
    match dest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

fn feed_reader_to_parser<R: Read, F>(mut reader: R, mut on_record: F) -> Result<()>
where
    F: FnMut(&[u8], usize) -> Result<()>,
{
    let mut parser = JsonSeqParser::default();
    let mut buf = [0u8; 64 * 1024];
    let mut first_err: Option<anyhow::Error> = None;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        parser.push_bytes(&buf[..n], |rec, raw_len| {
            if first_err.is_none()
                && let Err(e) = on_record(rec, raw_len)
            {
                first_err = Some(e);
            }
        });
        if let Some(e) = first_err {
            return Err(e);
        }
    }

    parser.finish(|rec, raw_len| {
        if first_err.is_none()
            && let Err(e) = on_record(rec, raw_len)
        {
            first_err = Some(e);
        }
    });
    if let Some(e) = first_err {
        return Err(e);
    }
    if parser.dropped_oversize_records() > 0 {
        bail!(
            "input contained {} record(s) exceeding max record size",
            parser.dropped_oversize_records()
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Encode(args) => {
            let EncodeArgs {
                input,
                db,
                chunk_events,
                zstd_level,
                embed_meta,
                cid,
                side,
                host,
                flavor,
                role,
                iroh_version,
                iroh_commit,
                noq_version,
                noq_commit,
                extra,
            } = *args;
            if chunk_events == 0 {
                bail!("--chunk-events must be at least 1");
            }
            let meta = TraceMeta {
                cid,
                side,
                host,
                flavor,
                role,
                iroh_version,
                iroh_commit,
                noq_version,
                noq_commit,
                extra: parse_extra(&extra)?,
            };
            let zstd_opt = if zstd_level == 0 {
                None
            } else {
                Some(zstd_level)
            };

            let reader: Box<dyn Read> = if input == "-" {
                Box::new(io::stdin())
            } else {
                Box::new(File::open(&input).with_context(|| format!("open {input}"))?)
            };

            let mut store = SqliteStore::open(&db)?;
            let mut trace_id: Option<i64> = None;
            let mut enc = ChunkEncoder::new();
            let mut chunk_seq = 0u32;
            let mut chunk_raw = 0usize;
            let mut total_events = 0u64;
            let mut total_raw = 0usize;
            let mut total_compressed = 0usize;

            feed_reader_to_parser(reader, |rec, raw_len| {
                let s = std::str::from_utf8(rec).context("invalid UTF-8 in qlog record")?;
                if trace_id.is_none() {
                    validate_header_json(s)?;
                    let header = if embed_meta {
                        inject_meta_into_header(s, &meta)?
                    } else {
                        s.to_owned()
                    };
                    let tid = store.create_trace(&header, &meta, now_unix_ms())?;
                    trace_id = Some(tid);
                    total_raw += raw_len;
                    return Ok(());
                }

                let tid = trace_id.expect("checked above");
                enc.push_json_line(s)?;
                chunk_raw += raw_len;
                total_raw += raw_len;
                total_events += 1;

                if enc.len() >= chunk_events {
                    let chunk = std::mem::take(&mut enc).finish();
                    total_compressed +=
                        store.append_chunk(tid, chunk_seq, &chunk, chunk_raw, zstd_opt)?;
                    chunk_seq += 1;
                    chunk_raw = 0;
                }
                Ok(())
            })?;

            let tid = trace_id.context("input is empty")?;
            if !enc.is_empty() {
                let chunk = enc.finish();
                total_compressed +=
                    store.append_chunk(tid, chunk_seq, &chunk, chunk_raw, zstd_opt)?;
                chunk_seq += 1;
            }
            store.finish_trace(tid, now_unix_ms())?;

            let ratio = if total_compressed > 0 {
                total_raw as f64 / total_compressed as f64
            } else {
                0.0
            };
            println!(
                "encoded trace_id={tid} events={total_events} chunks={chunk_seq} raw={total_raw}B compressed={total_compressed}B ({ratio:.1}x, {:.2} B/event)",
                if total_events > 0 {
                    total_compressed as f64 / total_events as f64
                } else {
                    0.0
                }
            );
        }
        Cmd::Decode {
            trace_id,
            db,
            output,
            embed_meta,
        } => {
            let store = SqliteStore::open_readonly(&db)?;
            if !store.trace_exists(trace_id)? {
                bail!("trace {trace_id} not found");
            }
            let n = match output {
                Some(dest) => {
                    ensure_output_not_db_file(&dest, &db)?;
                    let tmp = sibling_temp_path(&dest);
                    let res = (|| -> Result<u64> {
                        let file = File::create(&tmp)
                            .with_context(|| format!("create temp file {}", tmp.display()))?;
                        let mut writer = BufWriter::new(file);
                        let count =
                            store.decode_trace_to_writer(trace_id, &mut writer, embed_meta)?;
                        writer.flush()?;
                        drop(writer);
                        std::fs::rename(&tmp, &dest).with_context(|| {
                            format!("rename {} -> {}", tmp.display(), dest.display())
                        })?;
                        Ok(count)
                    })();
                    if res.is_err() {
                        let _ = std::fs::remove_file(&tmp);
                    }
                    res?
                }
                None => {
                    let writer = BufWriter::new(io::stdout().lock());
                    store.decode_trace_to_writer(trace_id, writer, embed_meta)?
                }
            };
            eprintln!("decoded trace_id={trace_id} ({n} events)");
        }
        Cmd::List { db, limit } => {
            let store = SqliteStore::open_readonly(&db)?;
            let traces = store.list_traces(limit)?;
            println!(
                "{:<5} {:<8} {:<6} {:<16} {:<10} {:<10} {:>8} {:>10} {:>10} {:>7}",
                "ID", "FLAVOR", "ROLE", "HOST", "IROH", "NOQ", "EVENTS", "RAW", "COMP", "RATIO"
            );
            for t in traces {
                let iroh = match (&t.meta.iroh_version, &t.meta.iroh_commit) {
                    (Some(v), Some(c)) => format!("{v}@{}", short_commit(c)),
                    (Some(v), None) => v.clone(),
                    (None, Some(c)) => short_commit(c),
                    (None, None) => "-".to_owned(),
                };
                let noq = match (&t.meta.noq_version, &t.meta.noq_commit) {
                    (Some(v), Some(c)) => format!("{v}@{}", short_commit(c)),
                    (Some(v), None) => v.clone(),
                    (None, Some(c)) => short_commit(c),
                    (None, None) => "-".to_owned(),
                };
                let ratio = if t.compressed_bytes > 0 {
                    format!("{:.1}x", t.raw_bytes as f64 / t.compressed_bytes as f64)
                } else {
                    "-".to_owned()
                };
                println!(
                    "{:<5} {:<8} {:<6} {:<16} {:<10} {:<10} {:>8} {:>10} {:>10} {:>7}",
                    t.id,
                    t.meta.flavor.as_deref().unwrap_or("-"),
                    t.meta.role.as_deref().unwrap_or("-"),
                    t.meta.host.as_deref().unwrap_or("-"),
                    iroh,
                    noq,
                    t.event_count,
                    t.raw_bytes,
                    t.compressed_bytes,
                    ratio
                );
            }
        }
        Cmd::Prune {
            db,
            max_mb,
            finalize_abandoned_hours,
        } => {
            let max_bytes = max_mb
                .checked_mul(1024 * 1024)
                .context("--max-mb value overflows u64 bytes")?;
            let mut store = SqliteStore::open(&db)?;
            if let Some(hours) = finalize_abandoned_hours {
                let ms = hours
                    .checked_mul(3600 * 1000)
                    .and_then(|v| i64::try_from(v).ok())
                    .context("--finalize-abandoned-hours overflow")?;
                let cutoff = now_unix_ms().saturating_sub(ms);
                let finalized = store.finalize_abandoned_traces(cutoff)?;
                if finalized > 0 {
                    println!("finalized {finalized} abandoned trace(s) older than {hours}h");
                }
            }
            let pruned = store.prune_to_max_bytes(max_bytes)?;
            println!("pruned {pruned} trace(s) (budget {max_mb} MiB)");
        }
        Cmd::Bench {
            input,
            chunk_events,
            zstd_level,
            breakdown,
        } => {
            if chunk_events == 0 {
                bail!("--chunk-events must be at least 1");
            }
            let raw_file =
                std::fs::read(&input).with_context(|| format!("read {}", input.display()))?;
            let raw_len = raw_file.len();
            let raw_zstd_len = zstd::bulk::compress(&raw_file, zstd_level)?.len();

            let mut header_bytes = 0usize;
            let mut seen_header = false;
            let mut enc = ChunkEncoder::new();
            let mut chunk_orig: Vec<String> = Vec::new();
            let mut chunks_hex_only = 0usize;
            let mut chunks_hex_zstd = 0usize;
            let mut total_events = 0usize;
            let mut chunk_count = 0usize;
            let mut col_totals: std::collections::BTreeMap<&'static str, (usize, usize)> =
                std::collections::BTreeMap::new();

            let mut finish_one =
                |enc: ChunkEncoder, orig_chunk: &mut Vec<String>, base_idx: usize| -> Result<()> {
                    let chunk = enc.finish();
                    if breakdown {
                        for (name, bytes) in chunk.column_slices() {
                            let z = zstd::bulk::compress(bytes, zstd_level)?.len();
                            let entry = col_totals.entry(name).or_default();
                            entry.0 += bytes.len();
                            entry.1 += z;
                        }
                    }
                    let postcard_bytes = postcard::to_allocvec(&chunk)?;
                    let (_, b_hex) = serialize_postcard_bytes(&postcard_bytes, None)?;
                    let (codec_z, b_zstd) =
                        serialize_postcard_bytes(&postcard_bytes, Some(zstd_level))?;
                    chunks_hex_only += b_hex.len();
                    chunks_hex_zstd += b_zstd.len();

                    let rt = deserialize_chunk(codec_z, &b_zstd)?;
                    let decoded = decode_chunk_to_json_lines(&rt)?;
                    if orig_chunk.len() != decoded.len() {
                        bail!(
                            "event count mismatch in chunk {chunk_count}: orig={} decoded={}",
                            orig_chunk.len(),
                            decoded.len()
                        );
                    }
                    for (idx, (a, b)) in orig_chunk.iter().zip(decoded.iter()).enumerate() {
                        let va: serde_json::Value = serde_json::from_str(a)?;
                        let vb: serde_json::Value = serde_json::from_str(b)?;
                        if va != vb {
                            bail!(
                                "LOSSY MISMATCH at event #{} (chunk {chunk_count}):\n  orig:    {a}\n  decoded: {b}",
                                base_idx + idx
                            );
                        }
                    }
                    orig_chunk.clear();
                    chunk_count += 1;
                    Ok(())
                };

            feed_reader_to_parser(&raw_file[..], |rec, raw_len_rec| {
                let s = std::str::from_utf8(rec).context("invalid UTF-8 in qlog record")?;
                if !seen_header {
                    validate_header_json(s)?;
                    header_bytes = raw_len_rec;
                    seen_header = true;
                    return Ok(());
                }
                chunk_orig.push(s.to_owned());
                enc.push_json_line(s)?;
                total_events += 1;
                if enc.len() >= chunk_events {
                    let base = total_events - chunk_orig.len();
                    finish_one(std::mem::take(&mut enc), &mut chunk_orig, base)?;
                }
                Ok(())
            })?;
            if !seen_header {
                bail!("empty qlog");
            }
            if !enc.is_empty() {
                let base = total_events - chunk_orig.len();
                finish_one(enc, &mut chunk_orig, base)?;
            }

            let n = total_events.max(1) as f64;
            println!(
                "LOSSLESS VERIFIED: {total_events} events across {chunk_count} chunk(s) (header={header_bytes} B)"
            );
            println!(
                "  raw qlog JSON-SEQ : {:>10} B  ({:>6.1} B/ev)   1.0x",
                raw_len,
                raw_len as f64 / n
            );
            println!(
                "  raw + zstd({zstd_level})     : {:>10} B  ({:>6.1} B/ev)  {:>5.1}x",
                raw_zstd_len,
                raw_zstd_len as f64 / n,
                raw_len as f64 / raw_zstd_len.max(1) as f64
            );
            println!(
                "  hexane only       : {:>10} B  ({:>6.1} B/ev)  {:>5.1}x  (chunks only)",
                chunks_hex_only,
                chunks_hex_only as f64 / n,
                raw_len as f64 / chunks_hex_only.max(1) as f64
            );
            println!(
                "  hexane + zstd({zstd_level})  : {:>10} B  ({:>6.1} B/ev)  {:>5.1}x  (chunks only)",
                chunks_hex_zstd,
                chunks_hex_zstd as f64 / n,
                raw_len as f64 / chunks_hex_zstd.max(1) as f64
            );
            if breakdown {
                let mut cols: Vec<_> = col_totals.into_iter().collect();
                cols.sort_by_key(|a| std::cmp::Reverse(a.1.1));
                println!(
                    "  --- top columns (independent per-column zstd estimate, sorted by zstd bytes) ---"
                );
                for (name, (raw_c, z_c)) in cols.into_iter().take(20) {
                    println!(
                        "    {:<30} raw={:>7} B   zstd={:>6} B  ({:>5.1}%)",
                        name,
                        raw_c,
                        z_c,
                        (z_c as f64 * 100.0) / chunks_hex_zstd.max(1) as f64
                    );
                }
            }
        }
    }
    Ok(())
}
