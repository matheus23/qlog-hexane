use std::{
    fs::File,
    io::{self, BufRead, BufReader, BufWriter, Write},
    path::PathBuf,
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use qlog_hexane::{
    ChunkEncoder, JSON_SEQ_RS, SqliteStore, TraceMeta, decode_chunk_to_json_lines,
    deserialize_chunk, inject_meta_into_header, now_unix_ms, serialize_chunk,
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
    },
    /// Benchmark raw qlog vs raw+zstd vs hexane vs hexane+zstd and verify 100% lossless round-trip
    Bench {
        /// Input .qlog file path
        input: PathBuf,
        #[arg(long, default_value_t = 16384)]
        chunk_events: u32,
        #[arg(long, default_value_t = 9)]
        zstd_level: i32,
        /// Print top per-column byte breakdown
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

fn strip_rs(line: &str) -> &str {
    line.strip_prefix(JSON_SEQ_RS as char).unwrap_or(line).trim()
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

            let reader: Box<dyn BufRead> = if input == "-" {
                Box::new(BufReader::new(io::stdin()))
            } else {
                Box::new(BufReader::new(
                    File::open(&input).with_context(|| format!("open {input}"))?,
                ))
            };

            let mut store = SqliteStore::open(&db)?;
            let mut lines = reader.lines();
            let header_raw = loop {
                match lines.next() {
                    Some(Ok(l)) => {
                        let s = strip_rs(&l);
                        if !s.is_empty() {
                            break s.to_owned();
                        }
                    }
                    Some(Err(e)) => return Err(e.into()),
                    None => bail!("input is empty"),
                }
            };
            let header = if embed_meta {
                inject_meta_into_header(&header_raw, &meta)?
            } else {
                header_raw
            };
            let started = now_unix_ms();
            let trace_id = store.create_trace(&header, &meta, started)?;

            let mut enc = ChunkEncoder::new();
            let mut chunk_seq = 0u32;
            let mut chunk_raw = 0usize;
            let mut total_events = 0u64;
            let mut total_raw = header.len() + 2;
            let mut total_compressed = 0usize;

            for line in lines {
                let line = line?;
                let s = strip_rs(&line);
                if s.is_empty() {
                    continue;
                }
                enc.push_json_line(s)?;
                chunk_raw += line.len() + 1;
                total_raw += line.len() + 1;
                total_events += 1;

                if enc.len() >= chunk_events {
                    let chunk = std::mem::take(&mut enc).finish();
                    total_compressed +=
                        store.append_chunk(trace_id, chunk_seq, &chunk, chunk_raw, zstd_opt)?;
                    chunk_seq += 1;
                    chunk_raw = 0;
                }
            }
            if !enc.is_empty() {
                let chunk = enc.finish();
                total_compressed +=
                    store.append_chunk(trace_id, chunk_seq, &chunk, chunk_raw, zstd_opt)?;
                chunk_seq += 1;
            }
            store.finish_trace(trace_id, now_unix_ms())?;

            let ratio = if total_compressed > 0 {
                total_raw as f64 / total_compressed as f64
            } else {
                0.0
            };
            println!(
                "encoded trace_id={trace_id} events={total_events} chunks={chunk_seq} raw={total_raw}B compressed={total_compressed}B ({ratio:.1}x, {:.2} B/event)",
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
            let store = SqliteStore::open(&db)?;
            let writer: Box<dyn Write> = match output {
                Some(p) => Box::new(BufWriter::new(File::create(&p)?)),
                None => Box::new(BufWriter::new(io::stdout().lock())),
            };
            let n = store.decode_trace_to_writer(trace_id, writer, embed_meta)?;
            eprintln!("decoded trace_id={trace_id} ({n} events)");
        }
        Cmd::List { db, limit } => {
            let store = SqliteStore::open(&db)?;
            let traces = store.list_traces(limit)?;
            println!(
                "{:<5} {:<8} {:<6} {:<16} {:<10} {:<10} {:>8} {:>10} {:>10} {:>7}",
                "ID", "FLAVOR", "ROLE", "HOST", "IROH", "NOQ", "EVENTS", "RAW", "COMP", "RATIO"
            );
            for t in traces {
                let iroh = match (&t.meta.iroh_version, &t.meta.iroh_commit) {
                    (Some(v), Some(c)) => format!("{v}@{}", &c[..c.len().min(7)]),
                    (Some(v), None) => v.clone(),
                    (None, Some(c)) => c[..c.len().min(7)].to_owned(),
                    (None, None) => "-".to_owned(),
                };
                let noq = match (&t.meta.noq_version, &t.meta.noq_commit) {
                    (Some(v), Some(c)) => format!("{v}@{}", &c[..c.len().min(7)]),
                    (Some(v), None) => v.clone(),
                    (None, Some(c)) => c[..c.len().min(7)].to_owned(),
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
        Cmd::Prune { db, max_mb } => {
            let mut store = SqliteStore::open(&db)?;
            let pruned = store.prune_to_max_bytes(max_mb * 1024 * 1024)?;
            println!("pruned {pruned} trace(s) (budget {max_mb} MiB)");
        }
        Cmd::Bench {
            input,
            chunk_events,
            zstd_level,
            breakdown,
        } => {
            let raw_file = std::fs::read(&input).with_context(|| format!("read {}", input.display()))?;
            let raw_zstd = zstd::bulk::compress(&raw_file, zstd_level)?;

            let text = std::str::from_utf8(&raw_file)?;
            let mut lines = text.lines();
            let _header = lines
                .find(|l| !strip_rs(l).is_empty())
                .context("empty qlog")?;

            let mut orig_events: Vec<String> = Vec::new();
            let mut enc = ChunkEncoder::new();
            let mut chunks_hex_only = 0usize;
            let mut chunks_hex_zstd = 0usize;
            let mut decoded_events: Vec<String> = Vec::new();
            let mut chunk_count = 0usize;
            let mut col_totals: std::collections::BTreeMap<&'static str, (usize, usize)> =
                std::collections::BTreeMap::new();

            let mut finish_one = |enc: ChunkEncoder| -> Result<()> {
                let chunk = enc.finish();
                for (name, bytes) in chunk.column_slices() {
                    let z = zstd::bulk::compress(bytes, zstd_level)?.len();
                    let entry = col_totals.entry(name).or_default();
                    entry.0 += bytes.len();
                    entry.1 += z;
                }
                let (_, b_hex) = serialize_chunk(&chunk, None)?;
                let (codec_z, b_zstd) = serialize_chunk(&chunk, Some(zstd_level))?;
                chunks_hex_only += b_hex.len();
                chunks_hex_zstd += b_zstd.len();
                let rt = deserialize_chunk(codec_z, &b_zstd)?;
                decoded_events.extend(decode_chunk_to_json_lines(&rt)?);
                chunk_count += 1;
                Ok(())
            };

            for line in lines {
                let s = strip_rs(line);
                if s.is_empty() {
                    continue;
                }
                orig_events.push(s.to_owned());
                enc.push_json_line(s)?;
                if enc.len() >= chunk_events {
                    finish_one(std::mem::take(&mut enc))?;
                }
            }
            if !enc.is_empty() {
                finish_one(enc)?;
            }

            if orig_events.len() != decoded_events.len() {
                bail!(
                    "event count mismatch: orig={} decoded={}",
                    orig_events.len(),
                    decoded_events.len()
                );
            }
            for (idx, (a, b)) in orig_events.iter().zip(decoded_events.iter()).enumerate() {
                let va: serde_json::Value = serde_json::from_str(a)?;
                let vb: serde_json::Value = serde_json::from_str(b)?;
                if va != vb {
                    bail!("LOSSY MISMATCH at event #{idx}:\n  orig:    {a}\n  decoded: {b}");
                }
            }

            let n = orig_events.len().max(1) as f64;
            let raw_len = raw_file.len();
            println!("LOSSLESS VERIFIED: {} events across {} chunk(s)", orig_events.len(), chunk_count);
            println!(
                "  raw qlog JSON-SEQ : {:>10} B  ({:>6.1} B/ev)   1.0x",
                raw_len,
                raw_len as f64 / n
            );
            println!(
                "  raw + zstd({zstd_level})     : {:>10} B  ({:>6.1} B/ev)  {:>5.1}x",
                raw_zstd.len(),
                raw_zstd.len() as f64 / n,
                raw_len as f64 / raw_zstd.len().max(1) as f64
            );
            println!(
                "  hexane only       : {:>10} B  ({:>6.1} B/ev)  {:>5.1}x",
                chunks_hex_only,
                chunks_hex_only as f64 / n,
                raw_len as f64 / chunks_hex_only.max(1) as f64
            );
            println!(
                "  hexane + zstd({zstd_level})  : {:>10} B  ({:>6.1} B/ev)  {:>5.1}x",
                chunks_hex_zstd,
                chunks_hex_zstd as f64 / n,
                raw_len as f64 / chunks_hex_zstd.max(1) as f64
            );
            if breakdown {
                let mut cols: Vec<_> = col_totals.into_iter().collect();
                cols.sort_by_key(|a| std::cmp::Reverse(a.1.1));
                println!("  --- top columns (sorted by post-zstd bytes) ---");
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
