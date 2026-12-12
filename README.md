# qlog-hexane

Lossless transcoder from QUIC [qlog JSON-SEQ](https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-main-schema/) (`n0-qlog`) into zstd-compressed [hexane](https://crates.io/crates/hexane) columnar chunks stored in SQLite (WAL mode).

Designed for continuous, low-overhead real-world QUIC capture (e.g. `noq` / `iroh` traffic) where raw qlog JSON-SEQ is too large and hot-path disk I/O or compression would perturb congestion control.

## Why columnar + zstd?

QUIC packet traces are mostly monotonic or run-length-compressible integers: sequential packet numbers (`+1` deltas), monotonic stream offsets, repeated MTU sizes, repeated path IDs, and slowly changing RTT/cwnd metrics.

Encoding hot events into streaming `hexane` delta/RLE columns before zstd-compressing each chunk removes the decimal ASCII entropy that zstd alone cannot eliminate.

Measured on a real 10 MiB QUIC transfer (`noq` / `iroh`, 84,616 events across client + server, 100% lossless round-trip verified):

| Side | Events | Raw qlog JSON-SEQ | Raw + `zstd(9)` | `hexane` only | **`hexane + zstd(9)`** | Ratio |
|---|---:|---:|---:|---:|---:|---:|
| Client | 40,618 | 6.29 MB (154.9 B/ev) | 92.2 KB (2.3 B/ev, 68.2×) | **76.4 KB (82.3×)** | **21.5 KB (0.5 B/ev)** | **293.2×** |
| Server | 43,998 | 6.88 MB (156.3 B/ev) | 114.3 KB (2.6 B/ev, 60.2×) | **96.7 KB (71.1×)** | **32.5 KB (0.7 B/ev)** | **211.3×** |

Even without zstd, `hexane` alone beats `zstd(9)` on raw qlog JSON-SEQ; with `zstd(9)` on top, both sides combined shrink from **13.2 MB → 54.0 KB** (~**244× overall**, ~**3.8× smaller than `qlog.zst(9)`**).

## How it works

- **Streaming columnar encoding (`src/codec.rs`):**
  - Separate sent and received packet tables with per-`(path_id, pn_space)` `packet_number` deltas (`+1` even on interleaved multipath and handshake/app-data traffic), dictionary-interned `scid`/`dcid`, and elided canonical default `tuple` (`"p{path_id}"`).
  - `TimerUpdated` `(timer_type, event_type, flags)` shapes are dictionary-interned directly into the master `event_tag` stream (turning repeating packet+timer bursts into tight LZ77 matches), while `delta` is XOR-encoded per `timer_type` so constant-period timers (`keep_alive`, `idle_timeout`, `path_idle`, `ack`) collapse to runs of `0`.
  - Flat frames table for hot QUIC frames (`Stream` with direction-aware contiguous offset-gap encoding, `Ack`/`PathAck` including ECN counters, `Padding`, `Ping`, `ImmediateAck`, `MaxData`, `MaxStreamData`, `Crypto`, `Datagram`, plus binary-decoded hex for `PathChallenge`, `PathResponse`, `NewConnectionId`, and `PathNewConnectionId`).
  - `RecoveryMetricsUpdated` (IEEE-754 `f32::to_bits()` delta encoding for RTTs, RLE for `ssthresh` including `u64::MAX`) and `PacketLost`.
  - Unused optional columns emit zero bytes (`save_to_unless`); every serialized chunk is wrapped in a `QHX` + format-version + IEEE CRC32 envelope.
  - **Lossless guarantee:** preserves exact typed `n0-qlog` `Event` equivalence for all recognized events and frames (including bit-exact timestamps, `-0.0`, and extreme values). Unrecognized/future event types or events that fail `n0-qlog` deserialization are stored verbatim in a raw JSON fallback column.
- **SQLite WAL store (`src/store.rs`):**
  - Stores trace headers, structured metadata (`host`, `flavor`, `role`, `cid`, `side`, `iroh_version`, `iroh_commit`, `noq_version`, `noq_commit`, plus arbitrary `extra` key-value pairs; indexes on `started_ms` and `(flavor, iroh_commit)`), and compressed chunk `BLOB`s.
  - Safe for multiple concurrent processes writing to the same DB (`journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`), with transactional `BEGIN IMMEDIATE` pruning and consistent WAL snapshot exports.
  - Built-in compressed-payload size-budget pruning (`prune_to_max_bytes`, tracking stored chunk BLOB bytes; optional `--finalize-abandoned-hours` to reclaim crash-abandoned traces).
- **Non-blocking writer (`src/writer.rs`):**
  - `QlogHexaneWriter` implements `std::io::Write + Send + Sync` as a drop-in writer for `noq_proto::QlogConfig::new`, with an incremental RFC 7464 JSON-SEQ framing parser (`src/framing.rs`) supporting both single-line and pretty-printed multiline records.
  - Copies bytes into small batches and sends via a bounded `sync_channel::try_send` to a background worker thread — zero parsing, compression, or SQLite I/O on the QUIC hot path. Exposes cloneable `WriterStats` and `flush_blocking()`.

## CLI usage

```sh
# Encode a qlog JSON-SEQ file (or '-' for stdin) into SQLite with metadata
qlog-hexane encode trace.qlog --db qlog.db \
  --flavor lab --role fly --host my-laptop \
  --iroh-version 1.6.0 --iroh-commit 1c199e991 \
  --noq-version 1.6.0 --noq-commit 1c199e991 \
  --meta network=wifi

# List stored traces and compression stats
qlog-hexane list --db qlog.db

# Decode a trace back to standard qlog JSON-SEQ (ready for qvis)
qlog-hexane decode 1 --db qlog.db -o trace1.qlog

# Benchmark raw vs raw+zstd vs hexane vs hexane+zstd and verify 100% lossless round-trip
qlog-hexane bench trace.qlog

# Prune oldest finished traces to stay under a disk budget
qlog-hexane prune --db qlog.db --max-mb 500
```

## Library usage (with `noq` / `iroh`)

```rust
use std::{net::SocketAddr, path::PathBuf, time::Instant};
use noq_proto::{ConnectionId, QlogConfig, QlogFactory, Side};
use qlog_hexane::{QlogHexaneWriter, TraceMeta, WriterConfig};

struct HexaneQlogFactory {
    db_path: PathBuf,
}

impl QlogFactory for HexaneQlogFactory {
    fn for_connection(
        &self,
        side: Side,
        _remote: Option<SocketAddr>,
        initial_dst_cid: ConnectionId,
        _now: Instant,
    ) -> Option<QlogConfig> {
        let mut cfg = WriterConfig::new(&self.db_path);
        cfg.meta = TraceMeta {
            cid: Some(initial_dst_cid.to_string()),
            side: Some(format!("{side:?}").to_lowercase()),
            flavor: Some("lab".into()),
            iroh_version: Some("1.6.0".into()),
            ..Default::default()
        };
        let writer = QlogHexaneWriter::spawn(cfg);
        Some(QlogConfig::new(Box::new(writer)))
    }
}
```

## License

Dual-licensed under MIT or Apache-2.0.
