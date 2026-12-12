# qlog-hexane

Lossless transcoder from QUIC [qlog JSON-SEQ](https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-main-schema/) (`n0-qlog`) into zstd-compressed [hexane](https://crates.io/crates/hexane) columnar chunks stored in SQLite (WAL mode).

Designed for continuous, low-overhead real-world QUIC capture (e.g. `noq` / `iroh` traffic) where raw qlog JSON-SEQ is too large and hot-path disk I/O or compression would perturb congestion control.

## Why columnar + zstd?

QUIC packet traces are mostly monotonic or run-length-compressible integers: sequential packet numbers (`+1` deltas), monotonic stream offsets, repeated MTU sizes, repeated path IDs, and slowly changing RTT/cwnd metrics.

Encoding hot events into streaming `hexane` delta/RLE columns before zstd-compressing each chunk removes the decimal ASCII entropy that zstd alone cannot eliminate.

Measured on a real 10 MiB QUIC transfer (`noq` / `iroh`, 83,746 events across client + server, 100% lossless round-trip verified):

| Side | Events | Raw qlog JSON-SEQ | Raw + `zstd(6)` | `hexane` only | **`hexane + zstd(6)`** | Ratio |
|---|---:|---:|---:|---:|---:|---:|
| Client | 40,249 | 6.23 MB (154.8 B/ev) | 105.2 KB (2.6 B/ev, 59.2×) | 855.8 KB | **35.3 KB (0.9 B/ev)** | **176.7×** |
| Server | 43,497 | 6.80 MB (156.2 B/ev) | 128.1 KB (2.9 B/ev, 53.0×) | 949.8 KB | **49.8 KB (1.1 B/ev)** | **136.5×** |

Total SQLite WAL file on disk for both traces + metadata + indexes: **132 KB** (~3× smaller than `qlog.zst`, ~155× smaller than raw qlog).

## How it works

- **Streaming columnar encoding (`src/codec.rs`):**
  - Separate sent and received packet tables so packet numbers delta-encode as `+1`.
  - Flat frames table for hot QUIC frames (`Stream`, `Ack`, `PathAck`, `Padding`, `Ping`, `MaxData`, `MaxStreamData`, `Crypto`, `Datagram`, `PathChallenge`, `PathResponse`).
  - `RecoveryMetricsUpdated` (IEEE-754 `f32::to_bits()` delta encoding for RTTs, RLE for `ssthresh` including `u64::MAX`), `TimerUpdated`, and `PacketLost`.
  - Unused optional columns emit zero bytes (`save_to_unless`).
  - **Lossless fallback:** rare events (`ConnectionStarted`, `ParametersSet`, `TupleAssigned`), uncommon optional fields, and unknown future events/frames are stored verbatim in a JSON string column so round-trip decoding never drops data.
- **SQLite WAL store (`src/store.rs`):**
  - Stores trace headers, indexed metadata (`host`, `flavor`, `role`, `cid`, `side`, `iroh_version`, `iroh_commit`, `noq_version`, `noq_commit`, plus arbitrary `extra` key-value pairs), and compressed chunk `BLOB`s.
  - Safe for multiple concurrent processes writing to the same DB (`journal_mode=WAL`, `busy_timeout=5000`).
  - Built-in size-budget pruning (`prune_to_max_bytes`).
- **Non-blocking writer (`src/writer.rs`):**
  - `QlogHexaneWriter` implements `std::io::Write + Send + Sync` as a drop-in writer for `noq_proto::QlogConfig::new`.
  - Copies bytes into small batches and sends via a bounded `sync_channel::try_send` to a background worker thread — zero parsing, compression, or SQLite I/O on the QUIC hot path.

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
