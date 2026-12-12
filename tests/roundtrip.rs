use std::io::Write;

use qlog::events::{
    Event, EventData, RawInfo,
    quic::{
        AckRange, PacketHeader, PacketLost, PacketLostTrigger, PacketReceived, PacketSent,
        PacketType, QlogTimerType, QuicFrame, RecoveryMetricsUpdated, TimerEventType, TimerType,
        TimerUpdated,
    },
};
use qlog_hexane::{
    ChunkEncoder, JSON_SEQ_RS, QlogHexaneWriter, SqliteStore, TraceMeta, WriterConfig,
    decode_chunk_to_json_lines, deserialize_chunk, serialize_chunk,
};

fn sample_events() -> Vec<Event> {
    let mut out = Vec::new();

    // Rare fallback event (ConnectionStarted)
    out.push(
        serde_json::from_str(
            r#"{"time":0.123,"name":"quic:connection_started","data":{"local":{"ip_v4":"127.0.0.1","port_v4":1234},"remote":{"ip_v4":"127.0.0.1","port_v4":5678}}}"#,
        )
        .unwrap(),
    );

    // Sequential 1RTT sent & received packets with Stream, Ack, PathAck, Padding, MaxData
    for i in 0..200u64 {
        let mut sent = Event::with_time(
            10.0 + (i as f64) * 0.25,
            EventData::QuicPacketSent(PacketSent {
                header: PacketHeader {
                    packet_type: PacketType::OneRtt,
                    packet_number: Some(i),
                    path_id: Some(0),
                    length: Some(1200),
                    ..Default::default()
                },
                raw: Some(RawInfo {
                    length: Some(1200),
                    payload_length: Some(1170),
                    data: None,
                }),
                frames: Some(vec![
                    QuicFrame::Stream {
                        stream_id: 0,
                        offset: Some(i * 1150),
                        fin: if i == 199 { Some(true) } else { None },
                        raw: Some(Box::new(RawInfo {
                            length: Some(1150),
                            payload_length: Some(1150),
                            data: None,
                        })),
                    },
                    QuicFrame::Padding {
                        raw: Some(Box::new(RawInfo {
                            length: Some(20),
                            payload_length: None,
                            data: None,
                        })),
                    },
                ]),
                ..Default::default()
            }),
        );
        sent.tuple = Some("0".into());
        out.push(sent);

        if i % 2 == 1 {
            let mut recv = Event::with_time(
                10.1 + (i as f64) * 0.25,
                EventData::QuicPacketReceived(PacketReceived {
                    header: PacketHeader {
                        packet_type: PacketType::OneRtt,
                        packet_number: Some(i / 2),
                        path_id: Some(0),
                        ..Default::default()
                    },
                    frames: Some(vec![QuicFrame::PathAck {
                        path_id: 0,
                        ack_delay: Some(1.25),
                        acked_ranges: Some(vec![AckRange::new(i.saturating_sub(1), i)]),
                        ect1: None,
                        ect0: None,
                        ce: None,
                        raw: None,
                    }]),
                    ..Default::default()
                }),
            );
            recv.tuple = Some("0".into());
            out.push(recv);

            out.push(Event::with_time(
                10.12 + (i as f64) * 0.25,
                EventData::QuicMetricsUpdated(RecoveryMetricsUpdated {
                    path_id: Some(0),
                    min_rtt: Some(12.345),
                    smoothed_rtt: Some(14.5 + (i as f32) * 0.01),
                    latest_rtt: Some(13.9),
                    rtt_variance: Some(1.1),
                    pto_count: Some(0),
                    congestion_window: Some(65536 + i * 1200),
                    bytes_in_flight: Some(24000),
                    ssthresh: Some(u64::MAX),
                    packets_in_flight: Some(20),
                    pacing_rate: Some(100_000_000),
                    ..Default::default()
                }),
            ));
        }
    }

    // Timer + PacketLost events
    out.push(Event::with_time(
        61.5,
        EventData::QuicTimerUpdated(TimerUpdated {
            path_id: Some(0),
            timer_type: Some(TimerType::Qlog(QlogTimerType::LossTimeout)),
            timer_id: None,
            packet_number_space: None,
            event_type: TimerEventType::Set,
            delta: Some(33.5),
        }),
    ));
    out.push(Event::with_time(
        61.6,
        EventData::QuicTimerUpdated(TimerUpdated {
            path_id: Some(0),
            timer_type: Some(TimerType::custom("pacing")),
            timer_id: None,
            packet_number_space: None,
            event_type: TimerEventType::Expired,
            delta: None,
        }),
    ));
    out.push(Event::with_time(
        62.0,
        EventData::QuicPacketLost(PacketLost {
            header: Some(PacketHeader {
                packet_type: PacketType::OneRtt,
                packet_number: Some(42),
                length: Some(1200),
                ..Default::default()
            }),
            trigger: Some(PacketLostTrigger::ReorderingThreshold),
            ..Default::default()
        }),
    ));

    out
}

#[test]
fn chunk_roundtrip_is_lossless() {
    let events = sample_events();
    let orig_jsons: Vec<String> = events
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect();

    let mut enc = ChunkEncoder::new();
    for j in &orig_jsons {
        enc.push_json_line(j).unwrap();
    }
    let chunk = enc.finish();

    let (codec, bytes) = serialize_chunk(&chunk, Some(6)).unwrap();
    let decoded_chunk = deserialize_chunk(codec, &bytes).unwrap();
    let decoded_jsons = decode_chunk_to_json_lines(&decoded_chunk).unwrap();

    assert_eq!(orig_jsons.len(), decoded_jsons.len());
    for (i, (a, b)) in orig_jsons.iter().zip(decoded_jsons.iter()).enumerate() {
        let va: serde_json::Value = serde_json::from_str(a).unwrap();
        let vb: serde_json::Value = serde_json::from_str(b).unwrap();
        assert_eq!(va, vb, "mismatch at event #{i}:\norig={a}\ndec={b}");
    }
}

#[test]
fn writer_sqlite_and_metadata_roundtrip() {
    let dir = std::env::temp_dir().join(format!("qlog-hexane-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("qlog.db");

    let header = r#"{"file_schema":"urn:ietf:params:qlog:file:sequential","serialization_format":"application/qlog+json-seq","trace":{"vantage_point":{"type":"client"}}}"#;
    let events = sample_events();
    let orig_jsons: Vec<String> = events
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect();

    let mut cfg = WriterConfig::new(&db_path);
    cfg.chunk_events = 64; // force multiple chunks
    cfg.embed_meta_in_header = true;
    cfg.meta = TraceMeta {
        cid: Some("deadbeef".into()),
        side: Some("client".into()),
        host: Some("philipps-desktop".into()),
        flavor: Some("lab".into()),
        role: Some("fly".into()),
        iroh_version: Some("1.6.0".into()),
        iroh_commit: Some("1c199e9914f6185d".into()),
        noq_version: Some("1.6.0".into()),
        noq_commit: Some("1c199e9914f6185d".into()),
        extra: [("experiment".into(), "multipath+bbr3+ech".into())].into(),
    };

    {
        let mut writer = QlogHexaneWriter::spawn(cfg);
        writer.write_all(&[JSON_SEQ_RS]).unwrap();
        writer.write_all(header.as_bytes()).unwrap();
        writer.write_all(b"\n").unwrap();
        for j in &orig_jsons {
            writer.write_all(&[JSON_SEQ_RS]).unwrap();
            writer.write_all(j.as_bytes()).unwrap();
            writer.write_all(b"\n").unwrap();
        }
        writer.flush().unwrap();
        assert_eq!(writer.dropped_writes(), 0);
    }

    let store = SqliteStore::open(&db_path).unwrap();
    let traces = store.list_traces(10).unwrap();
    assert_eq!(traces.len(), 1);
    let t = &traces[0];
    assert_eq!(t.event_count as usize, orig_jsons.len());
    assert!(t.chunk_count >= 5);
    assert_eq!(t.meta.flavor.as_deref(), Some("lab"));
    assert_eq!(t.meta.iroh_commit.as_deref(), Some("1c199e9914f6185d"));
    assert_eq!(
        t.meta.extra.get("experiment").map(String::as_str),
        Some("multipath+bbr3+ech")
    );

    let mut decoded_buf = Vec::new();
    let n = store
        .decode_trace_to_writer(t.id, &mut decoded_buf, false)
        .unwrap();
    assert_eq!(n as usize, orig_jsons.len());

    let decoded_str = String::from_utf8(decoded_buf).unwrap();
    let mut lines = decoded_str.lines();
    let hdr_line = lines
        .next()
        .unwrap()
        .strip_prefix(JSON_SEQ_RS as char)
        .unwrap();
    let hdr_val: serde_json::Value = serde_json::from_str(hdr_line).unwrap();
    assert_eq!(
        hdr_val["trace"]["custom_fields"]["qlog_hexane_meta"]["iroh_commit"],
        "1c199e9914f6185d"
    );

    let decoded_events: Vec<&str> = lines
        .map(|l| l.strip_prefix(JSON_SEQ_RS as char).unwrap())
        .collect();
    assert_eq!(decoded_events.len(), orig_jsons.len());
    for (i, (a, b)) in orig_jsons.iter().zip(decoded_events.iter()).enumerate() {
        let va: serde_json::Value = serde_json::from_str(a).unwrap();
        let vb: serde_json::Value = serde_json::from_str(b).unwrap();
        assert_eq!(va, vb, "db roundtrip mismatch at event #{i}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn extreme_timestamps_signed_zero_u64_max_and_noncanonical_tuples() {
    let mut events = Vec::new();

    // Signed zero timestamp + noncanonical tuple "p+1" + stream frame with raw.length = u64::MAX
    let mut e1 = Event::with_time(
        -0.0,
        EventData::QuicPacketSent(PacketSent {
            header: PacketHeader {
                packet_type: PacketType::OneRtt,
                packet_number: Some(0),
                path_id: Some(1),
                ..Default::default()
            },
            frames: Some(vec![QuicFrame::Stream {
                stream_id: 4,
                offset: Some(0),
                fin: None,
                raw: Some(Box::new(RawInfo {
                    length: Some(u64::MAX),
                    payload_length: None,
                    data: None,
                })),
            }]),
            ..Default::default()
        }),
    );
    e1.tuple = Some("p+1".into());
    events.push(e1);

    // Consecutive extreme timestamps (-1e18 -> +1e18) that previously panicked in hexane DeltaEncoder,
    // plus second Stream frame on same stream_id after raw.length = u64::MAX.
    let mut e2 = Event::with_time(
        -1e18,
        EventData::QuicPacketSent(PacketSent {
            header: PacketHeader {
                packet_type: PacketType::Initial,
                packet_number: Some(0),
                path_id: Some(1),
                ..Default::default()
            },
            frames: Some(vec![QuicFrame::Stream {
                stream_id: 4,
                offset: Some(0),
                fin: Some(true),
                raw: None,
            }]),
            ..Default::default()
        }),
    );
    e2.tuple = Some("p+01".into());
    events.push(e2);

    // Same stream_id on recv direction + extreme positive timestamp +1e18
    let mut e3 = Event::with_time(
        1e18,
        EventData::QuicPacketReceived(PacketReceived {
            header: PacketHeader {
                packet_type: PacketType::Handshake,
                packet_number: Some(0),
                path_id: Some(0),
                ..Default::default()
            },
            frames: Some(vec![QuicFrame::Stream {
                stream_id: 4,
                offset: Some(0),
                fin: None,
                raw: Some(Box::new(RawInfo {
                    length: Some(500),
                    payload_length: Some(500),
                    data: None,
                })),
            }]),
            ..Default::default()
        }),
    );
    e3.tuple = Some("p00".into());
    events.push(e3);

    let orig_jsons: Vec<String> = events
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect();

    let mut enc = ChunkEncoder::new();
    for j in &orig_jsons {
        enc.push_json_line(j).unwrap();
    }
    let chunk = enc.finish();
    let (codec, bytes) = serialize_chunk(&chunk, Some(6)).unwrap();
    let rt = deserialize_chunk(codec, &bytes).unwrap();
    let decoded = decode_chunk_to_json_lines(&rt).unwrap();

    assert_eq!(orig_jsons.len(), decoded.len());
    // Verify -0.0 sign bit survived (not normalized to +0.0)
    let ev0: Event = serde_json::from_str(&decoded[0]).unwrap();
    assert!(ev0.time.is_sign_negative(), "expected -0.0, got {}", ev0.time);
    assert_eq!(ev0.tuple.as_deref(), Some("p+1"));

    for (i, (a, b)) in orig_jsons.iter().zip(decoded.iter()).enumerate() {
        let va: serde_json::Value = serde_json::from_str(a).unwrap();
        let vb: serde_json::Value = serde_json::from_str(b).unwrap();
        assert_eq!(va, vb, "mismatch at event #{i}:\norig={a}\ndec={b}");
    }
}

#[test]
fn multiline_pretty_printed_json_seq_and_rs_resync() {
    let pretty_header = "{\n  \"file_schema\": \"urn:ietf:params:qlog:file:sequential\",\n  \"serialization_format\": \"application/qlog+json-seq\",\n  \"trace\": {}\n}";
    let ev1 = Event::with_time(
        1.5,
        EventData::QuicPacketSent(PacketSent {
            header: PacketHeader {
                packet_type: PacketType::OneRtt,
                packet_number: Some(7),
                ..Default::default()
            },
            ..Default::default()
        }),
    );
    let pretty_ev1 = serde_json::to_string_pretty(&ev1).unwrap();

    let mut stream = Vec::new();
    stream.push(JSON_SEQ_RS);
    stream.extend_from_slice(pretty_header.as_bytes());
    stream.push(b'\n');
    stream.push(JSON_SEQ_RS);
    stream.extend_from_slice(pretty_ev1.as_bytes());
    stream.push(b'\n');

    let dir = std::env::temp_dir().join(format!(
        "qlog-hexane-multiline-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("multiline.db");

    {
        let mut cfg = WriterConfig::new(&db_path);
        cfg.embed_meta_in_header = false;
        cfg.write_batch_bytes = 1024;
        let mut w = QlogHexaneWriter::spawn(cfg);
        // Feed 7 bytes at a time to split across multiline JSON boundaries
        for piece in stream.chunks(7) {
            w.write_all(piece).unwrap();
        }
        w.flush_blocking().unwrap();
    }

    let store = SqliteStore::open_readonly(&db_path).unwrap();
    let traces = store.list_traces(10).unwrap();
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].event_count, 1);

    // Also test JsonSeqParser RS resync: a complete record starting with RS right after a drop is NOT lost.
    let mut parser = qlog_hexane::JsonSeqParser::default();
    let mut records = Vec::new();
    parser.push_bytes(&[JSON_SEQ_RS, b'{', b'"', b'a'], |r, _| {
        records.push(r.to_vec())
    });
    parser.resync_after_drop();
    parser.push_bytes(b"\x1e{\"ok\":1}\n", |r, _| records.push(r.to_vec()));
    assert_eq!(records.len(), 1);
    assert_eq!(records[0], br#"{"ok":1}"#);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn flush_blocking_persists_before_drop_and_stats_track_events() {
    let dir = std::env::temp_dir().join(format!("qlog-hexane-flush-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("flush.db");

    let header = r#"{"file_schema":"urn:ietf:params:qlog:file:sequential","trace":{}}"#;
    let ev = Event::with_time(
        2.5,
        EventData::QuicPacketSent(PacketSent {
            header: PacketHeader {
                packet_type: PacketType::OneRtt,
                packet_number: Some(1),
                ..Default::default()
            },
            ..Default::default()
        }),
    );
    let ev_json = serde_json::to_string(&ev).unwrap();

    let mut cfg = WriterConfig::new(&db_path);
    cfg.chunk_events = 10_000; // would NOT auto-flush by count
    cfg.flush_interval = std::time::Duration::from_secs(3600); // would NOT auto-flush by timer
    cfg.embed_meta_in_header = false;
    let mut writer = QlogHexaneWriter::spawn(cfg);
    let stats = writer.stats();

    writer.write_all(&[JSON_SEQ_RS]).unwrap();
    writer.write_all(header.as_bytes()).unwrap();
    writer.write_all(b"\n").unwrap();
    writer.write_all(&[JSON_SEQ_RS]).unwrap();
    writer.write_all(ev_json.as_bytes()).unwrap();
    writer.write_all(b"\n").unwrap();

    // Must become visible in SQLite BEFORE writer is dropped!
    writer.flush_blocking().unwrap();
    assert_eq!(stats.chunks_written(), 1);
    assert_eq!(stats.events_written(), 1);
    assert_eq!(stats.storage_errors(), 0);

    let ro = SqliteStore::open_readonly(&db_path).unwrap();
    let traces = ro.list_traces(10).unwrap();
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].event_count, 1);
    assert!(traces[0].ended_ms.is_none(), "trace still in-flight before drop");

    drop(writer);
    let traces_after = ro.list_traces(10).unwrap();
    assert!(traces_after[0].ended_ms.is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_pruning_immediate_txn_does_not_overdelete() {
    use std::sync::{Arc, Barrier};

    let dir = std::env::temp_dir().join(format!("qlog-hexane-cprune-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("cprune.db");

    let header = r#"{"file_schema":"urn:ietf:params:qlog:file:sequential","trace":{}}"#;
    let mut store = SqliteStore::open(&db_path).unwrap();
    let mut per_trace_bytes = Vec::new();
    for i in 0..6i64 {
        let tid = store
            .create_trace(header, &TraceMeta::default(), 1_000_000 + i * 100)
            .unwrap();
        let mut enc = ChunkEncoder::new();
        for j in 0..20u64 {
            let ev = Event::with_time(
                j as f64,
                EventData::QuicPacketSent(PacketSent {
                    header: PacketHeader {
                        packet_type: PacketType::OneRtt,
                        packet_number: Some(j + (i as u64) * 100),
                        ..Default::default()
                    },
                    ..Default::default()
                }),
            );
            enc.push_event(&ev, None).unwrap();
        }
        let chunk = enc.finish();
        let sz = store.append_chunk(tid, 0, &chunk, 1000, None).unwrap();
        store.finish_trace(tid, 1_000_050 + i * 100).unwrap();
        per_trace_bytes.push(sz as u64);
    }

    // Budget fits exactly the newest 4 traces (so only 2 oldest should be deleted total).
    let budget: u64 = per_trace_bytes[2..].iter().sum();

    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let p = db_path.clone();
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let mut s = SqliteStore::open(&p).unwrap();
            b.wait();
            s.prune_to_max_bytes(budget).unwrap()
        }));
    }
    let total_deleted: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(total_deleted, 2, "concurrent pruners must not double-delete");

    let remaining = store.list_traces(20).unwrap();
    assert_eq!(remaining.len(), 4);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_decode_safety_readonly_open_and_header_validation() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_qlog-hexane");
    let dir = std::env::temp_dir().join(format!("qlog-hexane-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. `list` on nonexistent DB must fail and NOT create the file.
    let missing_db = dir.join("does-not-exist.db");
    let out = Command::new(bin)
        .args(["list", "--db", missing_db.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!missing_db.exists(), "list must not create missing DB");

    // 2. `encode` rejects non-JSON garbage header.
    let garbage_file = dir.join("garbage.qlog");
    std::fs::write(&garbage_file, "garbage\n").unwrap();
    let db_path = dir.join("capture.db");
    let out = Command::new(bin)
        .args([
            "encode",
            garbage_file.to_str().unwrap(),
            "--db",
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "garbage input must fail encode");

    // 3. Encode a valid trace.
    let valid_file = dir.join("valid.qlog");
    let header = r#"{"file_schema":"urn:ietf:params:qlog:file:sequential","trace":{}}"#;
    let ev = r#"{"time":1.0,"name":"quic:packet_sent","data":{"header":{"packet_type":"1RTT","packet_number":0}}}"#;
    std::fs::write(&valid_file, format!("\x1e{header}\n\x1e{ev}\n")).unwrap();
    let out = Command::new(bin)
        .args([
            "encode",
            valid_file.to_str().unwrap(),
            "--db",
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "valid encode failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let db_bytes_before = std::fs::read(&db_path).unwrap();

    // 4. `decode 1 --db capture.db -o capture.db` must REFUSE and leave DB intact.
    let out = Command::new(bin)
        .args([
            "decode",
            "1",
            "--db",
            db_path.to_str().unwrap(),
            "-o",
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "decode -o <db> must fail");
    assert_eq!(
        std::fs::read(&db_path).unwrap(),
        db_bytes_before,
        "DB must be untouched after refused decode"
    );

    // 5. `decode 9999 --db capture.db -o existing.qlog` must fail and preserve existing file.
    let existing = dir.join("existing.qlog");
    std::fs::write(&existing, b"precious-data").unwrap();
    let out = Command::new(bin)
        .args([
            "decode",
            "9999",
            "--db",
            db_path.to_str().unwrap(),
            "-o",
            existing.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(
        std::fs::read(&existing).unwrap(),
        b"precious-data",
        "existing output must be preserved on missing trace"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
