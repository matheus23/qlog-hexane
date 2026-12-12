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
