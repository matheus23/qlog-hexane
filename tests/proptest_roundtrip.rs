use std::borrow::Cow;
use std::collections::BTreeMap;

use proptest::prelude::*;
use qlog::events::{
    Event, EventData, RawInfo,
    quic::{
        AckRange, ConnectionStarted, PacketHeader, PacketLost, PacketLostTrigger, PacketReceived,
        PacketSent, PacketType, QlogTimerType, QuicFrame, RecoveryMetricsUpdated, TimerEventType,
        TimerType, TimerUpdated, TupleAssigned,
    },
};
use qlog_hexane::{
    ChunkEncoder, JSON_SEQ_RS, QlogHexaneWriter, SqliteStore, TraceMeta, WriterConfig,
    decode_chunk_to_json_lines, deserialize_chunk, now_unix_ms, serialize_chunk,
};

/// Finite, JSON-roundtrippable f64 timestamps (including sub-microsecond, zero, negative, large).
fn arb_time() -> impl Strategy<Value = f64> {
    prop_oneof![
        // Typical microsecond-precision timestamps
        (0i64..10_000_000_000).prop_map(|us| (us as f64) / 1000.0),
        // Sub-microsecond floats that exercise time_exact_bits fallback
        (-1e6f64..1e9f64).prop_filter("finite", |x| x.is_finite()),
        Just(0.0),
        Just(-0.0),
        Just(0.000123456789),
    ]
}

/// Finite JSON-roundtrippable f32 values.
fn arb_f32() -> impl Strategy<Value = f32> {
    prop_oneof![
        Just(0.0f32),
        Just(25.0f32),
        Just(5000.0f32),
        Just(15000.0f32),
        Just(30000.0f32),
        (0u32..500_000).prop_map(|us| (us as f32) / 1000.0),
        (-1e5f32..1e6f32).prop_filter("finite", |x| x.is_finite()),
    ]
}

/// u64 strategy covering small ints, realistic QUIC values, i64::MAX boundary, and u64::MAX.
fn arb_u64() -> impl Strategy<Value = u64> {
    prop_oneof![
        4 => 0u64..10_000,
        2 => 0u64..1_000_000_000,
        1 => Just(i64::MAX as u64),
        1 => Just((i64::MAX as u64) + 1),
        1 => Just(u64::MAX),
    ]
}

fn arb_lower_hex(byte_len: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(any::<u8>(), byte_len).prop_map(|bytes| {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    })
}

/// Mix of valid lowercase hex, uppercase hex, odd-length hex, and arbitrary strings
/// to hammer both fast binary paths and fallback paths.
fn arb_hex_or_weird() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => arb_lower_hex(8),
        2 => arb_lower_hex(16),
        1 => Just(String::new()),
        1 => Just("ABCDEF01".to_owned()),
        1 => Just("abc".to_owned()),
        1 => Just("not-hex!".to_owned()),
    ]
}

fn arb_packet_type() -> impl Strategy<Value = PacketType> {
    prop_oneof![
        5 => Just(PacketType::OneRtt),
        1 => Just(PacketType::Initial),
        1 => Just(PacketType::Handshake),
        1 => Just(PacketType::ZeroRtt),
        1 => Just(PacketType::Retry),
        1 => Just(PacketType::VersionNegotiation),
        1 => Just(PacketType::StatelessReset),
        1 => Just(PacketType::Unknown),
    ]
}

fn arb_raw_info() -> impl Strategy<Value = Option<RawInfo>> {
    prop_oneof![
        2 => Just(None),
        4 => (prop::option::of(0u64..2000), prop::option::of(0u64..2000)).prop_map(
            |(length, payload_length)| {
                Some(RawInfo {
                    length,
                    payload_length,
                    data: None,
                })
            },
        ),
        1 => (prop::option::of(0u64..2000), arb_lower_hex(4)).prop_map(|(length, hex)| {
            Some(RawInfo {
                length,
                payload_length: None,
                data: Some(Box::new(hex)),
            })
        }),
    ]
}

fn arb_boxed_raw_info() -> impl Strategy<Value = Option<Box<RawInfo>>> {
    arb_raw_info().prop_map(|r| r.map(Box::new))
}

fn arb_ack_range() -> impl Strategy<Value = AckRange> {
    prop_oneof![
        5 => (0u64..100_000, 0u64..50).prop_map(|(start, len)| AckRange::new(start, start + len)),
        1 => (arb_u64(), arb_u64()).prop_map(|(a, b)| AckRange::new(a, b)),
    ]
}

fn arb_frame() -> BoxedStrategy<QuicFrame> {
    prop_oneof![
        5 => (
            0u64..16,
            prop::option::of(arb_u64()),
            prop::option::of(any::<bool>()),
            arb_boxed_raw_info(),
        )
            .prop_map(|(stream_id, offset, fin, raw)| QuicFrame::Stream {
                stream_id,
                offset,
                fin,
                raw,
            }),
        3 => (
            prop::option::of(arb_f32()),
            prop::option::of(prop::collection::vec(arb_ack_range(), 0..4)),
            prop::option::of(arb_u64()),
            prop::option::of(arb_u64()),
            prop::option::of(arb_u64()),
        )
            .prop_map(|(ack_delay, acked_ranges, ect0, ect1, ce)| QuicFrame::Ack {
                ack_delay,
                acked_ranges,
                ect1,
                ect0,
                ce,
                raw: None,
            }),
        4 => (
            0u64..4,
            prop::option::of(arb_f32()),
            prop::option::of(prop::collection::vec(arb_ack_range(), 0..4)),
            prop::option::of(arb_u64()),
            prop::option::of(arb_u64()),
            prop::option::of(arb_u64()),
        )
            .prop_map(
                |(path_id, ack_delay, acked_ranges, ect0, ect1, ce)| QuicFrame::PathAck {
                    path_id,
                    ack_delay,
                    acked_ranges,
                    ect1,
                    ect0,
                    ce,
                    raw: None,
                },
            ),
        2 => arb_boxed_raw_info().prop_map(|raw| QuicFrame::Padding { raw }),
        1 => Just(QuicFrame::Ping { raw: None }),
        1 => Just(QuicFrame::ImmediateAck { raw: None }),
        1 => arb_u64().prop_map(|maximum| QuicFrame::MaxData { maximum, raw: None }),
        1 => (0u64..16, arb_u64()).prop_map(|(stream_id, maximum)| QuicFrame::MaxStreamData {
            stream_id,
            maximum,
            raw: None,
        }),
        1 => (arb_u64(), arb_boxed_raw_info())
            .prop_map(|(offset, raw)| QuicFrame::Crypto { offset, raw }),
        1 => arb_boxed_raw_info().prop_map(|raw| QuicFrame::Datagram { raw }),
        2 => prop_oneof![
            Just(None),
            arb_lower_hex(8).prop_map(|h| Some(format!("PATH_CHALLENGE({h})"))),
            Just(Some("PATH_CHALLENGE(UPPER)".to_owned())),
            Just(Some("weird".to_owned())),
        ]
        .prop_map(|data| QuicFrame::PathChallenge { data, raw: None }),
        2 => prop_oneof![
            Just(None),
            arb_lower_hex(8).prop_map(|h| Some(format!("PATH_RESPONSE({h})"))),
            Just(Some("PATH_RESPONSE(BAD)".to_owned())),
        ]
        .prop_map(|data| QuicFrame::PathResponse { data, raw: None }),
        2 => (
            0u64..20,
            0u64..10,
            prop::option::of(Just(8u8)),
            arb_hex_or_weird(),
            prop::option::of(arb_hex_or_weird()),
        )
            .prop_map(
                |(seq, retire, cid_len, cid, token)| QuicFrame::NewConnectionId {
                    sequence_number: seq,
                    retire_prior_to: retire,
                    connection_id_length: cid_len,
                    connection_id: cid,
                    stateless_reset_token: token,
                    raw: None,
                },
            ),
        2 => (
            0u64..4,
            0u64..20,
            0u64..10,
            prop::option::of(Just(8u8)),
            arb_hex_or_weird(),
            prop::option::of(arb_hex_or_weird()),
        )
            .prop_map(
                |(path_id, seq, retire, cid_len, cid, token)| QuicFrame::PathNewConnectionId {
                    path_id,
                    sequence_number: seq,
                    retire_prior_to: retire,
                    connection_id_length: cid_len,
                    connection_id: cid,
                    stateless_reset_token: token,
                    raw: None,
                },
            ),
        // Rare frame hitting FrameKind::FallbackRaw
        1 => Just(QuicFrame::HandshakeDone { raw: None }),
        1 => (0u64..10).prop_map(|sequence_number| QuicFrame::RetireConnectionId {
            sequence_number,
            raw: None,
        }),
    ]
    .boxed()
}

fn arb_packet_header() -> BoxedStrategy<PacketHeader> {
    (
        arb_packet_type(),
        prop::option::of(arb_u64()),
        prop::option::of(0u64..4),
        prop::option::of(0u16..1500),
        prop::option::of(arb_hex_or_weird()),
        prop::option::of(arb_hex_or_weird()),
        // Occasionally set an uncommon header field to test FallbackRaw
        prop::option::of(any::<bool>()),
    )
        .prop_map(
            |(packet_type, packet_number, path_id, length, scid, dcid, spin_bit)| PacketHeader {
                packet_type,
                packet_number,
                path_id,
                length,
                scid,
                dcid,
                spin_bit,
                ..Default::default()
            },
        )
        .boxed()
}

fn arb_tuple() -> impl Strategy<Value = Option<String>> {
    prop_oneof![
        3 => Just(None),
        3 => (0u64..4).prop_map(|p| Some(format!("p{p}"))),
        1 => Just(Some("p00".to_owned())), // leading-zero trap!
        1 => Just(Some("custom-tuple".to_owned())),
    ]
}

fn arb_timer_type() -> impl Strategy<Value = Option<TimerType>> {
    prop_oneof![
        1 => Just(None),
        2 => Just(Some(TimerType::Qlog(QlogTimerType::Ack))),
        2 => Just(Some(TimerType::Qlog(QlogTimerType::LossTimeout))),
        2 => Just(Some(TimerType::Qlog(QlogTimerType::IdleTimeout))),
        1 => Just(Some(TimerType::Qlog(QlogTimerType::PathValidation))),
        1 => Just(Some(TimerType::Qlog(QlogTimerType::Pto))),
        1 => Just(Some(TimerType::Qlog(QlogTimerType::HandshakeTimeout))),
        1 => Just(Some(TimerType::Qlog(QlogTimerType::Unknown))),
        3 => Just(Some(TimerType::Custom(Cow::Borrowed("keep_alive")))),
        3 => Just(Some(TimerType::Custom(Cow::Borrowed("pacing")))),
        2 => Just(Some(TimerType::Custom(Cow::Borrowed("path_idle")))),
        // Custom name that collides with internal prefix encoding
        1 => Just(Some(TimerType::Custom(Cow::Borrowed("q:ack")))),
    ]
}

fn arb_timer_event_type() -> impl Strategy<Value = TimerEventType> {
    prop_oneof![
        Just(TimerEventType::Set),
        Just(TimerEventType::Expired),
        Just(TimerEventType::Cancelled),
        Just(TimerEventType::Unknown),
    ]
}

fn arb_lost_trigger() -> impl Strategy<Value = Option<PacketLostTrigger>> {
    prop_oneof![
        Just(None),
        Just(Some(PacketLostTrigger::ReorderingThreshold)),
        Just(Some(PacketLostTrigger::TimeThreshold)),
        Just(Some(PacketLostTrigger::PtoExpired)),
        Just(Some(PacketLostTrigger::Unknown)),
    ]
}

fn arb_event() -> BoxedStrategy<Event> {
    let data_strat = prop_oneof![
        4 => (
            arb_packet_header(),
            arb_raw_info(),
            prop::option::of(any::<bool>()),
            prop::option::of(prop::collection::vec(arb_frame(), 0..5)),
        )
            .prop_map(|(header, raw, is_mtu_probe_packet, frames)| {
                EventData::QuicPacketSent(PacketSent {
                    header,
                    raw,
                    is_mtu_probe_packet,
                    frames,
                    ..Default::default()
                })
            })
            .boxed(),
        4 => (
            arb_packet_header(),
            arb_raw_info(),
            prop::option::of(prop::collection::vec(arb_frame(), 0..5)),
        )
            .prop_map(|(header, raw, frames)| {
                EventData::QuicPacketReceived(PacketReceived {
                    header,
                    raw,
                    frames,
                    ..Default::default()
                })
            })
            .boxed(),
        3 => (
            prop::option::of(0u64..4),
            prop::option::of(arb_f32()),
            prop::option::of(arb_f32()),
            prop::option::of(arb_f32()),
            prop::option::of(arb_f32()),
            prop::option::of(0u16..10),
            prop::option::of(arb_u64()),
            prop::option::of(arb_u64()),
            prop::option::of(arb_u64()),
            prop::option::of(arb_u64()),
            prop::option::of(arb_u64()),
        )
            .prop_map(
                |(
                    path_id,
                    min_rtt,
                    smoothed_rtt,
                    latest_rtt,
                    rtt_variance,
                    pto_count,
                    congestion_window,
                    bytes_in_flight,
                    ssthresh,
                    packets_in_flight,
                    pacing_rate,
                )| {
                    EventData::QuicMetricsUpdated(RecoveryMetricsUpdated {
                        ex_data: BTreeMap::new(),
                        path_id,
                        min_rtt,
                        smoothed_rtt,
                        latest_rtt,
                        rtt_variance,
                        pto_count,
                        congestion_window,
                        bytes_in_flight,
                        ssthresh,
                        packets_in_flight,
                        pacing_rate,
                    })
                },
            )
            .boxed(),
        5 => (
            prop::option::of(0u64..4),
            arb_timer_type(),
            arb_timer_event_type(),
            prop::option::of(arb_f32()),
            prop::option::of(0u64..3),
        )
            .prop_map(|(path_id, timer_type, event_type, delta, timer_id)| {
                EventData::QuicTimerUpdated(TimerUpdated {
                    path_id,
                    timer_type,
                    timer_id,
                    packet_number_space: None,
                    event_type,
                    delta,
                })
            })
            .boxed(),
        2 => (
            prop::option::of(arb_packet_header()),
            arb_lost_trigger(),
            prop::option::of(any::<bool>()),
        )
            .prop_map(|(header, trigger, is_mtu_probe_packet)| {
                EventData::QuicPacketLost(PacketLost {
                    header,
                    frames: None,
                    is_mtu_probe_packet,
                    trigger,
                })
            })
            .boxed(),
        // Rare events exercising TAG_FALLBACK_RAW
        1 => (0u64..4)
            .prop_map(|p| {
                EventData::QuicTupleAssigned(TupleAssigned {
                    tuple_id: format!("p{p}"),
                    tuple_local: None,
                    tuple_remote: None,
                })
            })
            .boxed(),
        1 => Just(
            serde_json::from_str::<ConnectionStarted>(
                r#"{"local":{"ip_v4":"127.0.0.1","port_v4":1234},"remote":{"ip_v4":"127.0.0.1","port_v4":5678}}"#,
            )
            .map(EventData::QuicConnectionStarted)
            .unwrap(),
        )
        .boxed(),
    ]
    .boxed();

    (arb_time(), data_strat, arb_tuple(), prop::option::of(Just("grp".to_owned())))
        .prop_map(|(time, data, tuple, group_id)| {
            let mut ev = Event::with_time(time, data);
            ev.tuple = tuple;
            ev.group_id = group_id.map(Box::new);
            ev
        })
        .boxed()
}

fn assert_json_events_equal(orig: &[String], decoded: &[String]) {
    assert_eq!(orig.len(), decoded.len(), "event count mismatch");
    for (idx, (a, b)) in orig.iter().zip(decoded.iter()).enumerate() {
        let va: serde_json::Value = serde_json::from_str(a).unwrap();
        let vb: serde_json::Value = serde_json::from_str(b).unwrap();
        assert_eq!(
            va, vb,
            "lossless mismatch at event #{idx}:\n  orig:    {a}\n  decoded: {b}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn random_events_roundtrip_single_chunk_losslessly(
        events in prop::collection::vec(arb_event(), 0..80),
        use_zstd in any::<bool>(),
    ) {
        let orig: Vec<String> = events
            .iter()
            .map(|e| serde_json::to_string(e).unwrap())
            .collect();

        let mut enc = ChunkEncoder::new();
        for j in &orig {
            enc.push_json_line(j).unwrap();
        }
        let chunk = enc.finish();
        let zstd_lvl = if use_zstd { Some(3) } else { None };
        let (codec, bytes) = serialize_chunk(&chunk, zstd_lvl).unwrap();
        let rt = deserialize_chunk(codec, &bytes).unwrap();
        let decoded = decode_chunk_to_json_lines(&rt).unwrap();

        assert_json_events_equal(&orig, &decoded);
    }

    #[test]
    fn random_events_roundtrip_multi_chunk_sqlite_losslessly(
        events in prop::collection::vec(arb_event(), 1..120),
        chunk_size in 1u32..25,
    ) {
        let orig: Vec<String> = events
            .iter()
            .map(|e| serde_json::to_string(e).unwrap())
            .collect();

        let dir = std::env::temp_dir().join(format!(
            "qlog-hexane-prop-{}-{}",
            std::process::id(),
            orig.len()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("prop.db");

        let header = r#"{"file_schema":"urn:ietf:params:qlog:file:sequential","serialization_format":"JSON-SEQ","trace":{"vantage_point":{"type":"client"}}}"#;
        let mut store = SqliteStore::open(&db_path).unwrap();
        let tid = store
            .create_trace(header, &TraceMeta::default(), now_unix_ms())
            .unwrap();

        let mut enc = ChunkEncoder::new();
        let mut seq = 0u32;
        let mut raw = 0usize;
        for j in &orig {
            enc.push_json_line(j).unwrap();
            raw += j.len() + 2;
            if enc.len() >= chunk_size {
                let chunk = std::mem::take(&mut enc).finish();
                store.append_chunk(tid, seq, &chunk, raw, Some(3)).unwrap();
                seq += 1;
                raw = 0;
            }
        }
        if !enc.is_empty() {
            let chunk = enc.finish();
            store.append_chunk(tid, seq, &chunk, raw, Some(3)).unwrap();
        }
        store.finish_trace(tid, now_unix_ms()).unwrap();

        let mut out = Vec::new();
        let n = store.decode_trace_to_writer(tid, &mut out, false).unwrap();
        assert_eq!(n as usize, orig.len());

        let text = String::from_utf8(out).unwrap();
        let decoded: Vec<String> = text
            .lines()
            .skip(1) // header
            .map(|l| l.strip_prefix(JSON_SEQ_RS as char).unwrap().to_owned())
            .collect();

        let _ = std::fs::remove_dir_all(&dir);
        assert_json_events_equal(&orig, &decoded);
    }

    #[test]
    fn random_events_roundtrip_channel_writer_arbitrary_splits(
        events in prop::collection::vec(arb_event(), 1..80),
        split_sizes in prop::collection::vec(1usize..128, 1..32),
        chunk_events in 1u32..32,
    ) {
        use std::io::Write as _;

        let orig: Vec<String> = events
            .iter()
            .map(|e| serde_json::to_string(e).unwrap())
            .collect();

        let header = r#"{"file_schema":"urn:ietf:params:qlog:file:sequential","serialization_format":"JSON-SEQ","trace":{"vantage_point":{"type":"server"}}}"#;
        let mut wire = Vec::new();
        wire.push(JSON_SEQ_RS);
        wire.extend_from_slice(header.as_bytes());
        wire.push(b'\n');
        for j in &orig {
            wire.push(JSON_SEQ_RS);
            wire.extend_from_slice(j.as_bytes());
            wire.push(b'\n');
        }

        let dir = std::env::temp_dir().join(format!(
            "qlog-hexane-prop-writer-{}-{}",
            std::process::id(),
            wire.len()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("writer.db");

        let mut cfg = WriterConfig::new(&db_path);
        cfg.chunk_events = chunk_events;
        cfg.embed_meta_in_header = false;
        cfg.write_batch_bytes = 1024;
        cfg.zstd_level = Some(3);

        {
            let mut w = QlogHexaneWriter::spawn(cfg);
            let mut pos = 0;
            let mut si = 0;
            while pos < wire.len() {
                let take = split_sizes[si % split_sizes.len()].min(wire.len() - pos);
                w.write_all(&wire[pos..pos + take]).unwrap();
                pos += take;
                si += 1;
            }
            w.flush().unwrap();
            assert_eq!(w.dropped_writes(), 0);
        }

        let store = SqliteStore::open(&db_path).unwrap();
        let traces = store.list_traces(5).unwrap();
        assert_eq!(traces.len(), 1);

        let mut out = Vec::new();
        let n = store
            .decode_trace_to_writer(traces[0].id, &mut out, false)
            .unwrap();
        assert_eq!(n as usize, orig.len());

        let text = String::from_utf8(out).unwrap();
        let decoded: Vec<String> = text
            .lines()
            .skip(1)
            .map(|l| l.strip_prefix(JSON_SEQ_RS as char).unwrap().to_owned())
            .collect();

        let _ = std::fs::remove_dir_all(&dir);
        assert_json_events_equal(&orig, &decoded);
    }
}
