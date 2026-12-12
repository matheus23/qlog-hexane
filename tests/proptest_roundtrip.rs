use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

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
    ChunkCodec, ChunkEncoder, JSON_SEQ_RS, QlogHexaneWriter, SqliteStore, TraceMeta, WriterConfig,
    decode_chunk_to_json_lines, deserialize_chunk, inject_meta_into_header, now_unix_ms,
    serialize_chunk,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> std::path::PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("qlog-hexane-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Finite, JSON-roundtrippable f64 timestamps (including sub-microsecond, zero, negative, large).
fn arb_time() -> impl Strategy<Value = f64> {
    prop_oneof![
        // Typical microsecond-precision timestamps
        4 => (0i64..10_000_000_000).prop_map(|us| (us as f64) / 1000.0),
        // Sub-microsecond floats that exercise time_exact_bits fallback
        2 => (-1e6f64..1e9f64).prop_filter("finite", |x| x.is_finite()),
        1 => Just(0.0),
        1 => Just(-0.0),
        1 => Just(0.000123456789),
        // Extreme timestamps that would overflow i64 deltas if unguarded
        1 => Just(-1e18),
        1 => Just(1e18),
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
        1 => (prop::option::of(arb_u64()), prop::option::of(arb_u64())).prop_map(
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
        1 => Just(Some("p00".to_owned())),   // leading-zero trap
        1 => Just(Some("p+1".to_owned())),   // signed-decimal trap
        1 => Just(Some("p+01".to_owned())),  // signed leading-zero trap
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

    /// 1. Chunk-boundary metamorphic property: encoding the same event stream with
    /// different chunk sizes must decode to the exact same sequence of events.
    #[test]
    fn metamorphic_chunk_size_independence(
        events in prop::collection::vec(arb_event(), 1..80),
        mid_chunk_size in 2u32..17,
    ) {
        let orig: Vec<String> = events
            .iter()
            .map(|e| serde_json::to_string(e).unwrap())
            .collect();

        let run_with_chunk_size = |chunk_sz: u32| -> Vec<String> {
            let mut out = Vec::new();
            let mut enc = ChunkEncoder::new();
            for j in &orig {
                enc.push_json_line(j).unwrap();
                if enc.len() >= chunk_sz {
                    let c = std::mem::take(&mut enc).finish();
                    let (codec, bytes) = serialize_chunk(&c, Some(3)).unwrap();
                    let rt = deserialize_chunk(codec, &bytes).unwrap();
                    out.extend(decode_chunk_to_json_lines(&rt).unwrap());
                }
            }
            if !enc.is_empty() {
                let c = enc.finish();
                let (codec, bytes) = serialize_chunk(&c, Some(3)).unwrap();
                let rt = deserialize_chunk(codec, &bytes).unwrap();
                out.extend(decode_chunk_to_json_lines(&rt).unwrap());
            }
            out
        };

        let dec_1 = run_with_chunk_size(1);
        let dec_mid = run_with_chunk_size(mid_chunk_size);
        let dec_all = run_with_chunk_size(orig.len() as u32);

        assert_json_events_equal(&orig, &dec_1);
        assert_json_events_equal(&dec_1, &dec_mid);
        assert_json_events_equal(&dec_1, &dec_all);
    }

    /// 2. Sparse / all-default column omission (`save_to_unless`) property:
    /// toggle entire optional columns off per run so `bytes.is_empty()` decode paths
    /// are exercised systematically alongside realistic monotonic QUIC traffic.
    #[test]
    fn sparse_all_default_columns_roundtrip(
        n_pkts in 1usize..60,
        use_path_id in any::<bool>(),
        use_raw in any::<bool>(),
        use_ecn in any::<bool>(),
        use_const_timer in any::<bool>(),
        use_default_tuple in any::<bool>(),
        use_fin in any::<bool>(),
        use_zstd in any::<bool>(),
    ) {
        let mut events = Vec::new();
        let pid = if use_path_id { Some(0u64) } else { None };
        let mut offset = 0u64;

        for i in 0..n_pkts as u64 {
            let len = 1150u64;
            let raw = if use_raw {
                Some(RawInfo {
                    length: Some(1200),
                    payload_length: Some(1170),
                    data: None,
                })
            } else {
                None
            };
            let mut sent = Event::with_time(
                (i as f64) * 0.5,
                EventData::QuicPacketSent(PacketSent {
                    header: PacketHeader {
                        packet_type: PacketType::OneRtt,
                        packet_number: Some(i),
                        path_id: pid,
                        length: if use_raw { Some(1200) } else { None },
                        ..Default::default()
                    },
                    raw,
                    frames: Some(vec![QuicFrame::Stream {
                        stream_id: 0,
                        offset: Some(offset),
                        fin: if use_fin && i + 1 == n_pkts as u64 {
                            Some(true)
                        } else {
                            None
                        },
                        raw: if use_raw {
                            Some(Box::new(RawInfo {
                                length: Some(len),
                                payload_length: None,
                                data: None,
                            }))
                        } else {
                            None
                        },
                    }]),
                    ..Default::default()
                }),
            );
            offset += len;
            sent.tuple = if use_default_tuple {
                pid.map(|p| format!("p{p}"))
            } else {
                None
            };
            events.push(sent);

            if use_const_timer {
                events.push(Event::with_time(
                    (i as f64) * 0.5,
                    EventData::QuicTimerUpdated(TimerUpdated {
                        path_id: pid,
                        timer_type: Some(TimerType::Custom(Cow::Borrowed("keep_alive"))),
                        timer_id: None,
                        packet_number_space: None,
                        event_type: TimerEventType::Set,
                        delta: Some(5000.0),
                    }),
                ));
            }

            if i % 3 == 0 {
                let mut recv = Event::with_time(
                    (i as f64) * 0.5 + 0.1,
                    EventData::QuicPacketReceived(PacketReceived {
                        header: PacketHeader {
                            packet_type: PacketType::OneRtt,
                            packet_number: Some(i / 3),
                            path_id: pid,
                            ..Default::default()
                        },
                        frames: Some(vec![QuicFrame::PathAck {
                            path_id: 0,
                            ack_delay: None,
                            acked_ranges: Some(vec![AckRange::new(0, i)]),
                            ect0: if use_ecn { Some(i + 1) } else { None },
                            ect1: if use_ecn { Some(0) } else { None },
                            ce: if use_ecn { Some(0) } else { None },
                            raw: None,
                        }]),
                        ..Default::default()
                    }),
                );
                recv.tuple = if use_default_tuple {
                    pid.map(|p| format!("p{p}"))
                } else {
                    None
                };
                events.push(recv);
            }
        }

        let orig: Vec<String> = events
            .iter()
            .map(|e| serde_json::to_string(e).unwrap())
            .collect();

        let mut enc = ChunkEncoder::new();
        for j in &orig {
            enc.push_json_line(j).unwrap();
        }
        let chunk = enc.finish();
        let (codec, bytes) = serialize_chunk(&chunk, if use_zstd { Some(6) } else { None }).unwrap();
        let rt = deserialize_chunk(codec, &bytes).unwrap();
        let decoded = decode_chunk_to_json_lines(&rt).unwrap();

        assert_json_events_equal(&orig, &decoded);
    }

    /// 3. Arbitrary / unknown / extended JSON-SEQ events (unknown names, extra ex_data,
    /// unicode, nested JSON) must never fail and must round-trip losslessly via fallback.
    #[test]
    fn arbitrary_unknown_and_extended_json_events_roundtrip(
        items in prop::collection::vec(
            (
                arb_time(),
                prop_oneof![
                    Just("custom:my_event".to_owned()),
                    Just("quic:future_event_2030".to_owned()),
                    Just("http3:frame_created".to_owned()),
                    Just("quic:recovery_metrics_updated".to_owned()),
                ],
                "[a-zA-Z0-9_\\- äöüß🚀]{0,24}",
                any::<i64>(),
                any::<bool>(),
            ),
            1..40,
        )
    ) {
        let orig: Vec<String> = items
            .into_iter()
            .map(|(time, name, text, num, flag)| {
                if name == "quic:recovery_metrics_updated" {
                    // Valid known event WITH custom ex_data extension fields
                    serde_json::json!({
                        "time": time,
                        "name": name,
                        "data": {
                            "path_id": 0,
                            "congestion_window": 12000,
                            "bbr3_mode": text,
                            "custom_num": num,
                        },
                        "extra_top": flag,
                    })
                    .to_string()
                } else {
                    serde_json::json!({
                        "time": time,
                        "name": name,
                        "data": {
                            "msg": text,
                            "n": num,
                            "ok": flag,
                            "nested": [1, 2, {"k": text}],
                        }
                    })
                    .to_string()
                }
            })
            .collect();

        let mut enc = ChunkEncoder::new();
        for j in &orig {
            enc.push_json_line(j).unwrap();
        }
        let chunk = enc.finish();
        let (codec, bytes) = serialize_chunk(&chunk, Some(3)).unwrap();
        let rt = deserialize_chunk(codec, &bytes).unwrap();
        let decoded = decode_chunk_to_json_lines(&rt).unwrap();

        assert_json_events_equal(&orig, &decoded);
    }

    /// 4. Corrupt / truncated chunk fuzzing: random bytes and mutated valid chunks
    /// must return `Err` (or valid decoded output if mutation happened to be valid)
    /// and must NEVER panic.
    #[test]
    fn corrupt_or_truncated_chunks_never_panic(
        random_bytes in prop::collection::vec(any::<u8>(), 0..256),
        use_zstd_codec in any::<bool>(),
        events in prop::collection::vec(arb_event(), 1..15),
        flip_pos in any::<usize>(),
        flip_mask in 1u8..=255u8,
        trunc_frac in 0usize..100,
    ) {
        let codec = if use_zstd_codec {
            ChunkCodec::HexaneZstd
        } else {
            ChunkCodec::HexaneOnly
        };

        // 4a. Pure random bytes
        if let Ok(c) = deserialize_chunk(codec, &random_bytes) {
            let _ = decode_chunk_to_json_lines(&c);
        }

        // 4b. Bit-flipped & truncated valid chunk (both uncompressed and zstd)
        let mut enc = ChunkEncoder::new();
        for ev in &events {
            enc.push_event(ev, None).unwrap();
        }
        let chunk = enc.finish();
        for lvl in [None, Some(3)] {
            let (c_codec, valid_bytes) = serialize_chunk(&chunk, lvl).unwrap();
            if !valid_bytes.is_empty() {
                let mut flipped = valid_bytes.clone();
                let idx = flip_pos % flipped.len();
                flipped[idx] ^= flip_mask;
                // Envelope CRC32 / magic / version must reject any single-byte corruption.
                prop_assert!(
                    deserialize_chunk(c_codec, &flipped).is_err(),
                    "corrupted chunk at byte {idx} was silently accepted"
                );

                let cut = (valid_bytes.len() * trunc_frac) / 100;
                if cut < valid_bytes.len() {
                    prop_assert!(
                        deserialize_chunk(c_codec, &valid_bytes[..cut]).is_err(),
                        "truncated chunk ({cut}/{} bytes) was silently accepted",
                        valid_bytes.len()
                    );
                }
            }
        }
    }

    /// 5. Concurrent `QlogHexaneWriter` SQLite WAL stress property:
    /// multiple threads writing concurrently to the same DB must lose zero traces
    /// and decode every trace losslessly.
    #[test]
    fn concurrent_channel_writers_sqlite_wal_lossless(
        per_thread_events in prop::collection::vec(prop::collection::vec(arb_event(), 1..25), 2..=4),
    ) {
        use std::io::Write as _;

        let dir = fresh_temp_dir("prop-conc");
        let db_path = dir.join("concurrent.db");
        let header = r#"{"file_schema":"urn:ietf:params:qlog:file:sequential","serialization_format":"JSON-SEQ","trace":{"vantage_point":{"type":"client"}}}"#;

        let expected: Vec<(String, Vec<String>)> = per_thread_events
            .into_iter()
            .enumerate()
            .map(|(i, evs)| {
                let cid = format!("cid-{i:04}");
                let jsons = evs
                    .iter()
                    .map(|e| serde_json::to_string(e).unwrap())
                    .collect();
                (cid, jsons)
            })
            .collect();

        std::thread::scope(|s| {
            for (cid, jsons) in &expected {
                let db = db_path.clone();
                let cid = cid.clone();
                let jsons = jsons.clone();
                s.spawn(move || {
                    let mut cfg = WriterConfig::new(db);
                    cfg.chunk_events = 5;
                    cfg.embed_meta_in_header = false;
                    cfg.zstd_level = Some(3);
                    cfg.max_db_bytes = None;
                    cfg.meta.cid = Some(cid);
                    let mut w = QlogHexaneWriter::spawn(cfg);
                    w.write_all(&[JSON_SEQ_RS]).unwrap();
                    w.write_all(header.as_bytes()).unwrap();
                    w.write_all(b"\n").unwrap();
                    for j in &jsons {
                        w.write_all(&[JSON_SEQ_RS]).unwrap();
                        w.write_all(j.as_bytes()).unwrap();
                        w.write_all(b"\n").unwrap();
                    }
                    w.flush().unwrap();
                    assert_eq!(w.dropped_writes(), 0);
                });
            }
        });

        let store = SqliteStore::open(&db_path).unwrap();
        let traces = store.list_traces(100).unwrap();
        assert_eq!(traces.len(), expected.len());

        for (cid, orig) in &expected {
            let t = traces
                .iter()
                .find(|t| t.meta.cid.as_deref() == Some(cid.as_str()))
                .expect("missing trace for cid");
            assert_eq!(t.event_count as usize, orig.len());

            let mut out = Vec::new();
            let n = store.decode_trace_to_writer(t.id, &mut out, false).unwrap();
            assert_eq!(n as usize, orig.len());
            let text = String::from_utf8(out).unwrap();
            let decoded: Vec<String> = text
                .lines()
                .skip(1)
                .map(|l| l.strip_prefix(JSON_SEQ_RS as char).unwrap().to_owned())
                .collect();
            assert_json_events_equal(orig, &decoded);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 6. Quota pruning invariants: in-flight traces are never deleted, deleted traces
    /// are strictly the oldest finished ones, zero orphaned chunks remain, and all
    /// surviving traces decode losslessly.
    #[test]
    fn quota_pruning_preserves_inflight_and_deletes_oldest_only(
        specs in prop::collection::vec((1u32..12, any::<bool>(), 1i64..1000), 2..12),
        budget_bytes in 0u64..4000,
    ) {
        let dir = fresh_temp_dir("prop-prune");
        let db_path = dir.join("prune.db");
        let header = r#"{"file_schema":"urn:ietf:params:qlog:file:sequential","serialization_format":"JSON-SEQ","trace":{}}"#;
        let mut store = SqliteStore::open(&db_path).unwrap();

        let mut inserted = Vec::new();
        let mut ts = 1_000_000i64;
        for (i, (n_ev, finished, dt)) in specs.into_iter().enumerate() {
            ts += dt;
            let meta = TraceMeta {
                cid: Some(format!("t{i}")),
                ..Default::default()
            };
            let tid = store.create_trace(header, &meta, ts).unwrap();
            let mut enc = ChunkEncoder::new();
            let mut orig = Vec::new();
            for j in 0..n_ev as u64 {
                let ev = Event::with_time(
                    j as f64,
                    EventData::QuicTimerUpdated(TimerUpdated {
                        path_id: Some(0),
                        timer_type: Some(TimerType::Custom(Cow::Borrowed("pacing"))),
                        timer_id: None,
                        packet_number_space: None,
                        event_type: TimerEventType::Set,
                        delta: Some((i as f32) * 1.3 + (j as f32) * 0.17),
                    }),
                );
                let s = serde_json::to_string(&ev).unwrap();
                enc.push_json_line(&s).unwrap();
                orig.push(s);
            }
            let chunk = enc.finish();
            let comp = store.append_chunk(tid, 0, &chunk, 100 * n_ev as usize, Some(3)).unwrap();
            if finished {
                store.finish_trace(tid, ts + 10).unwrap();
            }
            inserted.push((tid, ts, finished, comp as u64, orig));
        }

        let _pruned = store.prune_to_max_bytes(budget_bytes).unwrap();
        let remaining = store.list_traces(100).unwrap();
        let rem_ids: std::collections::HashSet<i64> = remaining.iter().map(|t| t.id).collect();

        // Invariant 1: no in-flight trace was deleted.
        for (tid, _, finished, _, _) in &inserted {
            if !finished {
                assert!(rem_ids.contains(tid), "in-flight trace {tid} was pruned!");
            }
        }

        // Invariant 2: every deleted finished trace is strictly older than every surviving finished trace.
        let max_deleted_ts = inserted
            .iter()
            .filter(|(tid, _, finished, _, _)| *finished && !rem_ids.contains(tid))
            .map(|(_, ts, _, _, _)| *ts)
            .max();
        let min_kept_finished_ts = inserted
            .iter()
            .filter(|(tid, _, finished, _, _)| *finished && rem_ids.contains(tid))
            .map(|(_, ts, _, _, _)| *ts)
            .min();
        if let (Some(del_ts), Some(kept_ts)) = (max_deleted_ts, min_kept_finished_ts) {
            assert!(del_ts <= kept_ts, "pruned newer trace ({del_ts}) before older ({kept_ts})");
        }

        // Invariant 3: if any finished traces survive, total compressed_bytes <= budget_bytes
        // (or no finished traces could be deleted).
        let surviving_finished: usize = remaining.iter().filter(|t| t.ended_ms.is_some()).count();
        let total_comp: u64 = remaining.iter().map(|t| t.compressed_bytes as u64).sum();
        if surviving_finished > 0 {
            assert!(
                total_comp <= budget_bytes,
                "finished traces still exceed budget: total={total_comp} budget={budget_bytes}"
            );
        }

        // Invariant 4: surviving traces all decode losslessly.
        for (tid, _, _, _, orig) in &inserted {
            if rem_ids.contains(tid) {
                let mut out = Vec::new();
                store.decode_trace_to_writer(*tid, &mut out, false).unwrap();
                let text = String::from_utf8(out).unwrap();
                let decoded: Vec<String> = text
                    .lines()
                    .skip(1)
                    .map(|l| l.strip_prefix(JSON_SEQ_RS as char).unwrap().to_owned())
                    .collect();
                assert_json_events_equal(orig, &decoded);
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 7. `TraceMeta` & header-injection round-trip with special characters and
    /// pre-existing `custom_fields`.
    #[test]
    fn trace_meta_and_header_injection_roundtrip(
        host in prop::option::of("[a-zA-Z0-9_.\"\\\\ \n🚀]{0,24}"),
        flavor in prop::option::of("[a-z0-9\\-]{1,12}"),
        role in prop::option::of("[a-z0-9\\-]{1,12}"),
        iroh_ver in prop::option::of("[0-9.a-z\\-]{1,16}"),
        iroh_rev in prop::option::of("[0-9a-f]{7,40}"),
        noq_ver in prop::option::of("[0-9.a-z\\-]{1,16}"),
        noq_rev in prop::option::of("[0-9a-f]{7,40}"),
        extra in prop::collection::btree_map("[a-z_]{1,10}", "[^\x00]{0,24}", 0..5),
        existing_val in "[a-zA-Z0-9_ ]{1,16}",
    ) {
        let meta = TraceMeta {
            cid: Some("abc123".into()),
            side: Some("client".into()),
            host,
            flavor,
            role,
            iroh_version: iroh_ver,
            iroh_commit: iroh_rev,
            noq_version: noq_ver,
            noq_commit: noq_rev,
            extra,
        };

        let base_header = serde_json::json!({
            "file_schema": "urn:ietf:params:qlog:file:sequential",
            "serialization_format": "JSON-SEQ",
            "trace": {
                "vantage_point": {"type": "client"},
                "custom_fields": {
                    "keep_me": existing_val,
                }
            }
        })
        .to_string();

        let injected = inject_meta_into_header(&base_header, &meta).unwrap();
        let val: serde_json::Value = serde_json::from_str(&injected).unwrap();
        assert_eq!(val["trace"]["custom_fields"]["keep_me"], existing_val);
        let parsed_meta: TraceMeta =
            serde_json::from_value(val["trace"]["custom_fields"]["qlog_hexane_meta"].clone())
                .unwrap();
        assert_eq!(parsed_meta, meta);

        let dir = fresh_temp_dir("prop-meta");
        let db_path = dir.join("meta.db");
        let store = SqliteStore::open(&db_path).unwrap();
        let tid = store.create_trace(&base_header, &meta, now_unix_ms()).unwrap();
        let listed = store.list_traces(5).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].meta, meta);

        let mut out = Vec::new();
        store.decode_trace_to_writer(tid, &mut out, true).unwrap();
        let text = String::from_utf8(out).unwrap();
        let hdr_line = text
            .lines()
            .next()
            .unwrap()
            .strip_prefix(JSON_SEQ_RS as char)
            .unwrap();
        let dec_val: serde_json::Value = serde_json::from_str(hdr_line).unwrap();
        assert_eq!(dec_val["trace"]["custom_fields"]["keep_me"], existing_val);
        let dec_meta: TraceMeta =
            serde_json::from_value(dec_val["trace"]["custom_fields"]["qlog_hexane_meta"].clone())
                .unwrap();
        assert_eq!(dec_meta, meta);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 8. Backpressure recovery (`channel_capacity = 1`): forcing `try_send` drops
    /// must never block or panic, and every event that DOES land in SQLite must still
    /// be a valid, uncorrupted event from the input stream.
    #[test]
    fn backpressure_drops_recover_cleanly_without_corrupting_events(
        events in prop::collection::vec(arb_event(), 20..120),
    ) {
        use std::io::Write as _;

        let orig: Vec<String> = events
            .iter()
            .map(|e| serde_json::to_string(e).unwrap())
            .collect();
        let orig_set: Vec<serde_json::Value> = orig
            .iter()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();

        let header = r#"{"file_schema":"urn:ietf:params:qlog:file:sequential","serialization_format":"JSON-SEQ","trace":{"vantage_point":{"type":"client"}}}"#;
        let dir = fresh_temp_dir("prop-bp");
        let db_path = dir.join("bp.db");

        let mut cfg = WriterConfig::new(&db_path);
        cfg.channel_capacity = 1;
        cfg.write_batch_bytes = 1024;
        cfg.chunk_events = 8;
        cfg.embed_meta_in_header = false;
        cfg.zstd_level = Some(3);

        {
            let mut w = QlogHexaneWriter::spawn(cfg);
            w.write_all(&[JSON_SEQ_RS]).unwrap();
            w.write_all(header.as_bytes()).unwrap();
            w.write_all(b"\n").unwrap();
            w.flush().unwrap();
            for j in &orig {
                w.write_all(&[JSON_SEQ_RS]).unwrap();
                w.write_all(j.as_bytes()).unwrap();
                w.write_all(b"\n").unwrap();
            }
            w.flush().unwrap();
        }

        let store = SqliteStore::open(&db_path).unwrap();
        let traces = store.list_traces(10).unwrap();
        if let Some(t) = traces.first() {
            let mut out = Vec::new();
            store.decode_trace_to_writer(t.id, &mut out, false).unwrap();
            let text = String::from_utf8(out).unwrap();
            for line in text.lines().skip(1) {
                let s = line.strip_prefix(JSON_SEQ_RS as char).unwrap();
                let v: serde_json::Value = serde_json::from_str(s).unwrap();
                assert!(
                    orig_set.contains(&v),
                    "decoded corrupted/glued event under backpressure: {s}"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
