//! Lossless qlog JSON-SEQ <-> hexane columnar chunk encoder/decoder (v2).
//!
//! Key compression techniques:
//! - High-frequency `noq-proto` events (`PacketSent`, `PacketReceived`, `MetricsUpdated`,
//!   `TimerUpdated`, `PacketLost`) and hot frames (`Stream`, `Ack`, `PathAck` with ECN,
//!   `Padding`, `Ping`, `ImmediateAck`, `MaxData`, `MaxStreamData`, `Crypto`, `Datagram`,
//!   `PathChallenge`, `PathResponse`) are stored in streaming `hexane` delta/RLE columns.
//! - `TimerUpdated` `(timer_type_id, event_type, has_path_id)` tuples are interned into
//!   a per-chunk dictionary and folded directly into the master `event_tag` stream, so
//!   repeating packet+timer bursts collapse into tiny LZ77 matches under zstd.
//! - `TimerUpdated.delta` uses per-`timer_type` XOR-with-previous so constant-period
//!   timers (`keep_alive`, `idle_timeout`, `path_idle`, `ack`, etc.) become long runs of 0.
//! - `PacketSent`/`PacketReceived` elide `tuple` whenever it matches `"p{path_id}"`,
//!   dictionary-intern `scid`/`dcid`, and delta-encode `packet_number` per `path_id`
//!   so interleaved multipath packets still produce `+1` deltas.
//! - `Stream.offset` encodes the signed gap from `expected_next_offset[stream_id]`,
//!   collapsing contiguous stream transfers to runs of `0` even when packet sizes vary.
//! - Rare events/frames and uncommon optional fields fall back verbatim to JSON string
//!   columns, guaranteeing 100% lossless round-trip for every valid qlog event.

use std::{borrow::Cow, collections::HashMap};

use anyhow::{Context, Result, bail};
use hexane::{ColumnEncoding, ColumnValueRef, DeltaDecoder, DeltaEncoder, Encoder, Leb128};
use qlog::events::{
    Event, EventData, RawInfo,
    quic::{
        AckRange, PacketHeader, PacketLost, PacketLostTrigger, PacketReceived, PacketSent,
        PacketType, QlogTimerType, QuicFrame, RecoveryMetricsUpdated, TimerEventType, TimerType,
        TimerUpdated,
    },
};
use serde::{Deserialize, Serialize};

/// Format version stored in every chunk envelope.
pub const CHUNK_FORMAT_VERSION: u8 = 2;

/// ASCII Record Separator prefix used by qlog JSON-SEQ (RFC 7464).
pub const JSON_SEQ_RS: u8 = 0x1e;

const TAG_PACKET_SENT: u64 = 0;
const TAG_PACKET_RECEIVED: u64 = 1;
const TAG_METRICS_UPDATED: u64 = 2;
const TAG_PACKET_LOST: u64 = 3;
const TAG_FALLBACK_RAW: u64 = 4;
/// Tags `>= TAG_TIMER_BASE` index into `EncodedChunk::timer_dict` (offset by `TAG_TIMER_BASE`).
const TAG_TIMER_BASE: u64 = 5;

#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Stream = 0,
    Ack = 1,
    PathAck = 2,
    Padding = 3,
    Ping = 4,
    MaxData = 5,
    MaxStreamData = 6,
    Crypto = 7,
    Datagram = 8,
    PathChallenge = 9,
    PathResponse = 10,
    ImmediateAck = 11,
    NewConnectionId = 12,
    PathNewConnectionId = 13,
    FallbackRaw = 14,
}

impl TryFrom<u64> for FrameKind {
    type Error = anyhow::Error;
    fn try_from(v: u64) -> Result<Self> {
        match v {
            0 => Ok(Self::Stream),
            1 => Ok(Self::Ack),
            2 => Ok(Self::PathAck),
            3 => Ok(Self::Padding),
            4 => Ok(Self::Ping),
            5 => Ok(Self::MaxData),
            6 => Ok(Self::MaxStreamData),
            7 => Ok(Self::Crypto),
            8 => Ok(Self::Datagram),
            9 => Ok(Self::PathChallenge),
            10 => Ok(Self::PathResponse),
            11 => Ok(Self::ImmediateAck),
            12 => Ok(Self::NewConnectionId),
            13 => Ok(Self::PathNewConnectionId),
            14 => Ok(Self::FallbackRaw),
            other => bail!("unknown FrameKind tag: {other}"),
        }
    }
}

/// Decodes a strictly lowercase even-length hex string into raw bytes so
/// `encode_lower_hex` is guaranteed to round-trip identically.
fn decode_lower_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.as_chunks::<2>().0 {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            _ => return None,
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => return None,
        };
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_wrapped_hex(s: &str, prefix: &str) -> Option<Vec<u8>> {
    let inner = s.strip_prefix(prefix)?.strip_suffix(')')?;
    decode_lower_hex(inner)
}

fn packet_type_to_u64(pt: &PacketType) -> u64 {
    match pt {
        PacketType::Initial => 0,
        PacketType::Handshake => 1,
        PacketType::ZeroRtt => 2,
        PacketType::OneRtt => 3,
        PacketType::Retry => 4,
        PacketType::VersionNegotiation => 5,
        PacketType::StatelessReset => 6,
        PacketType::Unknown => 7,
    }
}

fn packet_type_from_u64(v: u64) -> Result<PacketType> {
    match v {
        0 => Ok(PacketType::Initial),
        1 => Ok(PacketType::Handshake),
        2 => Ok(PacketType::ZeroRtt),
        3 => Ok(PacketType::OneRtt),
        4 => Ok(PacketType::Retry),
        5 => Ok(PacketType::VersionNegotiation),
        6 => Ok(PacketType::StatelessReset),
        7 => Ok(PacketType::Unknown),
        other => bail!("unknown PacketType tag: {other}"),
    }
}

fn timer_event_to_u8(te: &TimerEventType) -> u8 {
    match te {
        TimerEventType::Set => 0,
        TimerEventType::Expired => 1,
        TimerEventType::Cancelled => 2,
        TimerEventType::Unknown => 3,
    }
}

fn timer_event_from_u8(v: u8) -> Result<TimerEventType> {
    match v {
        0 => Ok(TimerEventType::Set),
        1 => Ok(TimerEventType::Expired),
        2 => Ok(TimerEventType::Cancelled),
        3 => Ok(TimerEventType::Unknown),
        other => bail!("unknown TimerEventType tag: {other}"),
    }
}

fn timer_type_to_str(tt: &TimerType) -> Cow<'_, str> {
    match tt {
        TimerType::Qlog(QlogTimerType::Ack) => Cow::Borrowed("q:ack"),
        TimerType::Qlog(QlogTimerType::Pto) => Cow::Borrowed("q:pto"),
        TimerType::Qlog(QlogTimerType::LossTimeout) => Cow::Borrowed("q:loss_timeout"),
        TimerType::Qlog(QlogTimerType::PathValidation) => Cow::Borrowed("q:path_validation"),
        TimerType::Qlog(QlogTimerType::IdleTimeout) => Cow::Borrowed("q:idle_timeout"),
        TimerType::Qlog(QlogTimerType::HandshakeTimeout) => Cow::Borrowed("q:handshake_timeout"),
        TimerType::Qlog(QlogTimerType::Unknown) => Cow::Borrowed("q:unknown"),
        TimerType::Custom(s) => Cow::Owned(format!("c:{s}")),
    }
}

fn timer_type_from_str(s: &str) -> Result<TimerType> {
    match s {
        "q:ack" => Ok(TimerType::Qlog(QlogTimerType::Ack)),
        "q:pto" => Ok(TimerType::Qlog(QlogTimerType::Pto)),
        "q:loss_timeout" => Ok(TimerType::Qlog(QlogTimerType::LossTimeout)),
        "q:path_validation" => Ok(TimerType::Qlog(QlogTimerType::PathValidation)),
        "q:idle_timeout" => Ok(TimerType::Qlog(QlogTimerType::IdleTimeout)),
        "q:handshake_timeout" => Ok(TimerType::Qlog(QlogTimerType::HandshakeTimeout)),
        "q:unknown" => Ok(TimerType::Qlog(QlogTimerType::Unknown)),
        other => {
            if let Some(custom) = other.strip_prefix("c:") {
                Ok(TimerType::Custom(Cow::Owned(custom.to_owned())))
            } else {
                bail!("invalid encoded TimerType: {other}")
            }
        }
    }
}

fn lost_trigger_to_opt_u64(t: Option<&PacketLostTrigger>) -> Option<u64> {
    t.map(|t| match t {
        PacketLostTrigger::ReorderingThreshold => 0,
        PacketLostTrigger::TimeThreshold => 1,
        PacketLostTrigger::PtoExpired => 2,
        PacketLostTrigger::Unknown => 3,
    })
}

fn lost_trigger_from_opt_u64(v: Option<u64>) -> Result<Option<PacketLostTrigger>> {
    match v {
        None => Ok(None),
        Some(0) => Ok(Some(PacketLostTrigger::ReorderingThreshold)),
        Some(1) => Ok(Some(PacketLostTrigger::TimeThreshold)),
        Some(2) => Ok(Some(PacketLostTrigger::PtoExpired)),
        Some(3) => Ok(Some(PacketLostTrigger::Unknown)),
        Some(other) => bail!("unknown PacketLostTrigger tag: {other}"),
    }
}

fn fits_i64(v: Option<u64>) -> bool {
    v.is_none_or(|n| n <= i64::MAX as u64)
}

fn header_is_simple(h: &PacketHeader) -> bool {
    h.packet_type_bytes.is_none()
        && h.spin_bit.is_none()
        && h.key_phase.is_none()
        && h.key_phase_bit.is_none()
        && h.packet_number_length.is_none()
        && fits_i64(h.packet_number)
        && h.token.is_none()
        && h.version.is_none()
        && h.scil.is_none()
        && h.dcil.is_none()
}

fn raw_is_simple(r: &Option<RawInfo>) -> bool {
    r.as_ref().is_none_or(|r| r.data.is_none())
}

fn boxed_raw_is_simple(r: &Option<Box<RawInfo>>) -> bool {
    r.as_ref().is_none_or(|r| r.data.is_none())
}

fn pack_raw_len(r: &Option<RawInfo>) -> (Option<u64>, Option<u64>, bool) {
    match r {
        None => (None, None, false),
        Some(r) => (r.length, r.payload_length, true),
    }
}

fn unpack_raw_len(present: bool, length: Option<u64>, payload_length: Option<u64>) -> Option<RawInfo> {
    if !present {
        None
    } else {
        Some(RawInfo {
            length,
            payload_length,
            data: None,
        })
    }
}

fn pack_boxed_raw_len(r: &Option<Box<RawInfo>>) -> (Option<u64>, Option<u64>, bool) {
    match r {
        None => (None, None, false),
        Some(r) => (r.length, r.payload_length, true),
    }
}

fn unpack_boxed_raw_len(
    present: bool,
    length: Option<u64>,
    payload_length: Option<u64>,
) -> Option<Box<RawInfo>> {
    if !present {
        None
    } else {
        Some(Box::new(RawInfo {
            length,
            payload_length,
            data: None,
        }))
    }
}

/// Dictionary entry for a distinct `TimerUpdated` shape packed into `event_tag`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct TimerTagDef {
    timer_type: Option<String>,
    event_type: u8,
    has_path_id: bool,
    has_delta: bool,
    has_tuple: bool,
}

#[derive(Default)]
struct StringInterner {
    map: HashMap<String, u64>,
    table: Vec<String>,
}

impl StringInterner {
    fn intern(&mut self, s: &str) -> u64 {
        if let Some(&id) = self.map.get(s) {
            return id;
        }
        let id = self.table.len() as u64;
        self.table.push(s.to_owned());
        self.map.insert(s.to_owned(), id);
        id
    }

    fn intern_opt(&mut self, s: Option<&str>) -> Option<u64> {
        s.map(|v| self.intern(v))
    }

    fn into_table(self) -> Vec<String> {
        self.table
    }
}

/// Serialized columnar payload for one packet direction (sent or received).
#[derive(Debug, Default, Serialize, Deserialize)]
struct PacketCols {
    count: u32,
    packet_type: Vec<u8>,
    /// Per-`path_id` signed delta of `packet_number` (typically `+1` even on multipath).
    pn_delta: Vec<u8>,
    path_id: Vec<u8>,
    header_length: Vec<u8>,
    /// Dictionary indices into `EncodedChunk::cid_dict`.
    scid_id: Vec<u8>,
    dcid_id: Vec<u8>,
    /// `true` when `Event::tuple == Some(format!("p{path_id}"))` (omitted from `tuple_override`).
    tuple_matches_path: Vec<u8>,
    tuple_override: Vec<u8>,
    raw_present: Vec<u8>,
    raw_length: Vec<u8>,
    raw_payload_length: Vec<u8>,
    is_mtu_probe: Vec<u8>,
    frame_count: Vec<u8>,
}

/// Serialized columnar payload for the flat frames table shared across packets in a chunk.
#[derive(Debug, Default, Serialize, Deserialize)]
struct FrameCols {
    count: u32,
    kind: Vec<u8>,
    // Stream
    stream_id: Vec<u8>,
    /// Signed gap `offset - expected_next_offset[stream_id]` (0 for contiguous transfers!).
    stream_offset_gap: Vec<u8>,
    stream_fin: Vec<u8>,
    stream_raw_present: Vec<u8>,
    stream_raw_len: Vec<u8>,
    stream_raw_payload_len: Vec<u8>,
    // Ack & PathAck (with ECN)
    ack_path_id: Vec<u8>,
    ack_delay_bits: Vec<u8>,
    ack_ect0: Vec<u8>,
    ack_ect1: Vec<u8>,
    ack_ce: Vec<u8>,
    ack_has_ranges: Vec<u8>,
    ack_range_count: Vec<u8>,
    ack_range_start: Vec<u8>,
    ack_range_len: Vec<u8>,
    // Padding
    padding_raw_present: Vec<u8>,
    padding_raw_len: Vec<u8>,
    padding_raw_payload_len: Vec<u8>,
    // MaxData / MaxStreamData
    max_data_val: Vec<u8>,
    max_stream_id: Vec<u8>,
    max_stream_val: Vec<u8>,
    // Crypto
    crypto_offset: Vec<u8>,
    crypto_raw_present: Vec<u8>,
    crypto_raw_len: Vec<u8>,
    crypto_raw_payload_len: Vec<u8>,
    // Datagram
    dgram_raw_present: Vec<u8>,
    dgram_raw_len: Vec<u8>,
    dgram_raw_payload_len: Vec<u8>,
    // PathChallenge / PathResponse (binary decoded from PATH_CHALLENGE(<hex>))
    path_challenge_bytes: Vec<u8>,
    path_response_bytes: Vec<u8>,
    // NewConnectionId / PathNewConnectionId (binary decoded CID & reset token)
    ncid_path_id: Vec<u8>,
    ncid_seq: Vec<u8>,
    ncid_retire_prior_to: Vec<u8>,
    ncid_cid_len: Vec<u8>,
    ncid_cid_bytes: Vec<u8>,
    ncid_reset_token_bytes: Vec<u8>,
    // Rare frame fallback JSON
    fallback_json: Vec<u8>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct MetricsCols {
    count: u32,
    tuple_id: Vec<u8>,
    path_id: Vec<u8>,
    min_rtt_bits: Vec<u8>,
    smoothed_rtt_bits: Vec<u8>,
    latest_rtt_bits: Vec<u8>,
    rtt_variance_bits: Vec<u8>,
    pto_count: Vec<u8>,
    congestion_window: Vec<u8>,
    bytes_in_flight: Vec<u8>,
    ssthresh: Vec<u8>,
    packets_in_flight: Vec<u8>,
    pacing_rate: Vec<u8>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct TimerCols {
    /// Only emitted for timer events whose `TimerTagDef::has_path_id` is true.
    path_id: Vec<u8>,
    /// Only emitted for timer events whose `TimerTagDef::has_delta` is true;
    /// XORed with the previous delta for the same `timer_type`, so constant timers encode as 0.
    delta_xor: Vec<u8>,
    /// Only emitted for timer events whose `TimerTagDef::has_tuple` is true.
    tuple_id: Vec<u8>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct LostCols {
    count: u32,
    tuple_id: Vec<u8>,
    packet_type: Vec<u8>,
    pn: Vec<u8>,
    length: Vec<u8>,
    trigger: Vec<u8>,
}

/// Complete serialized columnar chunk (before optional zstd compression).
#[derive(Debug, Serialize, Deserialize)]
pub struct EncodedChunk {
    pub version: u8,
    pub event_count: u32,
    pub start_time_us: i64,
    pub end_time_us: i64,
    // Dictionaries
    timer_dict: Vec<TimerTagDef>,
    cid_dict: Vec<String>,
    // Master event stream
    time_us: Vec<u8>,
    time_exact_bits: Vec<u8>,
    event_tag: Vec<u8>,
    // Sub-tables
    sent: PacketCols,
    recv: PacketCols,
    frames: FrameCols,
    metrics: MetricsCols,
    timers: TimerCols,
    lost: LostCols,
    pub fallback_raw_json: Vec<u8>,
}

impl EncodedChunk {
    /// Returns `(column_name, bytes_slice)` for every non-empty column in the chunk,
    /// useful for profiling both pre-zstd and post-zstd byte contributions.
    pub fn column_slices(&self) -> Vec<(&'static str, &[u8])> {
        let mut v: Vec<(&'static str, &[u8])> = vec![
            ("time_us", &self.time_us),
            ("time_exact_bits", &self.time_exact_bits),
            ("event_tag", &self.event_tag),
            ("sent.packet_type", &self.sent.packet_type),
            ("sent.pn_delta", &self.sent.pn_delta),
            ("sent.path_id", &self.sent.path_id),
            ("sent.header_length", &self.sent.header_length),
            ("sent.scid_id", &self.sent.scid_id),
            ("sent.dcid_id", &self.sent.dcid_id),
            ("sent.tuple_matches_path", &self.sent.tuple_matches_path),
            ("sent.tuple_override", &self.sent.tuple_override),
            ("sent.raw_length", &self.sent.raw_length),
            ("sent.frame_count", &self.sent.frame_count),
            ("recv.packet_type", &self.recv.packet_type),
            ("recv.pn_delta", &self.recv.pn_delta),
            ("recv.path_id", &self.recv.path_id),
            ("recv.header_length", &self.recv.header_length),
            ("recv.scid_id", &self.recv.scid_id),
            ("recv.dcid_id", &self.recv.dcid_id),
            ("recv.tuple_matches_path", &self.recv.tuple_matches_path),
            ("recv.tuple_override", &self.recv.tuple_override),
            ("recv.raw_length", &self.recv.raw_length),
            ("recv.frame_count", &self.recv.frame_count),
            ("frames.kind", &self.frames.kind),
            ("frames.stream_id", &self.frames.stream_id),
            ("frames.stream_offset_gap", &self.frames.stream_offset_gap),
            ("frames.stream_fin", &self.frames.stream_fin),
            ("frames.stream_raw_len", &self.frames.stream_raw_len),
            ("frames.ack_path_id", &self.frames.ack_path_id),
            ("frames.ack_delay_bits", &self.frames.ack_delay_bits),
            ("frames.ack_ect0", &self.frames.ack_ect0),
            ("frames.ack_ect1", &self.frames.ack_ect1),
            ("frames.ack_ce", &self.frames.ack_ce),
            ("frames.ack_range_start", &self.frames.ack_range_start),
            ("frames.ack_range_len", &self.frames.ack_range_len),
            ("frames.padding_raw_len", &self.frames.padding_raw_len),
            ("frames.max_data_val", &self.frames.max_data_val),
            ("frames.max_stream_val", &self.frames.max_stream_val),
            ("frames.path_challenge_bytes", &self.frames.path_challenge_bytes),
            ("frames.path_response_bytes", &self.frames.path_response_bytes),
            ("frames.ncid_cid_bytes", &self.frames.ncid_cid_bytes),
            ("frames.ncid_reset_token_bytes", &self.frames.ncid_reset_token_bytes),
            ("frames.fallback_json", &self.frames.fallback_json),
            ("metrics.path_id", &self.metrics.path_id),
            ("metrics.min_rtt_bits", &self.metrics.min_rtt_bits),
            ("metrics.smoothed_rtt_bits", &self.metrics.smoothed_rtt_bits),
            ("metrics.latest_rtt_bits", &self.metrics.latest_rtt_bits),
            ("metrics.rtt_variance_bits", &self.metrics.rtt_variance_bits),
            ("metrics.cwnd", &self.metrics.congestion_window),
            ("metrics.bytes_in_flight", &self.metrics.bytes_in_flight),
            ("metrics.ssthresh", &self.metrics.ssthresh),
            ("metrics.packets_in_flight", &self.metrics.packets_in_flight),
            ("metrics.pacing_rate", &self.metrics.pacing_rate),
            ("timers.path_id", &self.timers.path_id),
            ("timers.delta_xor", &self.timers.delta_xor),
            ("timers.tuple_id", &self.timers.tuple_id),
            ("lost.pn", &self.lost.pn),
            ("fallback_raw_json", &self.fallback_raw_json),
        ];
        v.retain(|(_, b)| !b.is_empty());
        v
    }

    /// Returns `(column_name, hexane_bytes)` for every non-empty column in the chunk.
    pub fn column_sizes(&self) -> Vec<(&'static str, usize)> {
        self.column_slices()
            .into_iter()
            .map(|(k, b)| (k, b.len()))
            .collect()
    }
}

/// Streaming builder for a single packet direction's columns.
#[derive(Default)]
struct PacketColEnc {
    count: u32,
    prev_pn_by_path: HashMap<Option<u64>, i64>,
    packet_type: Encoder<'static, u64>,
    pn_delta: Encoder<'static, Option<i64>>,
    path_id: Encoder<'static, Option<u64>>,
    header_length: Encoder<'static, Option<u64>>,
    scid_id: Encoder<'static, Option<u64>>,
    dcid_id: Encoder<'static, Option<u64>>,
    tuple_matches_path: Encoder<'static, bool>,
    tuple_override: Encoder<'static, Option<String>>,
    raw_present: Encoder<'static, bool>,
    raw_length: Encoder<'static, Option<u64>>,
    raw_payload_length: Encoder<'static, Option<u64>>,
    is_mtu_probe: Encoder<'static, u64>,
    frame_count: Encoder<'static, Option<u64>>,
}

impl PacketColEnc {
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        header: &PacketHeader,
        tuple: Option<&str>,
        raw: &Option<RawInfo>,
        is_mtu_probe: Option<bool>,
        frames: Option<&[QuicFrame]>,
        cid_interner: &mut StringInterner,
        frame_enc: &mut FrameColEnc,
    ) -> Result<()> {
        self.count += 1;
        self.packet_type.append(packet_type_to_u64(&header.packet_type));

        match header.packet_number {
            None => self.pn_delta.append(None),
            Some(pn) => {
                let pn_i = pn as i64;
                let prev = self.prev_pn_by_path.entry(header.path_id).or_insert(0);
                let delta = pn_i - *prev;
                *prev = pn_i;
                self.pn_delta.append(Some(delta));
            }
        }

        self.path_id.append(header.path_id);
        self.header_length.append(header.length.map(u64::from));
        self.scid_id
            .append(cid_interner.intern_opt(header.scid.as_deref()));
        self.dcid_id
            .append(cid_interner.intern_opt(header.dcid.as_deref()));

        let matches_default_tuple = match (header.path_id, tuple) {
            (Some(pid), Some(t)) => {
                // Exact canonical match only (rejects leading-zero strings like "p00").
                t.strip_prefix('p').is_some_and(|rest| {
                    (rest == "0" || !rest.starts_with('0')) && rest.parse::<u64>() == Ok(pid)
                })
            }
            _ => false,
        };
        self.tuple_matches_path.append(matches_default_tuple);
        if !matches_default_tuple {
            self.tuple_override.append_owned(tuple.map(str::to_owned));
        }

        let (rl, rpl, rp) = pack_raw_len(raw);
        self.raw_present.append(rp);
        self.raw_length.append(rl);
        self.raw_payload_length.append(rpl);

        self.is_mtu_probe.append(match is_mtu_probe {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        });

        match frames {
            None => self.frame_count.append(None),
            Some(fs) => {
                self.frame_count.append(Some(fs.len() as u64));
                for f in fs {
                    frame_enc.push(f)?;
                }
            }
        }
        Ok(())
    }

    fn finish(self) -> PacketCols {
        let mut scid_id = Vec::new();
        self.scid_id.save_to_unless(&mut scid_id, None);
        let mut dcid_id = Vec::new();
        self.dcid_id.save_to_unless(&mut dcid_id, None);
        let mut tuple_matches_path = Vec::new();
        self.tuple_matches_path
            .save_to_unless(&mut tuple_matches_path, true);
        let mut tuple_override = Vec::new();
        self.tuple_override.save_to_unless(&mut tuple_override, None);
        let mut raw_present = Vec::new();
        self.raw_present.save_to_unless(&mut raw_present, false);
        let mut raw_length = Vec::new();
        self.raw_length.save_to_unless(&mut raw_length, None);
        let mut raw_payload_length = Vec::new();
        self.raw_payload_length
            .save_to_unless(&mut raw_payload_length, None);
        let mut is_mtu_probe = Vec::new();
        self.is_mtu_probe.save_to_unless(&mut is_mtu_probe, 0);
        let mut path_id = Vec::new();
        self.path_id.save_to_unless(&mut path_id, None);
        let mut header_length = Vec::new();
        self.header_length.save_to_unless(&mut header_length, None);

        PacketCols {
            count: self.count,
            packet_type: self.packet_type.save(),
            pn_delta: self.pn_delta.save(),
            path_id,
            header_length,
            scid_id,
            dcid_id,
            tuple_matches_path,
            tuple_override,
            raw_present,
            raw_length,
            raw_payload_length,
            is_mtu_probe,
            frame_count: self.frame_count.save(),
        }
    }
}

struct FrameColEnc {
    count: u32,
    expected_stream_offset: HashMap<u64, i64>,
    kind: Encoder<'static, u64>,
    // Stream
    stream_id: Encoder<'static, u64>,
    stream_offset_gap: Encoder<'static, Option<i64>>,
    stream_fin: Encoder<'static, u64>,
    stream_raw_present: Encoder<'static, bool>,
    stream_raw_len: Encoder<'static, Option<u64>>,
    stream_raw_payload_len: Encoder<'static, Option<u64>>,
    // Ack & PathAck
    ack_path_id: Encoder<'static, u64>,
    ack_delay_bits: DeltaEncoder<'static, Option<u32>>,
    ack_ect0: DeltaEncoder<'static, Option<u64>>,
    ack_ect1: DeltaEncoder<'static, Option<u64>>,
    ack_ce: DeltaEncoder<'static, Option<u64>>,
    ack_has_ranges: Encoder<'static, bool>,
    ack_range_count: Encoder<'static, u64>,
    ack_range_start: DeltaEncoder<'static, u64>,
    ack_range_len: Encoder<'static, u64>,
    // Padding
    padding_raw_present: Encoder<'static, bool>,
    padding_raw_len: Encoder<'static, Option<u64>>,
    padding_raw_payload_len: Encoder<'static, Option<u64>>,
    // MaxData / MaxStreamData
    max_data_val: DeltaEncoder<'static, u64>,
    max_stream_id: Encoder<'static, u64>,
    max_stream_val: DeltaEncoder<'static, u64>,
    // Crypto
    crypto_offset: DeltaEncoder<'static, u64>,
    crypto_raw_present: Encoder<'static, bool>,
    crypto_raw_len: Encoder<'static, Option<u64>>,
    crypto_raw_payload_len: Encoder<'static, Option<u64>>,
    // Datagram
    dgram_raw_present: Encoder<'static, bool>,
    dgram_raw_len: Encoder<'static, Option<u64>>,
    dgram_raw_payload_len: Encoder<'static, Option<u64>>,
    // PathChallenge / PathResponse (raw bytes)
    path_challenge_bytes: Encoder<'static, Option<Vec<u8>>>,
    path_response_bytes: Encoder<'static, Option<Vec<u8>>>,
    // NewConnectionId / PathNewConnectionId
    ncid_path_id: Encoder<'static, u64>,
    ncid_seq: Encoder<'static, u64>,
    ncid_retire_prior_to: Encoder<'static, u64>,
    ncid_cid_len: Encoder<'static, Option<u64>>,
    ncid_cid_bytes: Encoder<'static, Vec<u8>>,
    ncid_reset_token_bytes: Encoder<'static, Option<Vec<u8>>>,
    // Fallback
    fallback_json: Encoder<'static, String>,
}

impl Default for FrameColEnc {
    fn default() -> Self {
        Self {
            count: 0,
            expected_stream_offset: HashMap::new(),
            kind: Default::default(),
            stream_id: Default::default(),
            stream_offset_gap: Default::default(),
            stream_fin: Default::default(),
            stream_raw_present: Default::default(),
            stream_raw_len: Default::default(),
            stream_raw_payload_len: Default::default(),
            ack_path_id: Default::default(),
            ack_delay_bits: DeltaEncoder::new(),
            ack_ect0: DeltaEncoder::new(),
            ack_ect1: DeltaEncoder::new(),
            ack_ce: DeltaEncoder::new(),
            ack_has_ranges: Default::default(),
            ack_range_count: Default::default(),
            ack_range_start: DeltaEncoder::new(),
            ack_range_len: Default::default(),
            padding_raw_present: Default::default(),
            padding_raw_len: Default::default(),
            padding_raw_payload_len: Default::default(),
            max_data_val: DeltaEncoder::new(),
            max_stream_id: Default::default(),
            max_stream_val: DeltaEncoder::new(),
            crypto_offset: DeltaEncoder::new(),
            crypto_raw_present: Default::default(),
            crypto_raw_len: Default::default(),
            crypto_raw_payload_len: Default::default(),
            dgram_raw_present: Default::default(),
            dgram_raw_len: Default::default(),
            dgram_raw_payload_len: Default::default(),
            path_challenge_bytes: Default::default(),
            path_response_bytes: Default::default(),
            ncid_path_id: Default::default(),
            ncid_seq: Default::default(),
            ncid_retire_prior_to: Default::default(),
            ncid_cid_len: Default::default(),
            ncid_cid_bytes: Default::default(),
            ncid_reset_token_bytes: Default::default(),
            fallback_json: Default::default(),
        }
    }
}

impl FrameColEnc {
    fn push(&mut self, frame: &QuicFrame) -> Result<()> {
        self.count += 1;
        match frame {
            QuicFrame::Stream {
                stream_id,
                offset,
                fin,
                raw,
            } if boxed_raw_is_simple(raw) && fits_i64(*offset) => {
                self.kind.append(FrameKind::Stream as u64);
                self.stream_id.append(*stream_id);
                let (rl, rpl, rp) = pack_boxed_raw_len(raw);
                match offset {
                    None => self.stream_offset_gap.append(None),
                    Some(off) => {
                        let off_i = *off as i64;
                        let expected = self.expected_stream_offset.entry(*stream_id).or_insert(0);
                        let gap = off_i - *expected;
                        let advance = rpl.or(rl).unwrap_or(0) as i64;
                        *expected = off_i.saturating_add(advance);
                        self.stream_offset_gap.append(Some(gap));
                    }
                }
                self.stream_fin.append(match fin {
                    None => 0,
                    Some(false) => 1,
                    Some(true) => 2,
                });
                self.stream_raw_present.append(rp);
                self.stream_raw_len.append(rl);
                self.stream_raw_payload_len.append(rpl);
            }
            QuicFrame::Ack {
                ack_delay,
                acked_ranges,
                ect1,
                ect0,
                ce,
                raw: None,
            } if fits_i64(*ect0)
                && fits_i64(*ect1)
                && fits_i64(*ce)
                && acked_ranges
                    .as_deref()
                    .is_none_or(|rs| rs.iter().all(|r| r.start <= i64::MAX as u64 && r.end >= r.start)) =>
            {
                self.kind.append(FrameKind::Ack as u64);
                self.ack_delay_bits.append(ack_delay.map(f32::to_bits));
                self.ack_ect0.append(*ect0);
                self.ack_ect1.append(*ect1);
                self.ack_ce.append(*ce);
                self.push_ack_ranges(acked_ranges.as_deref());
            }
            QuicFrame::PathAck {
                path_id,
                ack_delay,
                acked_ranges,
                ect1,
                ect0,
                ce,
                raw: None,
            } if fits_i64(*ect0)
                && fits_i64(*ect1)
                && fits_i64(*ce)
                && acked_ranges
                    .as_deref()
                    .is_none_or(|rs| rs.iter().all(|r| r.start <= i64::MAX as u64 && r.end >= r.start)) =>
            {
                self.kind.append(FrameKind::PathAck as u64);
                self.ack_path_id.append(*path_id);
                self.ack_delay_bits.append(ack_delay.map(f32::to_bits));
                self.ack_ect0.append(*ect0);
                self.ack_ect1.append(*ect1);
                self.ack_ce.append(*ce);
                self.push_ack_ranges(acked_ranges.as_deref());
            }
            QuicFrame::Padding { raw } if boxed_raw_is_simple(raw) => {
                self.kind.append(FrameKind::Padding as u64);
                let (rl, rpl, rp) = pack_boxed_raw_len(raw);
                self.padding_raw_present.append(rp);
                self.padding_raw_len.append(rl);
                self.padding_raw_payload_len.append(rpl);
            }
            QuicFrame::Ping { raw: None } => {
                self.kind.append(FrameKind::Ping as u64);
            }
            QuicFrame::ImmediateAck { raw: None } => {
                self.kind.append(FrameKind::ImmediateAck as u64);
            }
            QuicFrame::MaxData { maximum, raw: None } if *maximum <= i64::MAX as u64 => {
                self.kind.append(FrameKind::MaxData as u64);
                self.max_data_val.append(*maximum);
            }
            QuicFrame::MaxStreamData {
                stream_id,
                maximum,
                raw: None,
            } if *maximum <= i64::MAX as u64 => {
                self.kind.append(FrameKind::MaxStreamData as u64);
                self.max_stream_id.append(*stream_id);
                self.max_stream_val.append(*maximum);
            }
            QuicFrame::Crypto { offset, raw }
                if boxed_raw_is_simple(raw) && *offset <= i64::MAX as u64 =>
            {
                self.kind.append(FrameKind::Crypto as u64);
                self.crypto_offset.append(*offset);
                let (rl, rpl, rp) = pack_boxed_raw_len(raw);
                self.crypto_raw_present.append(rp);
                self.crypto_raw_len.append(rl);
                self.crypto_raw_payload_len.append(rpl);
            }
            QuicFrame::Datagram { raw } if boxed_raw_is_simple(raw) => {
                self.kind.append(FrameKind::Datagram as u64);
                let (rl, rpl, rp) = pack_boxed_raw_len(raw);
                self.dgram_raw_present.append(rp);
                self.dgram_raw_len.append(rl);
                self.dgram_raw_payload_len.append(rpl);
            }
            QuicFrame::PathChallenge { data, raw: None }
                if data
                    .as_deref()
                    .is_none_or(|s| decode_wrapped_hex(s, "PATH_CHALLENGE(").is_some()) =>
            {
                self.kind.append(FrameKind::PathChallenge as u64);
                let decoded = data
                    .as_deref()
                    .and_then(|s| decode_wrapped_hex(s, "PATH_CHALLENGE("));
                self.path_challenge_bytes.append_owned(decoded);
            }
            QuicFrame::PathResponse { data, raw: None }
                if data
                    .as_deref()
                    .is_none_or(|s| decode_wrapped_hex(s, "PATH_RESPONSE(").is_some()) =>
            {
                self.kind.append(FrameKind::PathResponse as u64);
                let decoded = data
                    .as_deref()
                    .and_then(|s| decode_wrapped_hex(s, "PATH_RESPONSE("));
                self.path_response_bytes.append_owned(decoded);
            }
            QuicFrame::NewConnectionId {
                sequence_number,
                retire_prior_to,
                connection_id_length,
                connection_id,
                stateless_reset_token,
                raw: None,
            } if decode_lower_hex(connection_id).is_some()
                && stateless_reset_token
                    .as_deref()
                    .is_none_or(|s| decode_lower_hex(s).is_some()) =>
            {
                self.kind.append(FrameKind::NewConnectionId as u64);
                self.ncid_seq.append(*sequence_number);
                self.ncid_retire_prior_to.append(*retire_prior_to);
                self.ncid_cid_len
                    .append(connection_id_length.map(u64::from));
                self.ncid_cid_bytes
                    .append_owned(decode_lower_hex(connection_id).expect("checked"));
                self.ncid_reset_token_bytes.append_owned(
                    stateless_reset_token
                        .as_deref()
                        .map(|s| decode_lower_hex(s).expect("checked")),
                );
            }
            QuicFrame::PathNewConnectionId {
                path_id,
                sequence_number,
                retire_prior_to,
                connection_id_length,
                connection_id,
                stateless_reset_token,
                raw: None,
            } if decode_lower_hex(connection_id).is_some()
                && stateless_reset_token
                    .as_deref()
                    .is_none_or(|s| decode_lower_hex(s).is_some()) =>
            {
                self.kind.append(FrameKind::PathNewConnectionId as u64);
                self.ncid_path_id.append(*path_id);
                self.ncid_seq.append(*sequence_number);
                self.ncid_retire_prior_to.append(*retire_prior_to);
                self.ncid_cid_len
                    .append(connection_id_length.map(u64::from));
                self.ncid_cid_bytes
                    .append_owned(decode_lower_hex(connection_id).expect("checked"));
                self.ncid_reset_token_bytes.append_owned(
                    stateless_reset_token
                        .as_deref()
                        .map(|s| decode_lower_hex(s).expect("checked")),
                );
            }
            other => {
                self.kind.append(FrameKind::FallbackRaw as u64);
                let raw_json = serde_json::to_string(other)?;
                self.fallback_json.append_owned(raw_json);
            }
        }
        Ok(())
    }

    fn push_ack_ranges(&mut self, ranges: Option<&[AckRange]>) {
        match ranges {
            None => self.ack_has_ranges.append(false),
            Some(rs) => {
                self.ack_has_ranges.append(true);
                self.ack_range_count.append(rs.len() as u64);
                for r in rs {
                    self.ack_range_start.append(r.start);
                    self.ack_range_len.append(r.end.saturating_sub(r.start));
                }
            }
        }
    }

    fn finish(self) -> FrameCols {
        let mut stream_fin = Vec::new();
        self.stream_fin.save_to_unless(&mut stream_fin, 0);
        let mut stream_raw_present = Vec::new();
        self.stream_raw_present
            .save_to_unless(&mut stream_raw_present, false);
        let mut stream_raw_len = Vec::new();
        self.stream_raw_len.save_to_unless(&mut stream_raw_len, None);
        let mut stream_raw_payload_len = Vec::new();
        self.stream_raw_payload_len
            .save_to_unless(&mut stream_raw_payload_len, None);
        let mut ack_delay_bits = Vec::new();
        self.ack_delay_bits.save_to_unless(&mut ack_delay_bits, None);
        let mut ack_ect0 = Vec::new();
        self.ack_ect0.save_to_unless(&mut ack_ect0, None);
        let mut ack_ect1 = Vec::new();
        self.ack_ect1.save_to_unless(&mut ack_ect1, None);
        let mut ack_ce = Vec::new();
        self.ack_ce.save_to_unless(&mut ack_ce, None);
        let mut padding_raw_present = Vec::new();
        self.padding_raw_present
            .save_to_unless(&mut padding_raw_present, false);
        let mut padding_raw_len = Vec::new();
        self.padding_raw_len
            .save_to_unless(&mut padding_raw_len, None);
        let mut padding_raw_payload_len = Vec::new();
        self.padding_raw_payload_len
            .save_to_unless(&mut padding_raw_payload_len, None);
        let mut crypto_raw_present = Vec::new();
        self.crypto_raw_present
            .save_to_unless(&mut crypto_raw_present, false);
        let mut crypto_raw_len = Vec::new();
        self.crypto_raw_len.save_to_unless(&mut crypto_raw_len, None);
        let mut crypto_raw_payload_len = Vec::new();
        self.crypto_raw_payload_len
            .save_to_unless(&mut crypto_raw_payload_len, None);
        let mut dgram_raw_present = Vec::new();
        self.dgram_raw_present
            .save_to_unless(&mut dgram_raw_present, false);
        let mut dgram_raw_len = Vec::new();
        self.dgram_raw_len.save_to_unless(&mut dgram_raw_len, None);
        let mut dgram_raw_payload_len = Vec::new();
        self.dgram_raw_payload_len
            .save_to_unless(&mut dgram_raw_payload_len, None);
        let mut path_challenge_bytes = Vec::new();
        self.path_challenge_bytes
            .save_to_unless(&mut path_challenge_bytes, None);
        let mut path_response_bytes = Vec::new();
        self.path_response_bytes
            .save_to_unless(&mut path_response_bytes, None);
        let mut ncid_cid_len = Vec::new();
        self.ncid_cid_len.save_to_unless(&mut ncid_cid_len, None);
        let mut ncid_reset_token_bytes = Vec::new();
        self.ncid_reset_token_bytes
            .save_to_unless(&mut ncid_reset_token_bytes, None);

        FrameCols {
            count: self.count,
            kind: self.kind.save(),
            stream_id: self.stream_id.save(),
            stream_offset_gap: self.stream_offset_gap.save(),
            stream_fin,
            stream_raw_present,
            stream_raw_len,
            stream_raw_payload_len,
            ack_path_id: self.ack_path_id.save(),
            ack_delay_bits,
            ack_ect0,
            ack_ect1,
            ack_ce,
            ack_has_ranges: self.ack_has_ranges.save(),
            ack_range_count: self.ack_range_count.save(),
            ack_range_start: self.ack_range_start.save(),
            ack_range_len: self.ack_range_len.save(),
            padding_raw_present,
            padding_raw_len,
            padding_raw_payload_len,
            max_data_val: self.max_data_val.save(),
            max_stream_id: self.max_stream_id.save(),
            max_stream_val: self.max_stream_val.save(),
            crypto_offset: self.crypto_offset.save(),
            crypto_raw_present,
            crypto_raw_len,
            crypto_raw_payload_len,
            dgram_raw_present,
            dgram_raw_len,
            dgram_raw_payload_len,
            path_challenge_bytes,
            path_response_bytes,
            ncid_path_id: self.ncid_path_id.save(),
            ncid_seq: self.ncid_seq.save(),
            ncid_retire_prior_to: self.ncid_retire_prior_to.save(),
            ncid_cid_len,
            ncid_cid_bytes: self.ncid_cid_bytes.save(),
            ncid_reset_token_bytes,
            fallback_json: self.fallback_json.save(),
        }
    }
}

struct MetricsColEnc {
    count: u32,
    tuple_id: Encoder<'static, Option<String>>,
    path_id: Encoder<'static, Option<u64>>,
    min_rtt_bits: DeltaEncoder<'static, Option<u32>>,
    smoothed_rtt_bits: DeltaEncoder<'static, Option<u32>>,
    latest_rtt_bits: DeltaEncoder<'static, Option<u32>>,
    rtt_variance_bits: DeltaEncoder<'static, Option<u32>>,
    pto_count: Encoder<'static, Option<u64>>,
    congestion_window: DeltaEncoder<'static, Option<u64>>,
    bytes_in_flight: DeltaEncoder<'static, Option<u64>>,
    ssthresh: Encoder<'static, Option<u64>>,
    packets_in_flight: DeltaEncoder<'static, Option<u64>>,
    pacing_rate: DeltaEncoder<'static, Option<u64>>,
}

impl Default for MetricsColEnc {
    fn default() -> Self {
        Self {
            count: 0,
            tuple_id: Default::default(),
            path_id: Default::default(),
            min_rtt_bits: DeltaEncoder::new(),
            smoothed_rtt_bits: DeltaEncoder::new(),
            latest_rtt_bits: DeltaEncoder::new(),
            rtt_variance_bits: DeltaEncoder::new(),
            pto_count: Default::default(),
            congestion_window: DeltaEncoder::new(),
            bytes_in_flight: DeltaEncoder::new(),
            ssthresh: Default::default(),
            packets_in_flight: DeltaEncoder::new(),
            pacing_rate: DeltaEncoder::new(),
        }
    }
}

impl MetricsColEnc {
    fn push(&mut self, m: &RecoveryMetricsUpdated, tuple: Option<&str>) {
        self.count += 1;
        self.tuple_id.append_owned(tuple.map(str::to_owned));
        self.path_id.append(m.path_id);
        self.min_rtt_bits.append(m.min_rtt.map(f32::to_bits));
        self.smoothed_rtt_bits.append(m.smoothed_rtt.map(f32::to_bits));
        self.latest_rtt_bits.append(m.latest_rtt.map(f32::to_bits));
        self.rtt_variance_bits.append(m.rtt_variance.map(f32::to_bits));
        self.pto_count.append(m.pto_count.map(u64::from));
        self.congestion_window.append(m.congestion_window);
        self.bytes_in_flight.append(m.bytes_in_flight);
        self.ssthresh.append(m.ssthresh);
        self.packets_in_flight.append(m.packets_in_flight);
        self.pacing_rate.append(m.pacing_rate);
    }

    fn finish(self) -> MetricsCols {
        let mut tuple_id = Vec::new();
        self.tuple_id.save_to_unless(&mut tuple_id, None);
        let mut path_id = Vec::new();
        self.path_id.save_to_unless(&mut path_id, None);
        let mut min_rtt_bits = Vec::new();
        self.min_rtt_bits.save_to_unless(&mut min_rtt_bits, None);
        let mut smoothed_rtt_bits = Vec::new();
        self.smoothed_rtt_bits
            .save_to_unless(&mut smoothed_rtt_bits, None);
        let mut latest_rtt_bits = Vec::new();
        self.latest_rtt_bits
            .save_to_unless(&mut latest_rtt_bits, None);
        let mut rtt_variance_bits = Vec::new();
        self.rtt_variance_bits
            .save_to_unless(&mut rtt_variance_bits, None);
        let mut pto_count = Vec::new();
        self.pto_count.save_to_unless(&mut pto_count, None);
        let mut congestion_window = Vec::new();
        self.congestion_window
            .save_to_unless(&mut congestion_window, None);
        let mut bytes_in_flight = Vec::new();
        self.bytes_in_flight
            .save_to_unless(&mut bytes_in_flight, None);
        let mut ssthresh = Vec::new();
        self.ssthresh.save_to_unless(&mut ssthresh, None);
        let mut packets_in_flight = Vec::new();
        self.packets_in_flight
            .save_to_unless(&mut packets_in_flight, None);
        let mut pacing_rate = Vec::new();
        self.pacing_rate.save_to_unless(&mut pacing_rate, None);

        MetricsCols {
            count: self.count,
            tuple_id,
            path_id,
            min_rtt_bits,
            smoothed_rtt_bits,
            latest_rtt_bits,
            rtt_variance_bits,
            pto_count,
            congestion_window,
            bytes_in_flight,
            ssthresh,
            packets_in_flight,
            pacing_rate,
        }
    }
}

#[derive(Default)]
struct TimerColEnc {
    dict_map: HashMap<TimerTagDef, u64>,
    dict: Vec<TimerTagDef>,
    /// Last seen `f32::to_bits()` per `timer_type` string, for XOR encoding.
    prev_delta_by_type: HashMap<Option<String>, u32>,
    path_id: Encoder<'static, u64>,
    delta_xor: Encoder<'static, u32>,
    tuple_id: Encoder<'static, String>,
}

impl TimerColEnc {
    /// Returns the master `event_tag` (`>= TAG_TIMER_BASE`) for this timer event.
    fn push(&mut self, t: &TimerUpdated, tuple: Option<&str>) -> u64 {
        let tt_str = t
            .timer_type
            .as_ref()
            .map(|tt| timer_type_to_str(tt).into_owned());
        let def = TimerTagDef {
            timer_type: tt_str.clone(),
            event_type: timer_event_to_u8(&t.event_type),
            has_path_id: t.path_id.is_some(),
            has_delta: t.delta.is_some(),
            has_tuple: tuple.is_some(),
        };
        let idx = if let Some(&existing) = self.dict_map.get(&def) {
            existing
        } else {
            let id = self.dict.len() as u64;
            self.dict.push(def.clone());
            self.dict_map.insert(def, id);
            id
        };

        if let Some(pid) = t.path_id {
            self.path_id.append(pid);
        }
        if let Some(d) = t.delta {
            let bits = d.to_bits();
            let prev = self.prev_delta_by_type.entry(tt_str).or_insert(0);
            let x = bits ^ *prev;
            *prev = bits;
            self.delta_xor.append(x);
        }
        if let Some(tup) = tuple {
            self.tuple_id.append_owned(tup.to_owned());
        }

        TAG_TIMER_BASE + idx
    }

    fn finish(self) -> (Vec<TimerTagDef>, TimerCols) {
        let mut delta_xor = Vec::new();
        self.delta_xor.save_to_unless(&mut delta_xor, 0);
        let cols = TimerCols {
            path_id: self.path_id.save(),
            delta_xor,
            tuple_id: self.tuple_id.save(),
        };
        (self.dict, cols)
    }
}

struct LostColEnc {
    count: u32,
    tuple_id: Encoder<'static, Option<String>>,
    packet_type: Encoder<'static, u64>,
    pn: DeltaEncoder<'static, Option<u64>>,
    length: Encoder<'static, Option<u64>>,
    trigger: Encoder<'static, Option<u64>>,
}

impl Default for LostColEnc {
    fn default() -> Self {
        Self {
            count: 0,
            tuple_id: Default::default(),
            packet_type: Default::default(),
            pn: DeltaEncoder::new(),
            length: Default::default(),
            trigger: Default::default(),
        }
    }
}

impl LostColEnc {
    fn push(
        &mut self,
        h: &PacketHeader,
        trigger: Option<&PacketLostTrigger>,
        tuple: Option<&str>,
    ) {
        self.count += 1;
        self.tuple_id.append_owned(tuple.map(str::to_owned));
        self.packet_type.append(packet_type_to_u64(&h.packet_type));
        self.pn.append(h.packet_number);
        self.length.append(h.length.map(u64::from));
        self.trigger.append(lost_trigger_to_opt_u64(trigger));
    }

    fn finish(self) -> LostCols {
        let mut tuple_id = Vec::new();
        self.tuple_id.save_to_unless(&mut tuple_id, None);
        let mut length = Vec::new();
        self.length.save_to_unless(&mut length, None);
        let mut trigger = Vec::new();
        self.trigger.save_to_unless(&mut trigger, None);
        LostCols {
            count: self.count,
            tuple_id,
            packet_type: self.packet_type.save(),
            pn: self.pn.save(),
            length,
            trigger,
        }
    }
}

/// Accumulates qlog [`Event`]s into streaming `hexane` columns and produces an [`EncodedChunk`].
pub struct ChunkEncoder {
    event_count: u32,
    start_time_us: i64,
    end_time_us: i64,
    time_us: DeltaEncoder<'static, i64>,
    time_exact_bits: Encoder<'static, Option<u64>>,
    event_tag: Encoder<'static, u64>,
    cid_interner: StringInterner,
    sent: PacketColEnc,
    recv: PacketColEnc,
    frames: FrameColEnc,
    metrics: MetricsColEnc,
    timers: TimerColEnc,
    lost: LostColEnc,
    fallback_raw_json: Encoder<'static, String>,
}

impl Default for ChunkEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkEncoder {
    pub fn new() -> Self {
        Self {
            event_count: 0,
            start_time_us: 0,
            end_time_us: 0,
            time_us: DeltaEncoder::new(),
            time_exact_bits: Default::default(),
            event_tag: Default::default(),
            cid_interner: StringInterner::default(),
            sent: PacketColEnc::default(),
            recv: PacketColEnc::default(),
            frames: FrameColEnc::default(),
            metrics: MetricsColEnc::default(),
            timers: TimerColEnc::default(),
            lost: LostColEnc::default(),
            fallback_raw_json: Default::default(),
        }
    }

    pub fn len(&self) -> u32 {
        self.event_count
    }

    pub fn is_empty(&self) -> bool {
        self.event_count == 0
    }

    /// Push one raw qlog event JSON string (without the `0x1e` prefix or trailing newline).
    pub fn push_json_line(&mut self, json: &str) -> Result<()> {
        match serde_json::from_str::<Event>(json) {
            Ok(ev) => self.push_event(&ev, Some(json)),
            Err(_) => {
                let val: serde_json::Value =
                    serde_json::from_str(json).context("invalid JSON in qlog event")?;
                let time = val.get("time").and_then(|t| t.as_f64()).unwrap_or(0.0);
                self.record_time(time);
                self.event_tag.append(TAG_FALLBACK_RAW);
                self.fallback_raw_json.append_owned(json.to_owned());
                self.event_count += 1;
                Ok(())
            }
        }
    }

    fn record_time(&mut self, time: f64) {
        let us = (time * 1000.0).round() as i64;
        if self.event_count == 0 {
            self.start_time_us = us;
        }
        self.end_time_us = us;
        self.time_us.append(us);
        if (us as f64) / 1000.0 == time {
            self.time_exact_bits.append(None);
        } else {
            self.time_exact_bits.append(Some(time.to_bits()));
        }
    }

    /// Push a typed qlog [`Event`].
    pub fn push_event(&mut self, ev: &Event, orig_json: Option<&str>) -> Result<()> {
        self.record_time(ev.time);
        self.event_count += 1;

        let envelope_simple =
            ev.ex_data.is_empty() && ev.group_id.is_none() && ev.time_format.is_none();

        if envelope_simple {
            match &ev.data {
                EventData::QuicPacketSent(p)
                    if header_is_simple(&p.header)
                        && raw_is_simple(&p.raw)
                        && p.stateless_reset_token.is_none()
                        && p.supported_versions.is_none()
                        && p.datagram_id.is_none()
                        && p.trigger.is_none()
                        && p.send_at_time.is_none() =>
                {
                    self.event_tag.append(TAG_PACKET_SENT);
                    self.sent.push(
                        &p.header,
                        ev.tuple.as_deref(),
                        &p.raw,
                        p.is_mtu_probe_packet,
                        p.frames.as_deref(),
                        &mut self.cid_interner,
                        &mut self.frames,
                    )?;
                    return Ok(());
                }
                EventData::QuicPacketReceived(p)
                    if header_is_simple(&p.header)
                        && raw_is_simple(&p.raw)
                        && p.stateless_reset_token.is_none()
                        && p.supported_versions.is_none()
                        && p.datagram_id.is_none()
                        && p.trigger.is_none() =>
                {
                    self.event_tag.append(TAG_PACKET_RECEIVED);
                    self.recv.push(
                        &p.header,
                        ev.tuple.as_deref(),
                        &p.raw,
                        None,
                        p.frames.as_deref(),
                        &mut self.cid_interner,
                        &mut self.frames,
                    )?;
                    return Ok(());
                }
                EventData::QuicMetricsUpdated(m)
                    if m.ex_data.is_empty()
                        && fits_i64(m.congestion_window)
                        && fits_i64(m.bytes_in_flight)
                        && fits_i64(m.packets_in_flight)
                        && fits_i64(m.pacing_rate) =>
                {
                    self.event_tag.append(TAG_METRICS_UPDATED);
                    self.metrics.push(m, ev.tuple.as_deref());
                    return Ok(());
                }
                EventData::QuicTimerUpdated(t)
                    if t.timer_id.is_none() && t.packet_number_space.is_none() =>
                {
                    let tag = self.timers.push(t, ev.tuple.as_deref());
                    self.event_tag.append(tag);
                    return Ok(());
                }
                EventData::QuicPacketLost(l)
                    if l.frames.is_none()
                        && l.is_mtu_probe_packet.is_none()
                        && l.header.as_ref().is_some_and(|h| {
                            header_is_simple(h)
                                && h.path_id.is_none()
                                && h.scid.is_none()
                                && h.dcid.is_none()
                        }) =>
                {
                    let h = l.header.as_ref().expect("checked above");
                    self.event_tag.append(TAG_PACKET_LOST);
                    self.lost.push(h, l.trigger.as_ref(), ev.tuple.as_deref());
                    return Ok(());
                }
                _ => {}
            }
        }

        self.event_tag.append(TAG_FALLBACK_RAW);
        let raw = match orig_json {
            Some(s) => s.to_owned(),
            None => serde_json::to_string(ev)?,
        };
        self.fallback_raw_json.append_owned(raw);
        Ok(())
    }

    pub fn finish(self) -> EncodedChunk {
        let mut time_exact_bits = Vec::new();
        self.time_exact_bits.save_to_unless(&mut time_exact_bits, None);
        let (timer_dict, timers) = self.timers.finish();

        EncodedChunk {
            version: CHUNK_FORMAT_VERSION,
            event_count: self.event_count,
            start_time_us: self.start_time_us,
            end_time_us: self.end_time_us,
            timer_dict,
            cid_dict: self.cid_interner.into_table(),
            time_us: self.time_us.save(),
            time_exact_bits,
            event_tag: self.event_tag.save(),
            sent: self.sent.finish(),
            recv: self.recv.finish(),
            frames: self.frames.finish(),
            metrics: self.metrics.finish(),
            timers,
            lost: self.lost.finish(),
            fallback_raw_json: self.fallback_raw_json.save(),
        }
    }
}

/// Compression codec wrapping a postcard-encoded [`EncodedChunk`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkCodec {
    HexaneOnly = 0,
    HexaneZstd = 1,
}

impl TryFrom<u8> for ChunkCodec {
    type Error = anyhow::Error;
    fn try_from(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::HexaneOnly),
            1 => Ok(Self::HexaneZstd),
            other => bail!("unknown ChunkCodec: {other}"),
        }
    }
}

/// Serialize a chunk with `postcard` and optionally compress with `zstd`.
pub fn serialize_chunk(chunk: &EncodedChunk, zstd_level: Option<i32>) -> Result<(ChunkCodec, Vec<u8>)> {
    let raw = postcard::to_allocvec(chunk).context("postcard serialize EncodedChunk")?;
    match zstd_level {
        None => Ok((ChunkCodec::HexaneOnly, raw)),
        Some(level) => {
            let compressed = zstd::bulk::compress(&raw, level).context("zstd compress chunk")?;
            Ok((ChunkCodec::HexaneZstd, compressed))
        }
    }
}

/// Deserialize a chunk from its stored bytes.
pub fn deserialize_chunk(codec: ChunkCodec, data: &[u8]) -> Result<EncodedChunk> {
    let raw = match codec {
        ChunkCodec::HexaneOnly => Cow::Borrowed(data),
        ChunkCodec::HexaneZstd => {
            let decompressed =
                zstd::stream::decode_all(data).context("zstd decompress chunk")?;
            Cow::Owned(decompressed)
        }
    };
    let chunk: EncodedChunk =
        postcard::from_bytes(&raw).context("postcard deserialize EncodedChunk")?;
    if chunk.version != CHUNK_FORMAT_VERSION {
        bail!(
            "unsupported chunk format version {} (expected {})",
            chunk.version,
            CHUNK_FORMAT_VERSION
        );
    }
    Ok(chunk)
}

fn next_or_default<T, I: Iterator<Item = T>>(iter: &mut Option<I>, default: T) -> T {
    match iter {
        Some(it) => it.next().unwrap_or(default),
        None => default,
    }
}

fn rle_dec<'a, T: ColumnValueRef>(bytes: &'a [u8]) -> Result<hexane::Decoder<'a, T>> {
    <T::Encoding<Leb128> as ColumnEncoding>::validate_encoding(bytes)
        .map_err(|e| anyhow::anyhow!("corrupt column: {e}"))?;
    Ok(hexane::decoder::<T>(bytes))
}

fn opt_rle_dec<'a, T: ColumnValueRef>(
    bytes: &'a [u8],
) -> Result<Option<hexane::Decoder<'a, T>>> {
    if bytes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(rle_dec::<T>(bytes)?))
    }
}

fn bool_dec(bytes: &[u8]) -> Result<hexane::Decoder<'_, bool>> {
    rle_dec::<bool>(bytes)
}

fn opt_bool_dec(bytes: &[u8]) -> Result<Option<hexane::Decoder<'_, bool>>> {
    opt_rle_dec::<bool>(bytes)
}

fn delta_dec<T: hexane::DeltaValue>(bytes: &[u8]) -> Result<DeltaDecoder<'_, T>>
where
    T::Inner: ColumnValueRef,
{
    <<T::Inner as ColumnValueRef>::Encoding<Leb128> as ColumnEncoding>::validate_encoding(bytes)
        .map_err(|e| anyhow::anyhow!("corrupt delta column: {e}"))?;
    Ok(DeltaDecoder::<T>::new(bytes))
}

fn opt_delta_dec<T: hexane::DeltaValue>(bytes: &[u8]) -> Result<Option<DeltaDecoder<'_, T>>>
where
    T::Inner: ColumnValueRef,
{
    if bytes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(delta_dec::<T>(bytes)?))
    }
}

struct DecodedPacketParts {
    header: PacketHeader,
    tuple: Option<String>,
    raw: Option<RawInfo>,
    is_mtu_probe: Option<bool>,
    frames: Option<Vec<QuicFrame>>,
}

struct PacketColDec<'a> {
    prev_pn_by_path: HashMap<Option<u64>, i64>,
    packet_type: hexane::Decoder<'a, u64>,
    pn_delta: hexane::Decoder<'a, Option<i64>>,
    path_id: Option<hexane::Decoder<'a, Option<u64>>>,
    header_length: Option<hexane::Decoder<'a, Option<u64>>>,
    scid_id: Option<hexane::Decoder<'a, Option<u64>>>,
    dcid_id: Option<hexane::Decoder<'a, Option<u64>>>,
    tuple_matches_path: Option<hexane::Decoder<'a, bool>>,
    tuple_override: Option<hexane::Decoder<'a, Option<String>>>,
    raw_present: Option<hexane::Decoder<'a, bool>>,
    raw_length: Option<hexane::Decoder<'a, Option<u64>>>,
    raw_payload_length: Option<hexane::Decoder<'a, Option<u64>>>,
    is_mtu_probe: Option<hexane::Decoder<'a, u64>>,
    frame_count: hexane::Decoder<'a, Option<u64>>,
}

impl<'a> PacketColDec<'a> {
    fn new(c: &'a PacketCols) -> Result<Self> {
        Ok(Self {
            prev_pn_by_path: HashMap::new(),
            packet_type: rle_dec::<u64>(&c.packet_type)?,
            pn_delta: rle_dec::<Option<i64>>(&c.pn_delta)?,
            path_id: opt_rle_dec::<Option<u64>>(&c.path_id)?,
            header_length: opt_rle_dec::<Option<u64>>(&c.header_length)?,
            scid_id: opt_rle_dec::<Option<u64>>(&c.scid_id)?,
            dcid_id: opt_rle_dec::<Option<u64>>(&c.dcid_id)?,
            tuple_matches_path: opt_bool_dec(&c.tuple_matches_path)?,
            tuple_override: opt_rle_dec::<Option<String>>(&c.tuple_override)?,
            raw_present: opt_bool_dec(&c.raw_present)?,
            raw_length: opt_rle_dec::<Option<u64>>(&c.raw_length)?,
            raw_payload_length: opt_rle_dec::<Option<u64>>(&c.raw_payload_length)?,
            is_mtu_probe: opt_rle_dec::<u64>(&c.is_mtu_probe)?,
            frame_count: rle_dec::<Option<u64>>(&c.frame_count)?,
        })
    }

    fn next_parts(
        &mut self,
        cid_dict: &[String],
        frames_dec: &mut FrameColDec<'a>,
    ) -> Result<DecodedPacketParts> {
        let pt = packet_type_from_u64(self.packet_type.next().context("missing packet_type")?)?;
        let path_id = next_or_default(&mut self.path_id, None);
        let pn = match self.pn_delta.next().context("missing pn_delta")? {
            None => None,
            Some(delta) => {
                let prev = self.prev_pn_by_path.entry(path_id).or_insert(0);
                let cur = prev.checked_add(delta).context("pn_delta overflow")?;
                let cur_u = u64::try_from(cur).context("negative decoded pn")?;
                *prev = cur;
                Some(cur_u)
            }
        };
        let length = next_or_default(&mut self.header_length, None).map(|v| v as u16);
        let scid = match next_or_default(&mut self.scid_id, None) {
            None => None,
            Some(idx) => Some(
                cid_dict
                    .get(idx as usize)
                    .context("scid_id out of bounds")?
                    .clone(),
            ),
        };
        let dcid = match next_or_default(&mut self.dcid_id, None) {
            None => None,
            Some(idx) => Some(
                cid_dict
                    .get(idx as usize)
                    .context("dcid_id out of bounds")?
                    .clone(),
            ),
        };
        let tuple_matches = next_or_default(&mut self.tuple_matches_path, true);
        let tuple = if tuple_matches {
            path_id.map(|pid| format!("p{pid}"))
        } else {
            next_or_default(&mut self.tuple_override, None).map(str::to_owned)
        };
        let raw_present = next_or_default(&mut self.raw_present, false);
        let raw_length = next_or_default(&mut self.raw_length, None);
        let raw_payload_length = next_or_default(&mut self.raw_payload_length, None);
        let is_mtu_probe = match next_or_default(&mut self.is_mtu_probe, 0) {
            0 => None,
            1 => Some(false),
            2 => Some(true),
            other => bail!("invalid is_mtu_probe tag: {other}"),
        };
        let frames = match self.frame_count.next().context("missing frame_count")? {
            None => None,
            Some(n) => {
                let mut v = Vec::with_capacity((n as usize).min(1024));
                for _ in 0..n {
                    v.push(frames_dec.next_frame()?);
                }
                Some(v)
            }
        };

        let header = PacketHeader {
            packet_type: pt,
            packet_number: pn,
            path_id,
            length,
            scid,
            dcid,
            ..Default::default()
        };
        let raw = unpack_raw_len(raw_present, raw_length, raw_payload_length);
        Ok(DecodedPacketParts {
            header,
            tuple,
            raw,
            is_mtu_probe,
            frames,
        })
    }
}

struct FrameColDec<'a> {
    expected_stream_offset: HashMap<u64, i64>,
    kind: hexane::Decoder<'a, u64>,
    stream_id: hexane::Decoder<'a, u64>,
    stream_offset_gap: hexane::Decoder<'a, Option<i64>>,
    stream_fin: Option<hexane::Decoder<'a, u64>>,
    stream_raw_present: Option<hexane::Decoder<'a, bool>>,
    stream_raw_len: Option<hexane::Decoder<'a, Option<u64>>>,
    stream_raw_payload_len: Option<hexane::Decoder<'a, Option<u64>>>,
    ack_path_id: hexane::Decoder<'a, u64>,
    ack_delay_bits: Option<DeltaDecoder<'a, Option<u32>>>,
    ack_ect0: Option<DeltaDecoder<'a, Option<u64>>>,
    ack_ect1: Option<DeltaDecoder<'a, Option<u64>>>,
    ack_ce: Option<DeltaDecoder<'a, Option<u64>>>,
    ack_has_ranges: hexane::Decoder<'a, bool>,
    ack_range_count: hexane::Decoder<'a, u64>,
    ack_range_start: DeltaDecoder<'a, u64>,
    ack_range_len: hexane::Decoder<'a, u64>,
    padding_raw_present: Option<hexane::Decoder<'a, bool>>,
    padding_raw_len: Option<hexane::Decoder<'a, Option<u64>>>,
    padding_raw_payload_len: Option<hexane::Decoder<'a, Option<u64>>>,
    max_data_val: DeltaDecoder<'a, u64>,
    max_stream_id: hexane::Decoder<'a, u64>,
    max_stream_val: DeltaDecoder<'a, u64>,
    crypto_offset: DeltaDecoder<'a, u64>,
    crypto_raw_present: Option<hexane::Decoder<'a, bool>>,
    crypto_raw_len: Option<hexane::Decoder<'a, Option<u64>>>,
    crypto_raw_payload_len: Option<hexane::Decoder<'a, Option<u64>>>,
    dgram_raw_present: Option<hexane::Decoder<'a, bool>>,
    dgram_raw_len: Option<hexane::Decoder<'a, Option<u64>>>,
    dgram_raw_payload_len: Option<hexane::Decoder<'a, Option<u64>>>,
    path_challenge_bytes: Option<hexane::Decoder<'a, Option<Vec<u8>>>>,
    path_response_bytes: Option<hexane::Decoder<'a, Option<Vec<u8>>>>,
    ncid_path_id: hexane::Decoder<'a, u64>,
    ncid_seq: hexane::Decoder<'a, u64>,
    ncid_retire_prior_to: hexane::Decoder<'a, u64>,
    ncid_cid_len: Option<hexane::Decoder<'a, Option<u64>>>,
    ncid_cid_bytes: hexane::Decoder<'a, Vec<u8>>,
    ncid_reset_token_bytes: Option<hexane::Decoder<'a, Option<Vec<u8>>>>,
    fallback_json: hexane::Decoder<'a, String>,
}

impl<'a> FrameColDec<'a> {
    fn new(c: &'a FrameCols) -> Result<Self> {
        Ok(Self {
            expected_stream_offset: HashMap::new(),
            kind: rle_dec::<u64>(&c.kind)?,
            stream_id: rle_dec::<u64>(&c.stream_id)?,
            stream_offset_gap: rle_dec::<Option<i64>>(&c.stream_offset_gap)?,
            stream_fin: opt_rle_dec::<u64>(&c.stream_fin)?,
            stream_raw_present: opt_bool_dec(&c.stream_raw_present)?,
            stream_raw_len: opt_rle_dec::<Option<u64>>(&c.stream_raw_len)?,
            stream_raw_payload_len: opt_rle_dec::<Option<u64>>(&c.stream_raw_payload_len)?,
            ack_path_id: rle_dec::<u64>(&c.ack_path_id)?,
            ack_delay_bits: opt_delta_dec::<Option<u32>>(&c.ack_delay_bits)?,
            ack_ect0: opt_delta_dec::<Option<u64>>(&c.ack_ect0)?,
            ack_ect1: opt_delta_dec::<Option<u64>>(&c.ack_ect1)?,
            ack_ce: opt_delta_dec::<Option<u64>>(&c.ack_ce)?,
            ack_has_ranges: bool_dec(&c.ack_has_ranges)?,
            ack_range_count: rle_dec::<u64>(&c.ack_range_count)?,
            ack_range_start: delta_dec::<u64>(&c.ack_range_start)?,
            ack_range_len: rle_dec::<u64>(&c.ack_range_len)?,
            padding_raw_present: opt_bool_dec(&c.padding_raw_present)?,
            padding_raw_len: opt_rle_dec::<Option<u64>>(&c.padding_raw_len)?,
            padding_raw_payload_len: opt_rle_dec::<Option<u64>>(&c.padding_raw_payload_len)?,
            max_data_val: delta_dec::<u64>(&c.max_data_val)?,
            max_stream_id: rle_dec::<u64>(&c.max_stream_id)?,
            max_stream_val: delta_dec::<u64>(&c.max_stream_val)?,
            crypto_offset: delta_dec::<u64>(&c.crypto_offset)?,
            crypto_raw_present: opt_bool_dec(&c.crypto_raw_present)?,
            crypto_raw_len: opt_rle_dec::<Option<u64>>(&c.crypto_raw_len)?,
            crypto_raw_payload_len: opt_rle_dec::<Option<u64>>(&c.crypto_raw_payload_len)?,
            dgram_raw_present: opt_bool_dec(&c.dgram_raw_present)?,
            dgram_raw_len: opt_rle_dec::<Option<u64>>(&c.dgram_raw_len)?,
            dgram_raw_payload_len: opt_rle_dec::<Option<u64>>(&c.dgram_raw_payload_len)?,
            path_challenge_bytes: opt_rle_dec::<Option<Vec<u8>>>(&c.path_challenge_bytes)?,
            path_response_bytes: opt_rle_dec::<Option<Vec<u8>>>(&c.path_response_bytes)?,
            ncid_path_id: rle_dec::<u64>(&c.ncid_path_id)?,
            ncid_seq: rle_dec::<u64>(&c.ncid_seq)?,
            ncid_retire_prior_to: rle_dec::<u64>(&c.ncid_retire_prior_to)?,
            ncid_cid_len: opt_rle_dec::<Option<u64>>(&c.ncid_cid_len)?,
            ncid_cid_bytes: rle_dec::<Vec<u8>>(&c.ncid_cid_bytes)?,
            ncid_reset_token_bytes: opt_rle_dec::<Option<Vec<u8>>>(&c.ncid_reset_token_bytes)?,
            fallback_json: rle_dec::<String>(&c.fallback_json)?,
        })
    }

    fn next_ack_ranges(&mut self) -> Result<Option<Vec<AckRange>>> {
        let has = self.ack_has_ranges.next().context("missing ack_has_ranges")?;
        if !has {
            return Ok(None);
        }
        let n = self
            .ack_range_count
            .next()
            .context("missing ack_range_count")?;
        let mut ranges = Vec::with_capacity((n as usize).min(1024));
        for _ in 0..n {
            let start = self
                .ack_range_start
                .next()
                .context("missing ack_range_start")?;
            let len = self.ack_range_len.next().context("missing ack_range_len")?;
            let end = start.checked_add(len).context("ack_range overflow")?;
            ranges.push(AckRange::new(start, end));
        }
        Ok(Some(ranges))
    }

    fn next_frame(&mut self) -> Result<QuicFrame> {
        let kind = FrameKind::try_from(self.kind.next().context("missing frame kind")?)?;
        match kind {
            FrameKind::Stream => {
                let stream_id = self.stream_id.next().context("missing stream_id")?;
                let fin = match next_or_default(&mut self.stream_fin, 0) {
                    0 => None,
                    1 => Some(false),
                    2 => Some(true),
                    other => bail!("invalid stream_fin tag: {other}"),
                };
                let rp = next_or_default(&mut self.stream_raw_present, false);
                let rl = next_or_default(&mut self.stream_raw_len, None);
                let rpl = next_or_default(&mut self.stream_raw_payload_len, None);
                let offset = match self
                    .stream_offset_gap
                    .next()
                    .context("missing stream_offset_gap")?
                {
                    None => None,
                    Some(gap) => {
                        let expected = self.expected_stream_offset.entry(stream_id).or_insert(0);
                        let off_i = expected.checked_add(gap).context("stream_offset overflow")?;
                        let off_u = u64::try_from(off_i).context("negative stream_offset")?;
                        let advance = i64::try_from(rpl.or(rl).unwrap_or(0)).unwrap_or(i64::MAX);
                        *expected = off_i.saturating_add(advance);
                        Some(off_u)
                    }
                };
                Ok(QuicFrame::Stream {
                    stream_id,
                    offset,
                    fin,
                    raw: unpack_boxed_raw_len(rp, rl, rpl),
                })
            }
            FrameKind::Ack => {
                let ack_delay = next_or_default(&mut self.ack_delay_bits, None).map(f32::from_bits);
                let ect0 = next_or_default(&mut self.ack_ect0, None);
                let ect1 = next_or_default(&mut self.ack_ect1, None);
                let ce = next_or_default(&mut self.ack_ce, None);
                let acked_ranges = self.next_ack_ranges()?;
                Ok(QuicFrame::Ack {
                    ack_delay,
                    acked_ranges,
                    ect1,
                    ect0,
                    ce,
                    raw: None,
                })
            }
            FrameKind::PathAck => {
                let path_id = self.ack_path_id.next().context("missing ack_path_id")?;
                let ack_delay = next_or_default(&mut self.ack_delay_bits, None).map(f32::from_bits);
                let ect0 = next_or_default(&mut self.ack_ect0, None);
                let ect1 = next_or_default(&mut self.ack_ect1, None);
                let ce = next_or_default(&mut self.ack_ce, None);
                let acked_ranges = self.next_ack_ranges()?;
                Ok(QuicFrame::PathAck {
                    path_id,
                    ack_delay,
                    acked_ranges,
                    ect1,
                    ect0,
                    ce,
                    raw: None,
                })
            }
            FrameKind::Padding => {
                let rp = next_or_default(&mut self.padding_raw_present, false);
                let rl = next_or_default(&mut self.padding_raw_len, None);
                let rpl = next_or_default(&mut self.padding_raw_payload_len, None);
                Ok(QuicFrame::Padding {
                    raw: unpack_boxed_raw_len(rp, rl, rpl),
                })
            }
            FrameKind::Ping => Ok(QuicFrame::Ping { raw: None }),
            FrameKind::ImmediateAck => Ok(QuicFrame::ImmediateAck { raw: None }),
            FrameKind::MaxData => Ok(QuicFrame::MaxData {
                maximum: self.max_data_val.next().context("missing max_data_val")?,
                raw: None,
            }),
            FrameKind::MaxStreamData => Ok(QuicFrame::MaxStreamData {
                stream_id: self.max_stream_id.next().context("missing max_stream_id")?,
                maximum: self
                    .max_stream_val
                    .next()
                    .context("missing max_stream_val")?,
                raw: None,
            }),
            FrameKind::Crypto => {
                let offset = self.crypto_offset.next().context("missing crypto_offset")?;
                let rp = next_or_default(&mut self.crypto_raw_present, false);
                let rl = next_or_default(&mut self.crypto_raw_len, None);
                let rpl = next_or_default(&mut self.crypto_raw_payload_len, None);
                Ok(QuicFrame::Crypto {
                    offset,
                    raw: unpack_boxed_raw_len(rp, rl, rpl),
                })
            }
            FrameKind::Datagram => {
                let rp = next_or_default(&mut self.dgram_raw_present, false);
                let rl = next_or_default(&mut self.dgram_raw_len, None);
                let rpl = next_or_default(&mut self.dgram_raw_payload_len, None);
                Ok(QuicFrame::Datagram {
                    raw: unpack_boxed_raw_len(rp, rl, rpl),
                })
            }
            FrameKind::PathChallenge => Ok(QuicFrame::PathChallenge {
                data: next_or_default(&mut self.path_challenge_bytes, None)
                    .map(|b| format!("PATH_CHALLENGE({})", encode_lower_hex(b))),
                raw: None,
            }),
            FrameKind::PathResponse => Ok(QuicFrame::PathResponse {
                data: next_or_default(&mut self.path_response_bytes, None)
                    .map(|b| format!("PATH_RESPONSE({})", encode_lower_hex(b))),
                raw: None,
            }),
            FrameKind::NewConnectionId => {
                let sequence_number = self.ncid_seq.next().context("missing ncid_seq")?;
                let retire_prior_to = self
                    .ncid_retire_prior_to
                    .next()
                    .context("missing ncid_retire_prior_to")?;
                let connection_id_length =
                    next_or_default(&mut self.ncid_cid_len, None).map(|v| v as u8);
                let cid_bytes = self
                    .ncid_cid_bytes
                    .next()
                    .context("missing ncid_cid_bytes")?;
                let reset_token =
                    next_or_default(&mut self.ncid_reset_token_bytes, None).map(encode_lower_hex);
                Ok(QuicFrame::NewConnectionId {
                    sequence_number,
                    retire_prior_to,
                    connection_id_length,
                    connection_id: encode_lower_hex(cid_bytes),
                    stateless_reset_token: reset_token,
                    raw: None,
                })
            }
            FrameKind::PathNewConnectionId => {
                let path_id = self.ncid_path_id.next().context("missing ncid_path_id")?;
                let sequence_number = self.ncid_seq.next().context("missing ncid_seq")?;
                let retire_prior_to = self
                    .ncid_retire_prior_to
                    .next()
                    .context("missing ncid_retire_prior_to")?;
                let connection_id_length =
                    next_or_default(&mut self.ncid_cid_len, None).map(|v| v as u8);
                let cid_bytes = self
                    .ncid_cid_bytes
                    .next()
                    .context("missing ncid_cid_bytes")?;
                let reset_token =
                    next_or_default(&mut self.ncid_reset_token_bytes, None).map(encode_lower_hex);
                Ok(QuicFrame::PathNewConnectionId {
                    path_id,
                    sequence_number,
                    retire_prior_to,
                    connection_id_length,
                    connection_id: encode_lower_hex(cid_bytes),
                    stateless_reset_token: reset_token,
                    raw: None,
                })
            }
            FrameKind::FallbackRaw => {
                let raw = self.fallback_json.next().context("missing fallback_json")?;
                serde_json::from_str(raw).context("deserialize fallback QuicFrame")
            }
        }
    }
}

/// Decodes an [`EncodedChunk`] back into raw qlog JSON event strings (one per event,
/// without `0x1e` prefix or trailing `\n`).
pub fn decode_chunk_to_json_lines(chunk: &EncodedChunk) -> Result<Vec<String>> {
    let mut time_us = delta_dec::<i64>(&chunk.time_us)?;
    let mut time_exact_bits = opt_rle_dec::<Option<u64>>(&chunk.time_exact_bits)?;
    let mut event_tag = rle_dec::<u64>(&chunk.event_tag)?;

    let mut sent = PacketColDec::new(&chunk.sent)?;
    let mut recv = PacketColDec::new(&chunk.recv)?;
    let mut frames = FrameColDec::new(&chunk.frames)?;

    let mut m_tuple = opt_rle_dec::<Option<String>>(&chunk.metrics.tuple_id)?;
    let mut m_path_id = opt_rle_dec::<Option<u64>>(&chunk.metrics.path_id)?;
    let mut m_min_rtt = opt_delta_dec::<Option<u32>>(&chunk.metrics.min_rtt_bits)?;
    let mut m_smoothed_rtt = opt_delta_dec::<Option<u32>>(&chunk.metrics.smoothed_rtt_bits)?;
    let mut m_latest_rtt = opt_delta_dec::<Option<u32>>(&chunk.metrics.latest_rtt_bits)?;
    let mut m_rtt_var = opt_delta_dec::<Option<u32>>(&chunk.metrics.rtt_variance_bits)?;
    let mut m_pto = opt_rle_dec::<Option<u64>>(&chunk.metrics.pto_count)?;
    let mut m_cwnd = opt_delta_dec::<Option<u64>>(&chunk.metrics.congestion_window)?;
    let mut m_bif = opt_delta_dec::<Option<u64>>(&chunk.metrics.bytes_in_flight)?;
    let mut m_ssthresh = opt_rle_dec::<Option<u64>>(&chunk.metrics.ssthresh)?;
    let mut m_pif = opt_delta_dec::<Option<u64>>(&chunk.metrics.packets_in_flight)?;
    let mut m_pacing = opt_delta_dec::<Option<u64>>(&chunk.metrics.pacing_rate)?;

    let mut t_path_id = rle_dec::<u64>(&chunk.timers.path_id)?;
    let mut t_delta_xor = opt_rle_dec::<u32>(&chunk.timers.delta_xor)?;
    let mut t_tuple = rle_dec::<String>(&chunk.timers.tuple_id)?;
    let mut t_prev_delta: HashMap<Option<&str>, u32> = HashMap::new();

    let mut l_tuple = opt_rle_dec::<Option<String>>(&chunk.lost.tuple_id)?;
    let mut l_pt = rle_dec::<u64>(&chunk.lost.packet_type)?;
    let mut l_pn = delta_dec::<Option<u64>>(&chunk.lost.pn)?;
    let mut l_len = opt_rle_dec::<Option<u64>>(&chunk.lost.length)?;
    let mut l_trig = opt_rle_dec::<Option<u64>>(&chunk.lost.trigger)?;

    let mut fallback = rle_dec::<String>(&chunk.fallback_raw_json)?;

    let mut out = Vec::with_capacity((chunk.event_count as usize).min(65_536));

    for _ in 0..chunk.event_count {
        let us = time_us.next().context("missing time_us")?;
        let exact = next_or_default(&mut time_exact_bits, None);
        let time = match exact {
            Some(bits) => f64::from_bits(bits),
            None => (us as f64) / 1000.0,
        };
        let tag = event_tag.next().context("missing event_tag")?;

        match tag {
            TAG_FALLBACK_RAW => {
                let raw = fallback.next().context("missing fallback_raw_json")?;
                out.push(raw.to_owned());
            }
            TAG_PACKET_SENT => {
                let p = sent.next_parts(&chunk.cid_dict, &mut frames)?;
                let mut ev = Event::with_time(
                    time,
                    EventData::QuicPacketSent(PacketSent {
                        header: p.header,
                        raw: p.raw,
                        is_mtu_probe_packet: p.is_mtu_probe,
                        frames: p.frames,
                        ..Default::default()
                    }),
                );
                ev.tuple = p.tuple;
                out.push(serde_json::to_string(&ev)?);
            }
            TAG_PACKET_RECEIVED => {
                let p = recv.next_parts(&chunk.cid_dict, &mut frames)?;
                let mut ev = Event::with_time(
                    time,
                    EventData::QuicPacketReceived(PacketReceived {
                        header: p.header,
                        raw: p.raw,
                        frames: p.frames,
                        ..Default::default()
                    }),
                );
                ev.tuple = p.tuple;
                out.push(serde_json::to_string(&ev)?);
            }
            TAG_METRICS_UPDATED => {
                let tuple = next_or_default(&mut m_tuple, None).map(str::to_owned);
                let m = RecoveryMetricsUpdated {
                    ex_data: Default::default(),
                    path_id: next_or_default(&mut m_path_id, None),
                    min_rtt: next_or_default(&mut m_min_rtt, None).map(f32::from_bits),
                    smoothed_rtt: next_or_default(&mut m_smoothed_rtt, None).map(f32::from_bits),
                    latest_rtt: next_or_default(&mut m_latest_rtt, None).map(f32::from_bits),
                    rtt_variance: next_or_default(&mut m_rtt_var, None).map(f32::from_bits),
                    pto_count: next_or_default(&mut m_pto, None).map(|v| v as u16),
                    congestion_window: next_or_default(&mut m_cwnd, None),
                    bytes_in_flight: next_or_default(&mut m_bif, None),
                    ssthresh: next_or_default(&mut m_ssthresh, None),
                    packets_in_flight: next_or_default(&mut m_pif, None),
                    pacing_rate: next_or_default(&mut m_pacing, None),
                };
                let mut ev = Event::with_time(time, EventData::QuicMetricsUpdated(m));
                ev.tuple = tuple;
                out.push(serde_json::to_string(&ev)?);
            }
            TAG_PACKET_LOST => {
                let tuple = next_or_default(&mut l_tuple, None).map(str::to_owned);
                let pt = packet_type_from_u64(l_pt.next().context("missing lost packet_type")?)?;
                let pn = l_pn.next().context("missing lost pn")?;
                let length = next_or_default(&mut l_len, None).map(|v| v as u16);
                let trigger = lost_trigger_from_opt_u64(next_or_default(&mut l_trig, None))?;
                let l = PacketLost {
                    header: Some(PacketHeader {
                        packet_type: pt,
                        packet_number: pn,
                        length,
                        ..Default::default()
                    }),
                    frames: None,
                    is_mtu_probe_packet: None,
                    trigger,
                };
                let mut ev = Event::with_time(time, EventData::QuicPacketLost(l));
                ev.tuple = tuple;
                out.push(serde_json::to_string(&ev)?);
            }
            timer_tag => {
                let idx = (timer_tag - TAG_TIMER_BASE) as usize;
                let def = chunk
                    .timer_dict
                    .get(idx)
                    .with_context(|| format!("timer_dict index {idx} out of bounds"))?;
                let path_id = if def.has_path_id {
                    Some(t_path_id.next().context("missing timer path_id")?)
                } else {
                    None
                };
                let delta = if def.has_delta {
                    let x = next_or_default(&mut t_delta_xor, 0);
                    let prev = t_prev_delta.entry(def.timer_type.as_deref()).or_insert(0);
                    let bits = *prev ^ x;
                    *prev = bits;
                    Some(f32::from_bits(bits))
                } else {
                    None
                };
                let tuple = if def.has_tuple {
                    Some(t_tuple.next().context("missing timer tuple")?.to_owned())
                } else {
                    None
                };
                let timer_type = match def.timer_type.as_deref() {
                    None => None,
                    Some(s) => Some(timer_type_from_str(s)?),
                };
                let t = TimerUpdated {
                    path_id,
                    timer_type,
                    timer_id: None,
                    packet_number_space: None,
                    event_type: timer_event_from_u8(def.event_type)?,
                    delta,
                };
                let mut ev = Event::with_time(time, EventData::QuicTimerUpdated(t));
                ev.tuple = tuple;
                out.push(serde_json::to_string(&ev)?);
            }
        }
    }

    Ok(out)
}
