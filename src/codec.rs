//! Lossless qlog JSON-SEQ <-> hexane columnar chunk encoder/decoder.
//!
//! High-frequency qlog events emitted by `noq-proto` (`PacketSent`, `PacketReceived`,
//! `MetricsUpdated`, `TimerUpdated`, `PacketLost`) and their hot frames (`Stream`, `Ack`,
//! `PathAck`, `Padding`, `Ping`, `MaxData`, `MaxStreamData`, `Crypto`, `Datagram`,
//! `PathChallenge`, `PathResponse`) are decomposed into typed `hexane` streaming columns
//! (delta + RLE + LEB128).
//!
//! Any rare event/frame variant or uncommon optional field falls back verbatim to a
//! JSON string column, guaranteeing 100% lossless round-trip for every valid qlog event.

use std::borrow::Cow;

use anyhow::{Context, Result, bail};
use hexane::{DeltaDecoder, DeltaEncoder, Encoder};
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
pub const CHUNK_FORMAT_VERSION: u8 = 1;

/// ASCII Record Separator prefix used by qlog JSON-SEQ (RFC 7464).
pub const JSON_SEQ_RS: u8 = 0x1e;

#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventKind {
    PacketSent = 0,
    PacketReceived = 1,
    MetricsUpdated = 2,
    TimerUpdated = 3,
    PacketLost = 4,
    FallbackRaw = 5,
}

impl TryFrom<u64> for EventKind {
    type Error = anyhow::Error;
    fn try_from(v: u64) -> Result<Self> {
        match v {
            0 => Ok(Self::PacketSent),
            1 => Ok(Self::PacketReceived),
            2 => Ok(Self::MetricsUpdated),
            3 => Ok(Self::TimerUpdated),
            4 => Ok(Self::PacketLost),
            5 => Ok(Self::FallbackRaw),
            other => bail!("unknown EventKind tag: {other}"),
        }
    }
}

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
    FallbackRaw = 11,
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
            11 => Ok(Self::FallbackRaw),
            other => bail!("unknown FrameKind tag: {other}"),
        }
    }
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

fn timer_event_to_u64(te: &TimerEventType) -> u64 {
    match te {
        TimerEventType::Set => 0,
        TimerEventType::Expired => 1,
        TimerEventType::Cancelled => 2,
        TimerEventType::Unknown => 3,
    }
}

fn timer_event_from_u64(v: u64) -> Result<TimerEventType> {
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

/// Checks whether a `PacketHeader` only uses the standard hot fields we encode in columns.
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

/// Serialized columnar payload for one packet direction (sent or received).
#[derive(Debug, Default, Serialize, Deserialize)]
struct PacketCols {
    count: u32,
    packet_type: Vec<u8>,
    pn: Vec<u8>,
    path_id: Vec<u8>,
    header_length: Vec<u8>,
    scid: Vec<u8>,
    dcid: Vec<u8>,
    raw_present: Vec<u8>,
    raw_length: Vec<u8>,
    raw_payload_length: Vec<u8>,
    is_mtu_probe: Vec<u8>,
    /// `None` means `frames: None`; `Some(n)` means `frames: Some(vec of len n)`.
    frame_count: Vec<u8>,
}

/// Serialized columnar payload for the flat frames table shared across packets in a chunk.
#[derive(Debug, Default, Serialize, Deserialize)]
struct FrameCols {
    count: u32,
    kind: Vec<u8>,
    // Stream
    stream_id: Vec<u8>,
    stream_offset: Vec<u8>,
    stream_fin: Vec<u8>,
    stream_raw_present: Vec<u8>,
    stream_raw_len: Vec<u8>,
    stream_raw_payload_len: Vec<u8>,
    // Ack & PathAck
    ack_path_id: Vec<u8>,
    ack_delay_bits: Vec<u8>,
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
    // PathChallenge / PathResponse
    path_challenge_data: Vec<u8>,
    path_response_data: Vec<u8>,
    // Rare frame fallback JSON
    fallback_json: Vec<u8>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct MetricsCols {
    count: u32,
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
    count: u32,
    path_id: Vec<u8>,
    timer_type: Vec<u8>,
    event_type: Vec<u8>,
    delta_bits: Vec<u8>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct LostCols {
    count: u32,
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
    // Master event stream
    time_us: Vec<u8>,
    time_exact_bits: Vec<u8>,
    event_kind: Vec<u8>,
    tuple_id: Vec<u8>,
    // Sub-tables
    sent: PacketCols,
    recv: PacketCols,
    frames: FrameCols,
    metrics: MetricsCols,
    timers: TimerCols,
    lost: LostCols,
    fallback_raw_json: Vec<u8>,
}

/// Streaming builder for a single packet direction's columns.
struct PacketColEnc {
    count: u32,
    packet_type: Encoder<'static, u64>,
    pn: DeltaEncoder<'static, Option<u64>>,
    path_id: Encoder<'static, Option<u64>>,
    header_length: Encoder<'static, Option<u64>>,
    scid: Encoder<'static, Option<String>>,
    dcid: Encoder<'static, Option<String>>,
    raw_present: Encoder<'static, bool>,
    raw_length: Encoder<'static, Option<u64>>,
    raw_payload_length: Encoder<'static, Option<u64>>,
    /// 0 = None, 1 = Some(false), 2 = Some(true)
    is_mtu_probe: Encoder<'static, u64>,
    frame_count: Encoder<'static, Option<u64>>,
}

impl Default for PacketColEnc {
    fn default() -> Self {
        Self {
            count: 0,
            packet_type: Default::default(),
            pn: DeltaEncoder::new(),
            path_id: Default::default(),
            header_length: Default::default(),
            scid: Default::default(),
            dcid: Default::default(),
            raw_present: Default::default(),
            raw_length: Default::default(),
            raw_payload_length: Default::default(),
            is_mtu_probe: Default::default(),
            frame_count: Default::default(),
        }
    }
}

impl PacketColEnc {
    fn push(
        &mut self,
        header: &PacketHeader,
        raw: &Option<RawInfo>,
        is_mtu_probe: Option<bool>,
        frames: Option<&[QuicFrame]>,
        frame_enc: &mut FrameColEnc,
    ) -> Result<()> {
        self.count += 1;
        self.packet_type.append(packet_type_to_u64(&header.packet_type));
        self.pn.append(header.packet_number);
        self.path_id.append(header.path_id);
        self.header_length.append(header.length.map(u64::from));
        self.scid.append_owned(header.scid.clone());
        self.dcid.append_owned(header.dcid.clone());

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
        let mut scid = Vec::new();
        self.scid.save_to_unless(&mut scid, None);
        let mut dcid = Vec::new();
        self.dcid.save_to_unless(&mut dcid, None);
        let mut raw_present = Vec::new();
        self.raw_present.save_to_unless(&mut raw_present, false);
        let mut raw_length = Vec::new();
        self.raw_length.save_to_unless(&mut raw_length, None);
        let mut raw_payload_length = Vec::new();
        self.raw_payload_length.save_to_unless(&mut raw_payload_length, None);
        let mut is_mtu_probe = Vec::new();
        self.is_mtu_probe.save_to_unless(&mut is_mtu_probe, 0);
        let mut path_id = Vec::new();
        self.path_id.save_to_unless(&mut path_id, None);
        let mut header_length = Vec::new();
        self.header_length.save_to_unless(&mut header_length, None);

        PacketCols {
            count: self.count,
            packet_type: self.packet_type.save(),
            pn: self.pn.save(),
            path_id,
            header_length,
            scid,
            dcid,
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
    kind: Encoder<'static, u64>,
    // Stream
    stream_id: Encoder<'static, u64>,
    stream_offset: DeltaEncoder<'static, Option<u64>>,
    /// 0 = None, 1 = Some(false), 2 = Some(true)
    stream_fin: Encoder<'static, u64>,
    stream_raw_present: Encoder<'static, bool>,
    stream_raw_len: Encoder<'static, Option<u64>>,
    stream_raw_payload_len: Encoder<'static, Option<u64>>,
    // Ack & PathAck
    ack_path_id: Encoder<'static, u64>,
    ack_delay_bits: DeltaEncoder<'static, Option<u32>>,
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
    // PathChallenge / PathResponse
    path_challenge_data: Encoder<'static, Option<String>>,
    path_response_data: Encoder<'static, Option<String>>,
    // Fallback
    fallback_json: Encoder<'static, String>,
}

impl Default for FrameColEnc {
    fn default() -> Self {
        Self {
            count: 0,
            kind: Default::default(),
            stream_id: Default::default(),
            stream_offset: DeltaEncoder::new(),
            stream_fin: Default::default(),
            stream_raw_present: Default::default(),
            stream_raw_len: Default::default(),
            stream_raw_payload_len: Default::default(),
            ack_path_id: Default::default(),
            ack_delay_bits: DeltaEncoder::new(),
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
            path_challenge_data: Default::default(),
            path_response_data: Default::default(),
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
                self.stream_offset.append(*offset);
                self.stream_fin.append(match fin {
                    None => 0,
                    Some(false) => 1,
                    Some(true) => 2,
                });
                let (rl, rpl, rp) = pack_boxed_raw_len(raw);
                self.stream_raw_present.append(rp);
                self.stream_raw_len.append(rl);
                self.stream_raw_payload_len.append(rpl);
            }
            QuicFrame::Ack {
                ack_delay,
                acked_ranges,
                ect1: None,
                ect0: None,
                ce: None,
                raw: None,
            } if acked_ranges
                .as_deref()
                .is_none_or(|rs| rs.iter().all(|r| r.start <= i64::MAX as u64)) =>
            {
                self.kind.append(FrameKind::Ack as u64);
                self.ack_delay_bits.append(ack_delay.map(f32::to_bits));
                self.push_ack_ranges(acked_ranges.as_deref());
            }
            QuicFrame::PathAck {
                path_id,
                ack_delay,
                acked_ranges,
                ect1: None,
                ect0: None,
                ce: None,
                raw: None,
            } if acked_ranges
                .as_deref()
                .is_none_or(|rs| rs.iter().all(|r| r.start <= i64::MAX as u64)) =>
            {
                self.kind.append(FrameKind::PathAck as u64);
                self.ack_path_id.append(*path_id);
                self.ack_delay_bits.append(ack_delay.map(f32::to_bits));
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
            QuicFrame::PathChallenge { data, raw: None } => {
                self.kind.append(FrameKind::PathChallenge as u64);
                self.path_challenge_data.append_owned(data.clone());
            }
            QuicFrame::PathResponse { data, raw: None } => {
                self.kind.append(FrameKind::PathResponse as u64);
                self.path_response_data.append_owned(data.clone());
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
        self.stream_raw_present.save_to_unless(&mut stream_raw_present, false);
        let mut stream_raw_len = Vec::new();
        self.stream_raw_len.save_to_unless(&mut stream_raw_len, None);
        let mut stream_raw_payload_len = Vec::new();
        self.stream_raw_payload_len
            .save_to_unless(&mut stream_raw_payload_len, None);
        let mut ack_delay_bits = Vec::new();
        self.ack_delay_bits.save_to_unless(&mut ack_delay_bits, None);
        let mut padding_raw_present = Vec::new();
        self.padding_raw_present
            .save_to_unless(&mut padding_raw_present, false);
        let mut padding_raw_len = Vec::new();
        self.padding_raw_len.save_to_unless(&mut padding_raw_len, None);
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
        let mut path_challenge_data = Vec::new();
        self.path_challenge_data
            .save_to_unless(&mut path_challenge_data, None);
        let mut path_response_data = Vec::new();
        self.path_response_data
            .save_to_unless(&mut path_response_data, None);

        FrameCols {
            count: self.count,
            kind: self.kind.save(),
            stream_id: self.stream_id.save(),
            stream_offset: self.stream_offset.save(),
            stream_fin,
            stream_raw_present,
            stream_raw_len,
            stream_raw_payload_len,
            ack_path_id: self.ack_path_id.save(),
            ack_delay_bits,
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
            path_challenge_data,
            path_response_data,
            fallback_json: self.fallback_json.save(),
        }
    }
}

struct MetricsColEnc {
    count: u32,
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
    fn push(&mut self, m: &RecoveryMetricsUpdated) {
        self.count += 1;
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
        let mut path_id = Vec::new();
        self.path_id.save_to_unless(&mut path_id, None);
        let mut min_rtt_bits = Vec::new();
        self.min_rtt_bits.save_to_unless(&mut min_rtt_bits, None);
        let mut smoothed_rtt_bits = Vec::new();
        self.smoothed_rtt_bits
            .save_to_unless(&mut smoothed_rtt_bits, None);
        let mut latest_rtt_bits = Vec::new();
        self.latest_rtt_bits.save_to_unless(&mut latest_rtt_bits, None);
        let mut rtt_variance_bits = Vec::new();
        self.rtt_variance_bits
            .save_to_unless(&mut rtt_variance_bits, None);
        let mut pto_count = Vec::new();
        self.pto_count.save_to_unless(&mut pto_count, None);
        let mut congestion_window = Vec::new();
        self.congestion_window
            .save_to_unless(&mut congestion_window, None);
        let mut bytes_in_flight = Vec::new();
        self.bytes_in_flight.save_to_unless(&mut bytes_in_flight, None);
        let mut ssthresh = Vec::new();
        self.ssthresh.save_to_unless(&mut ssthresh, None);
        let mut packets_in_flight = Vec::new();
        self.packets_in_flight
            .save_to_unless(&mut packets_in_flight, None);
        let mut pacing_rate = Vec::new();
        self.pacing_rate.save_to_unless(&mut pacing_rate, None);

        MetricsCols {
            count: self.count,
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
    count: u32,
    path_id: Encoder<'static, Option<u64>>,
    timer_type: Encoder<'static, Option<String>>,
    event_type: Encoder<'static, u64>,
    delta_bits: Encoder<'static, Option<u32>>,
}

impl TimerColEnc {
    fn push(&mut self, t: &TimerUpdated) {
        self.count += 1;
        self.path_id.append(t.path_id);
        self.timer_type
            .append_owned(t.timer_type.as_ref().map(|tt| timer_type_to_str(tt).into_owned()));
        self.event_type.append(timer_event_to_u64(&t.event_type));
        self.delta_bits.append(t.delta.map(f32::to_bits));
    }

    fn finish(self) -> TimerCols {
        let mut path_id = Vec::new();
        self.path_id.save_to_unless(&mut path_id, None);
        let mut timer_type = Vec::new();
        self.timer_type.save_to_unless(&mut timer_type, None);
        let mut delta_bits = Vec::new();
        self.delta_bits.save_to_unless(&mut delta_bits, None);

        TimerCols {
            count: self.count,
            path_id,
            timer_type,
            event_type: self.event_type.save(),
            delta_bits,
        }
    }
}

struct LostColEnc {
    count: u32,
    packet_type: Encoder<'static, u64>,
    pn: DeltaEncoder<'static, Option<u64>>,
    length: Encoder<'static, Option<u64>>,
    trigger: Encoder<'static, Option<u64>>,
}

impl Default for LostColEnc {
    fn default() -> Self {
        Self {
            count: 0,
            packet_type: Default::default(),
            pn: DeltaEncoder::new(),
            length: Default::default(),
            trigger: Default::default(),
        }
    }
}

impl LostColEnc {
    fn push(&mut self, h: &PacketHeader, trigger: Option<&PacketLostTrigger>) {
        self.count += 1;
        self.packet_type.append(packet_type_to_u64(&h.packet_type));
        self.pn.append(h.packet_number);
        self.length.append(h.length.map(u64::from));
        self.trigger.append(lost_trigger_to_opt_u64(trigger));
    }

    fn finish(self) -> LostCols {
        let mut length = Vec::new();
        self.length.save_to_unless(&mut length, None);
        let mut trigger = Vec::new();
        self.trigger.save_to_unless(&mut trigger, None);
        LostCols {
            count: self.count,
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
    event_kind: Encoder<'static, u64>,
    tuple_id: Encoder<'static, Option<String>>,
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
            event_kind: Default::default(),
            tuple_id: Default::default(),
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
                // Unknown or future qlog event that `n0-qlog` couldn't deserialize:
                // still preserve it verbatim so transcoding never drops data.
                let val: serde_json::Value =
                    serde_json::from_str(json).context("invalid JSON in qlog event")?;
                let time = val.get("time").and_then(|t| t.as_f64()).unwrap_or(0.0);
                self.record_time(time);
                self.event_kind.append(EventKind::FallbackRaw as u64);
                self.tuple_id.append(None);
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
                    self.event_kind.append(EventKind::PacketSent as u64);
                    self.tuple_id.append_owned(ev.tuple.clone());
                    self.sent.push(
                        &p.header,
                        &p.raw,
                        p.is_mtu_probe_packet,
                        p.frames.as_deref(),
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
                    self.event_kind.append(EventKind::PacketReceived as u64);
                    self.tuple_id.append_owned(ev.tuple.clone());
                    self.recv.push(
                        &p.header,
                        &p.raw,
                        None,
                        p.frames.as_deref(),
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
                    self.event_kind.append(EventKind::MetricsUpdated as u64);
                    self.tuple_id.append_owned(ev.tuple.clone());
                    self.metrics.push(m);
                    return Ok(());
                }
                EventData::QuicTimerUpdated(t)
                    if t.timer_id.is_none() && t.packet_number_space.is_none() =>
                {
                    self.event_kind.append(EventKind::TimerUpdated as u64);
                    self.tuple_id.append_owned(ev.tuple.clone());
                    self.timers.push(t);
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
                    self.event_kind.append(EventKind::PacketLost as u64);
                    self.tuple_id.append_owned(ev.tuple.clone());
                    self.lost.push(h, l.trigger.as_ref());
                    return Ok(());
                }
                _ => {}
            }
        }

        // Lossless fallback for rare/complex events (ConnectionStarted, ParametersSet,
        // TupleAssigned, or anything with ex_data / uncommon fields).
        self.event_kind.append(EventKind::FallbackRaw as u64);
        self.tuple_id.append(None);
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
        let mut tuple_id = Vec::new();
        self.tuple_id.save_to_unless(&mut tuple_id, None);

        EncodedChunk {
            version: CHUNK_FORMAT_VERSION,
            event_count: self.event_count,
            start_time_us: self.start_time_us,
            end_time_us: self.end_time_us,
            time_us: self.time_us.save(),
            time_exact_bits,
            event_kind: self.event_kind.save(),
            tuple_id,
            sent: self.sent.finish(),
            recv: self.recv.finish(),
            frames: self.frames.finish(),
            metrics: self.metrics.finish(),
            timers: self.timers.finish(),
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

/// Helper for decoding columns that may have been omitted via `save_to_unless`.
fn next_or_default<T, I: Iterator<Item = T>>(iter: &mut Option<I>, default: T) -> T {
    match iter {
        Some(it) => it.next().unwrap_or(default),
        None => default,
    }
}

fn opt_rle_dec<'a, T: hexane::RleValue>(
    bytes: &'a [u8],
) -> Option<hexane::Decoder<'a, T>> {
    if bytes.is_empty() {
        None
    } else {
        Some(hexane::decoder::<T>(bytes))
    }
}

fn opt_bool_dec(bytes: &[u8]) -> Option<hexane::Decoder<'_, bool>> {
    if bytes.is_empty() {
        None
    } else {
        Some(hexane::decoder::<bool>(bytes))
    }
}

fn opt_delta_dec<T: hexane::DeltaValue>(bytes: &[u8]) -> Option<DeltaDecoder<'_, T>> {
    if bytes.is_empty() {
        None
    } else {
        Some(DeltaDecoder::<T>::new(bytes))
    }
}

struct PacketColDec<'a> {
    packet_type: hexane::Decoder<'a, u64>,
    pn: DeltaDecoder<'a, Option<u64>>,
    path_id: Option<hexane::Decoder<'a, Option<u64>>>,
    header_length: Option<hexane::Decoder<'a, Option<u64>>>,
    scid: Option<hexane::Decoder<'a, Option<String>>>,
    dcid: Option<hexane::Decoder<'a, Option<String>>>,
    raw_present: Option<hexane::Decoder<'a, bool>>,
    raw_length: Option<hexane::Decoder<'a, Option<u64>>>,
    raw_payload_length: Option<hexane::Decoder<'a, Option<u64>>>,
    is_mtu_probe: Option<hexane::Decoder<'a, u64>>,
    frame_count: hexane::Decoder<'a, Option<u64>>,
}

struct DecodedPacketParts {
    header: PacketHeader,
    raw: Option<RawInfo>,
    is_mtu_probe: Option<bool>,
    frames: Option<Vec<QuicFrame>>,
}

impl<'a> PacketColDec<'a> {
    fn new(c: &'a PacketCols) -> Self {
        Self {
            packet_type: hexane::decoder::<u64>(&c.packet_type),
            pn: DeltaDecoder::<Option<u64>>::new(&c.pn),
            path_id: opt_rle_dec::<Option<u64>>(&c.path_id),
            header_length: opt_rle_dec::<Option<u64>>(&c.header_length),
            scid: opt_rle_dec::<Option<String>>(&c.scid),
            dcid: opt_rle_dec::<Option<String>>(&c.dcid),
            raw_present: opt_bool_dec(&c.raw_present),
            raw_length: opt_rle_dec::<Option<u64>>(&c.raw_length),
            raw_payload_length: opt_rle_dec::<Option<u64>>(&c.raw_payload_length),
            is_mtu_probe: opt_rle_dec::<u64>(&c.is_mtu_probe),
            frame_count: hexane::decoder::<Option<u64>>(&c.frame_count),
        }
    }

    fn next_parts(&mut self, frames_dec: &mut FrameColDec<'a>) -> Result<DecodedPacketParts> {
        let pt = packet_type_from_u64(self.packet_type.next().context("missing packet_type")?)?;
        let pn = self.pn.next().context("missing pn")?;
        let path_id = next_or_default(&mut self.path_id, None);
        let length = next_or_default(&mut self.header_length, None).map(|v| v as u16);
        let scid = next_or_default(&mut self.scid, None).map(str::to_owned);
        let dcid = next_or_default(&mut self.dcid, None).map(str::to_owned);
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
                let mut v = Vec::with_capacity(n as usize);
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
            raw,
            is_mtu_probe,
            frames,
        })
    }
}

struct FrameColDec<'a> {
    kind: hexane::Decoder<'a, u64>,
    stream_id: hexane::Decoder<'a, u64>,
    stream_offset: DeltaDecoder<'a, Option<u64>>,
    stream_fin: Option<hexane::Decoder<'a, u64>>,
    stream_raw_present: Option<hexane::Decoder<'a, bool>>,
    stream_raw_len: Option<hexane::Decoder<'a, Option<u64>>>,
    stream_raw_payload_len: Option<hexane::Decoder<'a, Option<u64>>>,
    ack_path_id: hexane::Decoder<'a, u64>,
    ack_delay_bits: Option<DeltaDecoder<'a, Option<u32>>>,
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
    path_challenge_data: Option<hexane::Decoder<'a, Option<String>>>,
    path_response_data: Option<hexane::Decoder<'a, Option<String>>>,
    fallback_json: hexane::Decoder<'a, String>,
}

impl<'a> FrameColDec<'a> {
    fn new(c: &'a FrameCols) -> Self {
        Self {
            kind: hexane::decoder::<u64>(&c.kind),
            stream_id: hexane::decoder::<u64>(&c.stream_id),
            stream_offset: DeltaDecoder::<Option<u64>>::new(&c.stream_offset),
            stream_fin: opt_rle_dec::<u64>(&c.stream_fin),
            stream_raw_present: opt_bool_dec(&c.stream_raw_present),
            stream_raw_len: opt_rle_dec::<Option<u64>>(&c.stream_raw_len),
            stream_raw_payload_len: opt_rle_dec::<Option<u64>>(&c.stream_raw_payload_len),
            ack_path_id: hexane::decoder::<u64>(&c.ack_path_id),
            ack_delay_bits: opt_delta_dec::<Option<u32>>(&c.ack_delay_bits),
            ack_has_ranges: hexane::decoder::<bool>(&c.ack_has_ranges),
            ack_range_count: hexane::decoder::<u64>(&c.ack_range_count),
            ack_range_start: DeltaDecoder::<u64>::new(&c.ack_range_start),
            ack_range_len: hexane::decoder::<u64>(&c.ack_range_len),
            padding_raw_present: opt_bool_dec(&c.padding_raw_present),
            padding_raw_len: opt_rle_dec::<Option<u64>>(&c.padding_raw_len),
            padding_raw_payload_len: opt_rle_dec::<Option<u64>>(&c.padding_raw_payload_len),
            max_data_val: DeltaDecoder::<u64>::new(&c.max_data_val),
            max_stream_id: hexane::decoder::<u64>(&c.max_stream_id),
            max_stream_val: DeltaDecoder::<u64>::new(&c.max_stream_val),
            crypto_offset: DeltaDecoder::<u64>::new(&c.crypto_offset),
            crypto_raw_present: opt_bool_dec(&c.crypto_raw_present),
            crypto_raw_len: opt_rle_dec::<Option<u64>>(&c.crypto_raw_len),
            crypto_raw_payload_len: opt_rle_dec::<Option<u64>>(&c.crypto_raw_payload_len),
            dgram_raw_present: opt_bool_dec(&c.dgram_raw_present),
            dgram_raw_len: opt_rle_dec::<Option<u64>>(&c.dgram_raw_len),
            dgram_raw_payload_len: opt_rle_dec::<Option<u64>>(&c.dgram_raw_payload_len),
            path_challenge_data: opt_rle_dec::<Option<String>>(&c.path_challenge_data),
            path_response_data: opt_rle_dec::<Option<String>>(&c.path_response_data),
            fallback_json: hexane::decoder::<String>(&c.fallback_json),
        }
    }

    fn next_ack_ranges(&mut self) -> Result<Option<Vec<AckRange>>> {
        let has = self.ack_has_ranges.next().context("missing ack_has_ranges")?;
        if !has {
            return Ok(None);
        }
        let n = self
            .ack_range_count
            .next()
            .context("missing ack_range_count")? as usize;
        let mut ranges = Vec::with_capacity(n);
        for _ in 0..n {
            let start = self
                .ack_range_start
                .next()
                .context("missing ack_range_start")?;
            let len = self.ack_range_len.next().context("missing ack_range_len")?;
            ranges.push(AckRange::new(start, start + len));
        }
        Ok(Some(ranges))
    }

    fn next_frame(&mut self) -> Result<QuicFrame> {
        let kind = FrameKind::try_from(self.kind.next().context("missing frame kind")?)?;
        match kind {
            FrameKind::Stream => {
                let stream_id = self.stream_id.next().context("missing stream_id")?;
                let offset = self.stream_offset.next().context("missing stream_offset")?;
                let fin = match next_or_default(&mut self.stream_fin, 0) {
                    0 => None,
                    1 => Some(false),
                    2 => Some(true),
                    other => bail!("invalid stream_fin tag: {other}"),
                };
                let rp = next_or_default(&mut self.stream_raw_present, false);
                let rl = next_or_default(&mut self.stream_raw_len, None);
                let rpl = next_or_default(&mut self.stream_raw_payload_len, None);
                Ok(QuicFrame::Stream {
                    stream_id,
                    offset,
                    fin,
                    raw: unpack_boxed_raw_len(rp, rl, rpl),
                })
            }
            FrameKind::Ack => {
                let ack_delay = next_or_default(&mut self.ack_delay_bits, None).map(f32::from_bits);
                let acked_ranges = self.next_ack_ranges()?;
                Ok(QuicFrame::Ack {
                    ack_delay,
                    acked_ranges,
                    ect1: None,
                    ect0: None,
                    ce: None,
                    raw: None,
                })
            }
            FrameKind::PathAck => {
                let path_id = self.ack_path_id.next().context("missing ack_path_id")?;
                let ack_delay = next_or_default(&mut self.ack_delay_bits, None).map(f32::from_bits);
                let acked_ranges = self.next_ack_ranges()?;
                Ok(QuicFrame::PathAck {
                    path_id,
                    ack_delay,
                    acked_ranges,
                    ect1: None,
                    ect0: None,
                    ce: None,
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
                data: next_or_default(&mut self.path_challenge_data, None).map(str::to_owned),
                raw: None,
            }),
            FrameKind::PathResponse => Ok(QuicFrame::PathResponse {
                data: next_or_default(&mut self.path_response_data, None).map(str::to_owned),
                raw: None,
            }),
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
    let mut time_us = DeltaDecoder::<i64>::new(&chunk.time_us);
    let mut time_exact_bits = opt_rle_dec::<Option<u64>>(&chunk.time_exact_bits);
    let mut event_kind = hexane::decoder::<u64>(&chunk.event_kind);
    let mut tuple_id = opt_rle_dec::<Option<String>>(&chunk.tuple_id);

    let mut sent = PacketColDec::new(&chunk.sent);
    let mut recv = PacketColDec::new(&chunk.recv);
    let mut frames = FrameColDec::new(&chunk.frames);

    let mut m_path_id = opt_rle_dec::<Option<u64>>(&chunk.metrics.path_id);
    let mut m_min_rtt = opt_delta_dec::<Option<u32>>(&chunk.metrics.min_rtt_bits);
    let mut m_smoothed_rtt = opt_delta_dec::<Option<u32>>(&chunk.metrics.smoothed_rtt_bits);
    let mut m_latest_rtt = opt_delta_dec::<Option<u32>>(&chunk.metrics.latest_rtt_bits);
    let mut m_rtt_var = opt_delta_dec::<Option<u32>>(&chunk.metrics.rtt_variance_bits);
    let mut m_pto = opt_rle_dec::<Option<u64>>(&chunk.metrics.pto_count);
    let mut m_cwnd = opt_delta_dec::<Option<u64>>(&chunk.metrics.congestion_window);
    let mut m_bif = opt_delta_dec::<Option<u64>>(&chunk.metrics.bytes_in_flight);
    let mut m_ssthresh = opt_rle_dec::<Option<u64>>(&chunk.metrics.ssthresh);
    let mut m_pif = opt_delta_dec::<Option<u64>>(&chunk.metrics.packets_in_flight);
    let mut m_pacing = opt_delta_dec::<Option<u64>>(&chunk.metrics.pacing_rate);

    let mut t_path_id = opt_rle_dec::<Option<u64>>(&chunk.timers.path_id);
    let mut t_type = opt_rle_dec::<Option<String>>(&chunk.timers.timer_type);
    let mut t_event = hexane::decoder::<u64>(&chunk.timers.event_type);
    let mut t_delta = opt_rle_dec::<Option<u32>>(&chunk.timers.delta_bits);

    let mut l_pt = hexane::decoder::<u64>(&chunk.lost.packet_type);
    let mut l_pn = DeltaDecoder::<Option<u64>>::new(&chunk.lost.pn);
    let mut l_len = opt_rle_dec::<Option<u64>>(&chunk.lost.length);
    let mut l_trig = opt_rle_dec::<Option<u64>>(&chunk.lost.trigger);

    let mut fallback = hexane::decoder::<String>(&chunk.fallback_raw_json);

    let mut out = Vec::with_capacity(chunk.event_count as usize);

    for _ in 0..chunk.event_count {
        let us = time_us.next().context("missing time_us")?;
        let exact = next_or_default(&mut time_exact_bits, None);
        let time = match exact {
            Some(bits) => f64::from_bits(bits),
            None => (us as f64) / 1000.0,
        };
        let kind = EventKind::try_from(event_kind.next().context("missing event_kind")?)?;
        let tuple = next_or_default(&mut tuple_id, None).map(str::to_owned);

        match kind {
            EventKind::FallbackRaw => {
                let raw = fallback.next().context("missing fallback_raw_json")?;
                out.push(raw.to_owned());
            }
            EventKind::PacketSent => {
                let p = sent.next_parts(&mut frames)?;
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
                ev.tuple = tuple;
                out.push(serde_json::to_string(&ev)?);
            }
            EventKind::PacketReceived => {
                let p = recv.next_parts(&mut frames)?;
                let mut ev = Event::with_time(
                    time,
                    EventData::QuicPacketReceived(PacketReceived {
                        header: p.header,
                        raw: p.raw,
                        frames: p.frames,
                        ..Default::default()
                    }),
                );
                ev.tuple = tuple;
                out.push(serde_json::to_string(&ev)?);
            }
            EventKind::MetricsUpdated => {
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
            EventKind::TimerUpdated => {
                let tt = match next_or_default(&mut t_type, None) {
                    None => None,
                    Some(s) => Some(timer_type_from_str(s)?),
                };
                let t = TimerUpdated {
                    path_id: next_or_default(&mut t_path_id, None),
                    timer_type: tt,
                    timer_id: None,
                    packet_number_space: None,
                    event_type: timer_event_from_u64(
                        t_event.next().context("missing timer event_type")?,
                    )?,
                    delta: next_or_default(&mut t_delta, None).map(f32::from_bits),
                };
                let mut ev = Event::with_time(time, EventData::QuicTimerUpdated(t));
                ev.tuple = tuple;
                out.push(serde_json::to_string(&ev)?);
            }
            EventKind::PacketLost => {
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
        }
    }

    Ok(out)
}
