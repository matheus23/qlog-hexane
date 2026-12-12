//! Incremental RFC 7464 JSON-SEQ (with LF-delimited fallback) framing parser.
//!
//! Handles both standard qlog JSON-SEQ (`0x1e` Record Separator before each record,
//! including pretty-printed multi-line JSON objects) and newline-delimited JSON
//! without record separators, with bounded record memory and clean resync after
//! dropped byte ranges.

use anyhow::{Result, bail};

use crate::codec::JSON_SEQ_RS;

/// Default maximum size of a single JSON-SEQ record (16 MiB).
pub const DEFAULT_MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FramingMode {
    Unknown,
    Rs,
    Lf,
}

/// Incremental byte-to-record framing parser for qlog JSON-SEQ streams.
pub struct JsonSeqParser {
    mode: FramingMode,
    buf: Vec<u8>,
    max_record_bytes: usize,
    // Minimal JSON nesting tracker so Rs mode emits complete single-line or
    // multi-line records immediately at `\n` without waiting for the next RS.
    depth: usize,
    in_string: bool,
    escaped: bool,
    seen_container: bool,
    resyncing: bool,
    oversize: bool,
    dropped_oversize_records: u64,
    discarded_resync_bytes: u64,
}

impl Default for JsonSeqParser {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_RECORD_BYTES)
    }
}

impl JsonSeqParser {
    pub fn new(max_record_bytes: usize) -> Self {
        Self {
            mode: FramingMode::Unknown,
            buf: Vec::with_capacity(8192),
            max_record_bytes: max_record_bytes.max(1024),
            depth: 0,
            in_string: false,
            escaped: false,
            seen_container: false,
            resyncing: false,
            oversize: false,
            dropped_oversize_records: 0,
            discarded_resync_bytes: 0,
        }
    }

    pub fn dropped_oversize_records(&self) -> u64 {
        self.dropped_oversize_records
    }

    pub fn discarded_resync_bytes(&self) -> u64 {
        self.discarded_resync_bytes
    }

    /// Discard any partial record and resync to the next record boundary
    /// (`0x1e` in RS mode, `\n` in LF mode).
    pub fn resync_after_drop(&mut self) {
        self.discarded_resync_bytes += self.buf.len() as u64;
        self.reset_record();
        self.resyncing = true;
    }

    fn reset_record(&mut self) {
        self.buf.clear();
        self.depth = 0;
        self.in_string = false;
        self.escaped = false;
        self.seen_container = false;
        self.oversize = false;
    }

    fn track_json_byte(&mut self, b: u8) {
        if self.in_string {
            if self.escaped {
                self.escaped = false;
            } else if b == b'\\' {
                self.escaped = true;
            } else if b == b'"' {
                self.in_string = false;
            }
            return;
        }
        match b {
            b'"' => self.in_string = true,
            b'{' | b'[' => {
                self.seen_container = true;
                self.depth += 1;
            }
            b'}' | b']' => {
                self.depth = self.depth.saturating_sub(1);
            }
            _ => {}
        }
    }

    /// Feed a slice of bytes, invoking `on_record(record_bytes, raw_wire_len)` for
    /// each complete record. `record_bytes` has any leading RS stripped and is trimmed
    /// of leading/trailing ASCII whitespace; empty records are skipped.
    pub fn push_bytes<F>(&mut self, bytes: &[u8], mut on_record: F)
    where
        F: FnMut(&[u8], usize),
    {
        for &b in bytes {
            if self.resyncing {
                match self.mode {
                    FramingMode::Rs | FramingMode::Unknown => {
                        if b == JSON_SEQ_RS {
                            self.mode = FramingMode::Rs;
                            self.resyncing = false;
                            continue;
                        }
                        if self.mode == FramingMode::Unknown && b == b'\n' {
                            self.resyncing = false;
                        }
                        self.discarded_resync_bytes += 1;
                        continue;
                    }
                    FramingMode::Lf => {
                        self.discarded_resync_bytes += 1;
                        if b == b'\n' {
                            self.resyncing = false;
                        }
                        continue;
                    }
                }
            }

            if self.mode == FramingMode::Unknown {
                if b == JSON_SEQ_RS {
                    self.mode = FramingMode::Rs;
                    continue;
                }
                if b.is_ascii_whitespace() {
                    continue;
                }
                self.mode = FramingMode::Lf;
            }

            match self.mode {
                FramingMode::Rs => {
                    if b == JSON_SEQ_RS {
                        self.emit_buf(false, &mut on_record);
                        continue;
                    }
                    if self.oversize {
                        continue;
                    }
                    if b == b'\n' && self.seen_container && self.depth == 0 && !self.in_string {
                        self.emit_buf(true, &mut on_record);
                        continue;
                    }
                    if self.buf.len() >= self.max_record_bytes {
                        self.oversize = true;
                        self.dropped_oversize_records += 1;
                        self.discarded_resync_bytes += self.buf.len() as u64 + 1;
                        self.buf.clear();
                        continue;
                    }
                    self.track_json_byte(b);
                    self.buf.push(b);
                }
                FramingMode::Lf => {
                    if b == b'\n' {
                        if self.oversize {
                            self.reset_record();
                        } else {
                            self.emit_buf(true, &mut on_record);
                        }
                        continue;
                    }
                    if self.oversize {
                        self.discarded_resync_bytes += 1;
                        continue;
                    }
                    if self.buf.is_empty() && b == JSON_SEQ_RS {
                        // Tolerate mixed streams where a later line has an RS prefix.
                        continue;
                    }
                    if self.buf.len() >= self.max_record_bytes {
                        self.oversize = true;
                        self.dropped_oversize_records += 1;
                        self.discarded_resync_bytes += self.buf.len() as u64 + 1;
                        self.buf.clear();
                        continue;
                    }
                    self.buf.push(b);
                }
                FramingMode::Unknown => unreachable!(),
            }
        }
    }

    /// Flush any final buffered record at EOF.
    pub fn finish<F>(&mut self, mut on_record: F)
    where
        F: FnMut(&[u8], usize),
    {
        if !self.resyncing && !self.oversize {
            self.emit_buf(false, &mut on_record);
        } else {
            self.reset_record();
        }
    }

    fn emit_buf<F>(&mut self, had_newline: bool, on_record: &mut F)
    where
        F: FnMut(&[u8], usize),
    {
        if self.buf.is_empty() {
            self.reset_record();
            return;
        }
        let raw_wire_len = self.buf.len()
            + usize::from(self.mode == FramingMode::Rs)
            + usize::from(had_newline);
        let slice = trim_ascii_whitespace(&self.buf);
        if !slice.is_empty() {
            on_record(slice, raw_wire_len);
        }
        self.reset_record();
    }
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Validates that a qlog trace header record is a JSON object.
pub fn validate_header_json(header: &str) -> Result<()> {
    let val: serde_json::Value =
        serde_json::from_str(header).map_err(|e| anyhow::anyhow!("invalid qlog header JSON: {e}"))?;
    if !val.is_object() {
        bail!("qlog header must be a JSON object");
    }
    Ok(())
}
