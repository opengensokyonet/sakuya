//! Wire frame encoders for the hostile peer.
//!
//! Deliberately bypasses `sakuya_wire`'s valid-only constructors so the fuzzer
//! can emit both RFC-compliant frames and targeted protocol/encoding violations
//! (e.g. `retire_prior_to > seq`, empty CID, `reliable_size > final_size`,
//! `max_streams > 2^60`, `path_id > 2^32 - 1`, or ACKs for unsent packet numbers).

/// Mutable byte buffer for assembling 1-RTT QUIC frame payloads.
#[derive(Default, Clone, Debug)]
pub struct FrameBuf(pub Vec<u8>);

impl FrameBuf {
    pub fn new() -> Self {
        Self(Vec::new())
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn put_u8(&mut self, v: u8) {
        self.0.push(v);
    }

    pub fn put_slice(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// Encodes a QUIC variable-length integer (RFC 9000 §16) using its shortest
    /// representation; clamps values above `2^62 - 1`.
    pub fn put_varint(&mut self, value: u64) {
        let v = value & ((1u64 << 62) - 1);
        if v < (1 << 6) {
            self.0.push(v as u8);
        } else if v < (1 << 14) {
            let b = ((v as u16) | 0x4000).to_be_bytes();
            self.0.extend_from_slice(&b);
        } else if v < (1 << 30) {
            let b = ((v as u32) | 0x8000_0000).to_be_bytes();
            self.0.extend_from_slice(&b);
        } else {
            let b = (v | 0xc000_0000_0000_0000).to_be_bytes();
            self.0.extend_from_slice(&b);
        }
    }

    pub fn padding(&mut self, count: usize) {
        self.0.resize(self.0.len() + count, 0x00);
    }

    pub fn ping(&mut self) {
        self.put_u8(0x01);
    }

    /// Encodes `ACK` (`0x02`) or `ACK_ECN` (`0x03`).
    pub fn ack(
        &mut self,
        largest: u64,
        delay: u64,
        first_range: u64,
        extra_ranges: &[(u64, u64)],
        ecn: Option<[u64; 3]>,
    ) {
        self.put_u8(if ecn.is_some() { 0x03 } else { 0x02 });
        self.put_varint(largest);
        self.put_varint(delay);
        self.put_varint(extra_ranges.len() as u64);
        self.put_varint(first_range);
        for &(gap, range) in extra_ranges {
            self.put_varint(gap);
            self.put_varint(range);
        }
        if let Some([ect0, ect1, ce]) = ecn {
            self.put_varint(ect0);
            self.put_varint(ect1);
            self.put_varint(ce);
        }
    }

    /// Encodes `RESET_STREAM` (`0x04`).
    pub fn reset_stream(&mut self, stream_id: u64, error_code: u64, final_size: u64) {
        self.put_u8(0x04);
        self.put_varint(stream_id);
        self.put_varint(error_code);
        self.put_varint(final_size);
    }

    /// Encodes `STOP_SENDING` (`0x05`).
    pub fn stop_sending(&mut self, stream_id: u64, error_code: u64) {
        self.put_u8(0x05);
        self.put_varint(stream_id);
        self.put_varint(error_code);
    }

    /// Encodes `CRYPTO` (`0x06`).
    pub fn crypto(&mut self, offset: u64, data: &[u8]) {
        self.put_u8(0x06);
        self.put_varint(offset);
        self.put_varint(data.len() as u64);
        self.put_slice(data);
    }

    /// Encodes `NEW_TOKEN` (`0x07`).
    pub fn new_token(&mut self, token: &[u8]) {
        self.put_u8(0x07);
        self.put_varint(token.len() as u64);
        self.put_slice(token);
    }

    /// Encodes `STREAM` (`0x08..=0x0f`).
    pub fn stream(
        &mut self,
        stream_id: u64,
        offset: Option<u64>,
        with_len: bool,
        fin: bool,
        data: &[u8],
    ) {
        let mut ty = 0x08u8;
        if offset.is_some() {
            ty |= 0x04;
        }
        if with_len {
            ty |= 0x02;
        }
        if fin {
            ty |= 0x01;
        }
        self.put_u8(ty);
        self.put_varint(stream_id);
        if let Some(off) = offset {
            self.put_varint(off);
        }
        if with_len {
            self.put_varint(data.len() as u64);
        }
        self.put_slice(data);
    }

    /// Encodes `MAX_DATA` (`0x10`).
    pub fn max_data(&mut self, limit: u64) {
        self.put_u8(0x10);
        self.put_varint(limit);
    }

    /// Encodes `MAX_STREAM_DATA` (`0x11`).
    pub fn max_stream_data(&mut self, stream_id: u64, limit: u64) {
        self.put_u8(0x11);
        self.put_varint(stream_id);
        self.put_varint(limit);
    }

    /// Encodes `MAX_STREAMS` (`0x12` bidi / `0x13` uni).
    pub fn max_streams(&mut self, bidi: bool, limit: u64) {
        self.put_u8(if bidi { 0x12 } else { 0x13 });
        self.put_varint(limit);
    }

    /// Encodes `DATA_BLOCKED` (`0x14`).
    pub fn data_blocked(&mut self, limit: u64) {
        self.put_u8(0x14);
        self.put_varint(limit);
    }

    /// Encodes `STREAM_DATA_BLOCKED` (`0x15`).
    pub fn stream_data_blocked(&mut self, stream_id: u64, limit: u64) {
        self.put_u8(0x15);
        self.put_varint(stream_id);
        self.put_varint(limit);
    }

    /// Encodes `STREAMS_BLOCKED` (`0x16` bidi / `0x17` uni).
    pub fn streams_blocked(&mut self, bidi: bool, limit: u64) {
        self.put_u8(if bidi { 0x16 } else { 0x17 });
        self.put_varint(limit);
    }

    /// Encodes `NEW_CONNECTION_ID` (`0x18`). Allows invalid lengths / `retire_prior_to > seq`.
    pub fn new_connection_id(
        &mut self,
        seq: u64,
        retire_prior_to: u64,
        cid: &[u8],
        reset_token: [u8; 16],
    ) {
        self.put_u8(0x18);
        self.put_varint(seq);
        self.put_varint(retire_prior_to);
        self.put_u8(cid.len() as u8);
        self.put_slice(cid);
        self.put_slice(&reset_token);
    }

    /// Encodes `RETIRE_CONNECTION_ID` (`0x19`).
    pub fn retire_connection_id(&mut self, seq: u64) {
        self.put_u8(0x19);
        self.put_varint(seq);
    }

    /// Encodes `PATH_CHALLENGE` (`0x1a`).
    pub fn path_challenge(&mut self, data: [u8; 8]) {
        self.put_u8(0x1a);
        self.put_slice(&data);
    }

    /// Encodes `PATH_RESPONSE` (`0x1b`).
    pub fn path_response(&mut self, data: [u8; 8]) {
        self.put_u8(0x1b);
        self.put_slice(&data);
    }

    /// Encodes `CONNECTION_CLOSE` transport (`0x1c`).
    pub fn connection_close_transport(&mut self, error_code: u64, frame_type: u64, reason: &[u8]) {
        self.put_u8(0x1c);
        self.put_varint(error_code);
        self.put_varint(frame_type);
        self.put_varint(reason.len() as u64);
        self.put_slice(reason);
    }

    /// Encodes `CONNECTION_CLOSE` application (`0x1d`).
    pub fn connection_close_app(&mut self, error_code: u64, reason: &[u8]) {
        self.put_u8(0x1d);
        self.put_varint(error_code);
        self.put_varint(reason.len() as u64);
        self.put_slice(reason);
    }

    /// Encodes `HANDSHAKE_DONE` (`0x1e`).
    pub fn handshake_done(&mut self) {
        self.put_u8(0x1e);
    }

    /// Encodes `RESET_STREAM_AT` (`0x24`, draft-ietf-quic-reliable-stream-reset-11 §4).
    pub fn reset_stream_at(
        &mut self,
        stream_id: u64,
        error_code: u64,
        final_size: u64,
        reliable_size: u64,
    ) {
        self.put_u8(0x24);
        self.put_varint(stream_id);
        self.put_varint(error_code);
        self.put_varint(final_size);
        self.put_varint(reliable_size);
    }

    /// Encodes `DATAGRAM` (`0x30` without length / `0x31` with length, RFC 9221 §4).
    pub fn datagram(&mut self, with_len: bool, data: &[u8]) {
        self.put_u8(if with_len { 0x31 } else { 0x30 });
        if with_len {
            self.put_varint(data.len() as u64);
        }
        self.put_slice(data);
    }

    /// Encodes `PATH_ACK` (`0x3e`) or `PATH_ACK_ECN` (`0x3f`, RFC 10069 §4.1).
    pub fn path_ack(
        &mut self,
        path_id: u64,
        largest: u64,
        delay: u64,
        first_range: u64,
        extra_ranges: &[(u64, u64)],
        ecn: Option<[u64; 3]>,
    ) {
        self.put_varint(if ecn.is_some() { 0x3f } else { 0x3e });
        self.put_varint(path_id);
        self.put_varint(largest);
        self.put_varint(delay);
        self.put_varint(extra_ranges.len() as u64);
        self.put_varint(first_range);
        for &(gap, range) in extra_ranges {
            self.put_varint(gap);
            self.put_varint(range);
        }
        if let Some([ect0, ect1, ce]) = ecn {
            self.put_varint(ect0);
            self.put_varint(ect1);
            self.put_varint(ce);
        }
    }

    /// Encodes `PATH_ABANDON` (`0x3e75`, RFC 10069 §4.2).
    pub fn path_abandon(&mut self, path_id: u64, error_code: u64) {
        self.put_varint(0x3e75);
        self.put_varint(path_id);
        self.put_varint(error_code);
    }

    /// Encodes `PATH_STATUS_BACKUP` (`0x3e76`, RFC 10069 §4.3).
    pub fn path_status_backup(&mut self, path_id: u64, seq: u64) {
        self.put_varint(0x3e76);
        self.put_varint(path_id);
        self.put_varint(seq);
    }

    /// Encodes `PATH_STATUS_AVAILABLE` (`0x3e77`, RFC 10069 §4.3).
    pub fn path_status_available(&mut self, path_id: u64, seq: u64) {
        self.put_varint(0x3e77);
        self.put_varint(path_id);
        self.put_varint(seq);
    }

    /// Encodes `PATH_NEW_CONNECTION_ID` (`0x3e78`, RFC 10069 §4.4).
    pub fn path_new_connection_id(
        &mut self,
        path_id: u64,
        seq: u64,
        retire_prior_to: u64,
        cid: &[u8],
        reset_token: [u8; 16],
    ) {
        self.put_varint(0x3e78);
        self.put_varint(path_id);
        self.put_varint(seq);
        self.put_varint(retire_prior_to);
        self.put_u8(cid.len() as u8);
        self.put_slice(cid);
        self.put_slice(&reset_token);
    }

    /// Encodes `PATH_RETIRE_CONNECTION_ID` (`0x3e79`, RFC 10069 §4.5).
    pub fn path_retire_connection_id(&mut self, path_id: u64, seq: u64) {
        self.put_varint(0x3e79);
        self.put_varint(path_id);
        self.put_varint(seq);
    }

    /// Encodes `MAX_PATH_ID` (`0x3e7a`, RFC 10069 §4.6).
    pub fn max_path_id(&mut self, max_path_id: u64) {
        self.put_varint(0x3e7a);
        self.put_varint(max_path_id);
    }

    /// Encodes `PATHS_BLOCKED` (`0x3e7b`, RFC 10069 §4.7).
    pub fn paths_blocked(&mut self, max_path_id: u64) {
        self.put_varint(0x3e7b);
        self.put_varint(max_path_id);
    }

    /// Encodes `PATH_CIDS_BLOCKED` (`0x3e7c`, RFC 10069 §4.8).
    pub fn path_cids_blocked(&mut self, path_id: u64, next_seq: u64) {
        self.put_varint(0x3e7c);
        self.put_varint(path_id);
        self.put_varint(next_seq);
    }

    /// Appends arbitrary raw bytes directly into the frame payload.
    pub fn raw(&mut self, bytes: &[u8]) {
        self.put_slice(bytes);
    }

    /// Encodes a small frame type using a 2-byte non-shortest QUIC VarInt
    /// (RFC 9000 §12.4 -> `PROTOCOL_VIOLATION`).
    pub fn non_shortest_ping(&mut self) {
        self.put_slice(&[0x40, 0x01]);
    }

    /// Encodes an unknown QUIC frame type (`0x1f`, RFC 9000 §12.4 -> `FRAME_ENCODING_ERROR`).
    pub fn unknown_frame(&mut self) {
        self.put_u8(0x1f);
    }
}

/// Deterministic payload byte for `(stream_id, offset)` so application reads
/// can verify exact byte integrity across reordered or overlapping retransmits.
pub fn stream_pattern_byte(stream_id: u64, offset: u64) -> u8 {
    ((stream_id as u8).wrapping_mul(31))
        ^ ((offset as u8).wrapping_mul(17))
        ^ ((offset >> 8) as u8)
        ^ 0x5a
}
