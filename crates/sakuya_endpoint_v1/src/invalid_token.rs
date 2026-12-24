//! The Initial packet that closes a connection attempt with INVALID_TOKEN.
//!
//! A client that returns a Retry token which does not validate will not
//! accept another Retry, so the server closes the attempt at once with
//! INVALID_TOKEN instead of letting the client time out
//! ([RFC 9000 §8.1.2]). The server keeps no state for the attempt and does
//! not enter the closing period; it sends one Initial packet holding the
//! CONNECTION_CLOSE frame.
//!
//! [RFC 9000 §8.1.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.2

use bytes::Bytes;
use core::num::NonZeroUsize;
use sakuya_packet_protection_v1::{
    backend::{AEAD_TAG_LEN, CryptoBackend, HEADER_PROTECTION_SAMPLE_LEN},
    header_protection::HeaderProtection,
    initial::INITIAL_AEAD,
    packet_key::SingleSpacePacketKey,
    packet_number::TruncatedPacketNumber,
    version::VersionProtection,
};
use sakuya_stream_v1::connection::TransportImmediateClose;
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::{SAMPLE_DISTANCE, V1},
};
use sakuya_wire_v1::{
    frame::{
        connection_close::{
            CloseErrorCode, ConnectionCloseFrame, codec::write_connection_close_frame,
        },
        padding::{PaddingRun, codec::write_padding_run},
    },
    header::{LongPacketHeader, codec::write_long_packet_header},
    packet_number::PacketNumber,
    transport_error::TransportErrorCode,
};

/// Encodes the Initial packet that closes, with INVALID_TOKEN, the
/// connection attempt of a client Initial whose destination connection ID
/// was `client_dcid` and whose source connection ID was `client_scid`.
///
/// The packet is protected with the server's Initial keys derived from
/// `client_dcid` ([RFC 9001 §5.2]), the keys the client expects the server's
/// Initial packets under. Its destination connection ID is `client_scid` and
/// its source connection ID `scid`, usually from
/// [`generate_stateless_scid`](crate::retry::generate_stateless_scid). It
/// has no token and packet number 0, and its payload is one transport
/// CONNECTION_CLOSE frame with the error code INVALID_TOKEN, Frame Type 0
/// and an empty reason phrase ([RFC 9000 §19.19]), followed by PADDING
/// frames only if the payload would otherwise be too short for the header
/// protection sample ([RFC 9001 §5.4.2]).
///
/// The packet is not padded to 1200 bytes. [RFC 9000 §14.1] requires a
/// server to expand datagrams carrying ack-eliciting Initial packets, and a
/// packet holding only CONNECTION_CLOSE and PADDING frames is not
/// ack-eliciting ([RFC 9000 §1.2]).
///
/// [RFC 9000 §1.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-1.2
/// [RFC 9000 §14.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1
/// [RFC 9000 §19.19]: https://www.rfc-editor.org/rfc/rfc9000.html#section-19.19
/// [RFC 9001 §5.2]: https://www.rfc-editor.org/rfc/rfc9001.html#section-5.2
/// [RFC 9001 §5.4.2]: https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4.2
///
/// # Panics
///
/// Panics if `backend` does not support the QUIC v1 Initial cipher suite
/// (SHA-256 and AES-128-GCM).
pub fn encode_invalid_token_close<B: CryptoBackend>(
    backend: &B,
    client_dcid: &ConnectionId,
    client_scid: &ConnectionId,
    scid: &ConnectionId,
) -> Bytes {
    encode_invalid_token_close_for(V1, backend, client_dcid, client_scid, scid)
}

/// Encodes the Initial packet of QUIC version `version` that closes, with
/// INVALID_TOKEN, the connection attempt of a client Initial whose destination
/// connection ID was `client_dcid` and whose source connection ID was
/// `client_scid`.
///
/// # Panics
///
/// Panics if `backend` does not support the Initial cipher suite (SHA-256 and
/// AES-128-GCM).
pub fn encode_invalid_token_close_for<B: CryptoBackend, V: VersionProtection<B>>(
    version: V,
    backend: &B,
    client_dcid: &ConnectionId,
    client_scid: &ConnectionId,
    scid: &ConnectionId,
) -> Bytes {
    let close = TransportImmediateClose {
        code: TransportErrorCode::INVALID_TOKEN,
        frame_type: None,
        reason_phrase: Bytes::new(),
    };
    encode_initial_close_for(
        version,
        backend,
        client_dcid,
        client_scid,
        scid,
        &close,
        usize::MAX,
    )
}

/// Encodes the Initial packet that closes, with `close`, the connection
/// attempt of a client Initial whose destination connection ID was
/// `client_dcid` and whose source connection ID was `client_scid`, as
/// [`encode_invalid_token_close`] does for INVALID_TOKEN.
///
/// The packet is at most `max_len` bytes when it can be: the reason phrase
/// is cut to fit, down to none, at a character boundary when it is UTF-8 and
/// at a byte otherwise ([RFC 9000 §19.19]). A Frame Type of `None` is written
/// as 0.
///
/// [RFC 9000 §19.19]: https://www.rfc-editor.org/rfc/rfc9000.html#section-19.19
///
/// # Panics
///
/// Panics if `backend` does not support the QUIC v1 Initial cipher suite
/// (SHA-256 and AES-128-GCM).
pub fn encode_initial_close<B: CryptoBackend>(
    backend: &B,
    client_dcid: &ConnectionId,
    client_scid: &ConnectionId,
    scid: &ConnectionId,
    close: &TransportImmediateClose,
    max_len: usize,
) -> Bytes {
    encode_initial_close_for(V1, backend, client_dcid, client_scid, scid, close, max_len)
}

/// Encodes the Initial packet of QUIC version `version` that closes, with
/// `close`, the connection attempt of a client Initial whose destination
/// connection ID was `client_dcid` and whose source connection ID was
/// `client_scid`. `max_len` bounds it as in [`encode_initial_close`]: only
/// the reason phrase is cut, so a packet that does not fit without one is
/// longer.
///
/// # Panics
///
/// Panics if `backend` does not support the Initial cipher suite (SHA-256 and
/// AES-128-GCM).
pub fn encode_initial_close_for<B: CryptoBackend, V: VersionProtection<B>>(
    version: V,
    backend: &B,
    client_dcid: &ConnectionId,
    client_scid: &ConnectionId,
    scid: &ConnectionId,
    close: &TransportImmediateClose,
    max_len: usize,
) -> Bytes {
    let full = encode_with_phrase_for(
        version,
        backend,
        client_dcid,
        client_scid,
        scid,
        close,
        &close.reason_phrase,
    );
    if full.len() <= max_len || close.reason_phrase.is_empty() {
        return full;
    }
    let excess = full.len() - max_len;
    let kept = close.reason_phrase.len().saturating_sub(excess);
    let kept = core::str::from_utf8(&close.reason_phrase)
        .map_or(kept, |text| text.floor_char_boundary(kept));
    // A shorter phrase can shorten its length field and the packet's Length
    // field too, so the cut is at least the excess; a phrase that still does
    // not fit is dropped.
    let shorter = encode_with_phrase_for(
        version,
        backend,
        client_dcid,
        client_scid,
        scid,
        close,
        &close.reason_phrase[..kept],
    );
    if shorter.len() <= max_len {
        shorter
    } else {
        encode_with_phrase_for(version, backend, client_dcid, client_scid, scid, close, &[])
    }
}

fn encode_with_phrase_for<B: CryptoBackend, V: VersionProtection<B>>(
    version: V,
    backend: &B,
    client_dcid: &ConnectionId,
    client_scid: &ConnectionId,
    scid: &ConnectionId,
    close: &TransportImmediateClose,
    reason_phrase: &[u8],
) -> Bytes {
    // invariant: the Initial cipher suite (SHA-256 and AES-128-GCM) is required.
    let secrets = version
        .initial_secrets(backend, client_dcid)
        .expect("QUIC Initial cipher suite is supported by the crypto backend");
    let packet_key = V::PacketKey::derive(version, backend, INITIAL_AEAD, &secrets.server)
        .expect("QUIC Initial cipher suite is supported by the crypto backend");
    let header_key = V::HeaderKey::derive(version, backend, INITIAL_AEAD, &secrets.server)
        .expect("QUIC Initial cipher suite is supported by the crypto backend");

    let phrase_len = VarInt::try_from(reason_phrase.len());
    // invariant: a reason phrase in a packet is far below the
    // variable-length integer limit.
    let phrase_len = phrase_len.expect("a reason phrase length is a variable-length integer");
    let close = ConnectionCloseFrame::new(
        CloseErrorCode::Transport {
            code: VarIntField::shortest(close.code),
            frame_type: VarIntField::shortest(close.frame_type.unwrap_or(VarInt::ZERO)),
        },
        VarIntWidth::shortest(phrase_len),
        reason_phrase,
    );
    // invariant: the width is the shortest one for the phrase's length.
    let close = close.expect("the shortest width states the phrase's length");
    let packet_number = PacketNumber::ZERO;
    let truncated = TruncatedPacketNumber::encode(packet_number, None);
    // invariant: packet number 0 with nothing acknowledged takes one byte.
    let truncated = truncated.expect("packet number 0 is encodable");
    let pn_length = truncated.encoded_len();

    // The packet number and the sealed payload together reach past the end
    // of the header protection sample.
    let plaintext_min = (SAMPLE_DISTANCE + HEADER_PROTECTION_SAMPLE_LEN)
        .saturating_sub(pn_length.get() + AEAD_TAG_LEN);
    let padding = NonZeroUsize::new(plaintext_min.saturating_sub(close.encoded_len()));
    let plaintext_len = close.encoded_len() + padding.map_or(0, NonZeroUsize::get);
    let length = VarInt::try_from(pn_length.get() + plaintext_len + AEAD_TAG_LEN);
    // invariant: the packet number, two frames of a few bytes and the tag
    // stay far below the variable-length integer limit.
    let length = length.expect("the Length of a small packet is a variable-length integer");
    let header = LongPacketHeader::initial_for(
        version,
        *client_scid,
        *scid,
        VarIntWidth::One,
        Bytes::new(),
        pn_length,
        VarIntField::shortest(length),
    );
    // invariant: a one-byte Token Length field states the length of an
    // empty token.
    let header = header.expect("an empty token fits any width");
    let pn_offset = header.packet_number_offset();

    let mut packet = Vec::new();
    write_long_packet_header(&mut packet, header);
    packet.extend_from_slice(truncated.as_bytes());
    let header_len = packet.len();
    write_connection_close_frame(&mut packet, close);
    if let Some(padding) = padding {
        write_padding_run(&mut packet, PaddingRun::new(padding));
    }
    packet.resize(packet.len() + AEAD_TAG_LEN, 0);

    // invariant: the packet holds the header and the tag, and its payload
    // is far below the AEAD limit.
    packet_key
        .seal(packet_number, &mut packet, header_len)
        .expect("the packet holds its header, payload and tag");
    // invariant: the payload was sized so that the sample exists, and the
    // packet number offset follows the first byte.
    header_key
        .apply(&mut packet, pn_offset)
        .expect("the packet holds the header protection sample");
    Bytes::from(packet)
}

#[cfg(test)]
mod tests {
    use super::{encode_initial_close, encode_invalid_token_close};
    use bytes::Bytes;
    use core::marker::PhantomData;
    use nitori_crypto_aws_lc::AwsLcBackend;
    use sakuya_packet_protection_v1::{
        header_protection::HeaderProtectionKey,
        initial::{INITIAL_AEAD, InitialSecrets},
        packet_key::PacketKey,
    };
    use sakuya_stream_v1::connection::TransportImmediateClose;
    use sakuya_var_int::VarInt;
    use sakuya_wire::{header::codec::read_long_header, parts::List};
    use sakuya_wire_v1 as v1;
    use sakuya_wire_v1::connection_id::ConnectionId;
    use sakuya_wire_v1::{
        frame::{FrameRun, connection_close::CloseErrorCode, set::Frames},
        header::{LongPacketType, TypeFields, codec::read_long_packet},
        packet_number::PacketNumber,
        transport_error::TransportErrorCode,
    };

    fn cid(bytes: &[u8]) -> ConnectionId {
        ConnectionId::new(bytes).unwrap()
    }

    /// Opens `datagram` as the client would: reads the Initial packet,
    /// removes header protection and packet protection with the keys of the
    /// server's Initial secret derived from `client_dcid`, and returns the
    /// packet, the packet number and the payload.
    fn open<'a>(
        datagram: &'a [u8],
        client_dcid: &ConnectionId,
    ) -> (v1::header::LongPacket<&'a [u8]>, PacketNumber, Vec<u8>) {
        let mut input = datagram;
        let header = read_long_header(&mut input).unwrap();
        let packet = read_long_packet(&mut input, header).unwrap();
        assert!(input.is_empty(), "the datagram holds one packet");
        let TypeFields::Initial { bounds, .. } = packet.fields() else {
            panic!("expected an Initial packet, got {:?}", packet.fields());
        };
        assert_eq!(bounds.end(), datagram.len());

        let secrets = InitialSecrets::derive(&AwsLcBackend, client_dcid).unwrap();
        let key = PacketKey::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.server).unwrap();
        let hp = HeaderProtectionKey::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.server).unwrap();
        let mut private = datagram.to_vec();
        let truncated = hp
            .remove(&mut private, bounds.packet_number_offset())
            .unwrap();
        // The reserved bits are 0 once header protection is removed.
        assert_eq!(private[0] & 0x0c, 0);
        let number = truncated.decode(None);
        let header_len = bounds.packet_number_offset() + truncated.encoded_len().get();
        let payload = key.open(number, &mut private, header_len).unwrap().to_vec();
        (packet, number, payload)
    }

    #[test]
    fn the_client_reads_an_invalid_token_close() {
        let client_dcid = cid(&[0x11; 8]);
        let client_scid = cid(&[0x22; 5]);
        let scid = cid(&[0x33; 12]);
        let datagram = encode_invalid_token_close(&AwsLcBackend, &client_dcid, &client_scid, &scid);

        let (packet, number, payload) = open(&datagram, &client_dcid);
        assert_eq!(packet.packet_type(), LongPacketType::Initial);
        assert!(packet.fixed_bit());
        assert_eq!(packet.version(), v1::header::VERSION);
        assert_eq!(packet.dcid(), &client_scid);
        assert_eq!(packet.scid(), &scid);
        let TypeFields::Initial { token, .. } = packet.fields() else {
            unreachable!()
        };
        assert!(token.is_empty());
        assert_eq!(number, PacketNumber::ZERO);

        let mut frames = Frames::new(payload.as_slice(), PhantomData::<List![v1::Part]>);
        let Some(FrameRun::ConnectionClose(close)) =
            frames.next().map(|frame| frame.unwrap().extract())
        else {
            panic!("the payload starts with a CONNECTION_CLOSE frame");
        };
        let CloseErrorCode::Transport { code, frame_type } = close.error_code() else {
            panic!("expected a transport CONNECTION_CLOSE, got {close:?}");
        };
        assert_eq!(code.get(), TransportErrorCode::INVALID_TOKEN);
        assert_eq!(frame_type.get(), VarInt::ZERO);
        assert!(close.reason_phrase().is_empty());
        for frame in frames {
            let run = frame.unwrap().extract();
            assert!(matches!(run, FrameRun::Padding(_)), "{run:?}");
        }
    }

    const CLIENT_DCID: [u8; 8] = [0x11; 8];

    /// The close whose reason phrase is `phrase`, in at most `max_len`
    /// bytes.
    fn close_within(phrase: &[u8], max_len: usize) -> Bytes {
        let close = TransportImmediateClose {
            code: TransportErrorCode::CONNECTION_REFUSED,
            frame_type: None,
            reason_phrase: Bytes::copy_from_slice(phrase),
        };
        encode_initial_close(
            &AwsLcBackend,
            &cid(&CLIENT_DCID),
            &cid(&[0x22; 5]),
            &cid(&[0x33; 12]),
            &close,
            max_len,
        )
    }

    fn phrase_of(datagram: &[u8]) -> Vec<u8> {
        let (_, _, payload) = open(datagram, &cid(&CLIENT_DCID));
        let mut frames = Frames::new(payload.as_slice(), PhantomData::<List![v1::Part]>);
        let Some(FrameRun::ConnectionClose(close)) =
            frames.next().map(|frame| frame.unwrap().extract())
        else {
            panic!("the payload starts with a CONNECTION_CLOSE frame");
        };
        close.reason_phrase().to_vec()
    }

    /// The phrase sent when the close that carries all of `phrase` is
    /// `over` bytes longer than `max_len`.
    fn phrase_cut_by(phrase: &[u8], over: usize) -> Vec<u8> {
        let full = close_within(phrase, usize::MAX);
        let cut = close_within(phrase, full.len() - over);
        assert!(cut.len() <= full.len() - over);
        phrase_of(&cut)
    }

    #[test]
    fn a_reason_phrase_is_cut_only_past_max_len() {
        let phrase = [b'a'; 200];
        let full = close_within(&phrase, usize::MAX);
        assert_eq!(close_within(&phrase, full.len()), full);
        let cut = close_within(&phrase, full.len() - 1);
        assert_eq!(cut.len(), full.len() - 1);
        assert_eq!(phrase_of(&cut), phrase[..199]);
    }

    #[test]
    fn a_utf8_reason_phrase_is_cut_at_a_character_boundary() {
        let mut phrase = "a".repeat(100);
        phrase.push_str("\u{20ac}bb");
        let phrase = phrase.as_bytes();
        // The euro sign takes bytes 100 to 102: a cut after all three keeps
        // it, and one inside it drops it whole.
        assert_eq!(phrase_cut_by(phrase, 2), phrase[..103]);
        for over in 3..=5 {
            assert_eq!(phrase_cut_by(phrase, over), phrase[..100], "{over}");
        }
    }

    #[test]
    fn a_reason_phrase_that_is_not_utf8_is_cut_at_a_byte() {
        let mut phrase = vec![b'a'; 100];
        phrase.extend_from_slice(&[0xe2, 0x82, 0xac, 0xff]);
        assert_eq!(phrase_cut_by(&phrase, 2), phrase[..102]);
    }

    #[test]
    fn the_client_keys_open_it_for_empty_connection_ids() {
        // With an empty source connection ID on both sides, the header is as
        // short as it gets; the sample is still within the packet.
        let client_dcid = cid(&[0x44; 8]);
        let datagram = encode_invalid_token_close(
            &AwsLcBackend,
            &client_dcid,
            &ConnectionId::EMPTY,
            &ConnectionId::EMPTY,
        );
        let (packet, _, payload) = open(&datagram, &client_dcid);
        assert!(packet.dcid().is_empty());
        assert!(packet.scid().is_empty());
        assert_eq!(payload[..4], [0x1c, 0x0b, 0x00, 0x00]);

        // Another connection's keys do not open it.
        let mut input = &datagram[..];
        let header = read_long_header(&mut input).unwrap();
        let read = read_long_packet(&mut input, header).unwrap();
        let TypeFields::Initial { bounds, .. } = read.fields() else {
            unreachable!()
        };
        let other = InitialSecrets::derive(&AwsLcBackend, &cid(&[0x55; 8])).unwrap();
        let key = PacketKey::derive(&AwsLcBackend, INITIAL_AEAD, &other.server).unwrap();
        let hp = HeaderProtectionKey::derive(&AwsLcBackend, INITIAL_AEAD, &other.server).unwrap();
        let mut private = datagram.to_vec();
        let truncated = hp
            .remove(&mut private, bounds.packet_number_offset())
            .unwrap();
        let header_len = bounds.packet_number_offset() + truncated.encoded_len().get();
        assert!(
            key.open(truncated.decode(None), &mut private, header_len)
                .is_err()
        );
    }
}
