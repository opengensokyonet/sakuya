//! Datagrams and packets written, read back with the receiving side's
//! opening.

mod app_limited;
mod attempt_room;

use core::num::NonZeroUsize;
use sakuya_wire_v1::frame::write::{AckOnlyClass, InFlightClass, ToPacketEndFrame};

use bytes::{Bytes, BytesMut};
use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::{AeadAlgorithm, HashAlgorithm};
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_recovery_v1::{
    congestion::{
        CongestionContext, CongestionController, InFlightPacket, RemovedPacket, SealedPacket,
        SpuriouslyLostPacket,
    },
    pacing::{Pacer, PacingInput},
    pto::{ProbeCount, SecondProbe},
    send_journals::{DequeSealedPacket, DequeSendJournals, SendJournals},
};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, ConnectionIdLength},
    frame::NoLength,
};
use sakuya_wire_v1::{
    frame::{
        ack::AckFrame, crypto::CryptoFrame, path_response::PathResponseFrame, ping::PingFrame,
        stream::StreamFrame,
    },
    protected_packet::{Packet, ProtectedPacket, into_packets},
    stream_id::{Directionality, Initiator, StreamId},
};

use super::*;
use crate::{
    v1::{
        amplification::{AddressValidation, AntiAmplificationFactor},
        keys::OneRttKeys,
        packet_writer::FILL_TOKEN,
        receive::{Opened, ReceiveGeneration, open, open_one_rtt, packet_number_offset},
    },
    write::{Last, NotLast, Supplied},
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Summary {
    Padding,
    Frame(&'static str),
}

impl crate::feedback::InjectSummary<PaddingSummary, ()> for Summary {
    fn inject_summary(_: PaddingSummary) -> Self {
        Self::Padding
    }
}

impl crate::feedback::InjectSummary<crate::v1::pmtu_probe::PmtuProbeSummary, ()> for Summary {
    fn inject_summary(_: crate::v1::pmtu_probe::PmtuProbeSummary) -> Self {
        Self::Frame("ping")
    }
}

type Journals = DequeSendJournals<u64, Summary, ()>;
pub(in crate::v1) type Batch =
    DatagramBatch<DequeSealedPacket, DequeSealedPacket, DequeSealedPacket, usize>;

/// A pacer that only counts what it is charged, and a congestion
/// controller that gives each packet sealed the bytes in flight it was told
/// of.
#[derive(Debug, Default)]
pub(in crate::v1) struct Charged {
    /// The bytes charged to the pacer.
    pub(in crate::v1) charged: usize,
    /// The congestion window; as large as can be when not set.
    pub(in crate::v1) window: Option<usize>,
}

impl CongestionController<u64> for Charged {
    type SentState = usize;
    type LossState = ();
    fn window(&self) -> usize {
        self.window.unwrap_or(usize::MAX)
    }
    fn on_packet_sealed(&mut self, packet: &SealedPacket<u64>) -> usize {
        packet.bytes_in_flight
    }
    fn on_spurious_loss(
        &mut self,
        _: (),
        _: impl Iterator<Item = SpuriouslyLostPacket<u64>>,
        _: &CongestionContext<u64>,
    ) {
    }
    fn on_ce(&mut self, _: u64, _: u64, _: &CongestionContext<u64>) {}
    fn on_lost(
        &mut self,
        _: impl Iterator<Item = InFlightPacket<u64, usize>>,
        _: &CongestionContext<u64>,
    ) {
    }
    fn on_persistent_congestion(&mut self, _: &CongestionContext<u64>) {}
    fn wants_recovery_send(&mut self) -> bool {
        false
    }
    fn on_acked(
        &mut self,
        _: impl Iterator<Item = InFlightPacket<u64, usize>>,
        _: &CongestionContext<u64>,
    ) {
    }
    fn on_removed(
        &mut self,
        _: impl Iterator<Item = RemovedPacket<usize>>,
        _: &CongestionContext<u64>,
    ) {
    }
    fn on_max_datagram_size_changed(&mut self, _: usize, _: bool, _: &CongestionContext<u64>) {}
}

impl Pacer<u64> for Charged {
    fn next_release(&self) -> Option<u64> {
        None
    }
    fn allowance(&self) -> usize {
        usize::MAX
    }
    fn refill(&mut self, _: u64, _: PacingInput) -> bool {
        false
    }
    fn on_charged(&mut self, bytes: usize) {
        self.charged += bytes;
    }
}

const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

fn dcid() -> ConnectionId {
    ConnectionId::new(&DCID).unwrap()
}

fn scid() -> ConnectionId {
    ConnectionId::new(&[7, 7, 7, 7]).unwrap()
}

/// What the end of a datagram is charged to.
pub(in crate::v1) struct Accounts {
    congestion: LinkPathCongestionState<u64>,
    pacer: Charged,
    amplification: AntiAmplification,
    /// The length of the connection IDs this side asks the peer to send
    /// with: that of [`scid`] unless a test changes it.
    pub(in crate::v1) local_id_length: ConnectionIdLength,
    /// The marking of the datagrams started: Not-ECT unless a test changes
    /// it.
    ecn: EcnMarking,
}

impl Accounts {
    pub(in crate::v1) fn new() -> Self {
        let mut amplification = AntiAmplification::new(AntiAmplificationFactor::MAX);
        amplification.received(1000);
        Self {
            congestion: LinkPathCongestionState::new(),
            pacer: Charged::default(),
            amplification,
            local_id_length: scid().length(),
            ecn: EcnMarking::NotEct,
        }
    }

    pub(in crate::v1) fn start<'b>(
        &'b mut self,
        batch: &'b mut Batch,
        role: Role,
        max_len: usize,
        in_flight_room: usize,
        probe: bool,
    ) -> DatagramWriter<'b, DequeSealedPacket, DequeSealedPacket, DequeSealedPacket, Charged, u64>
    {
        batch.start_datagram(
            0,
            dcid(),
            role,
            self.local_id_length,
            max_len,
            in_flight_room,
            probe,
            self.ecn,
            &mut self.congestion,
            &mut self.pacer,
            &mut self.amplification,
        )
    }

    /// The anti-amplification credit left of the 3000 bytes given.
    fn credit(&self) -> u64 {
        self.amplification
            .credit(AddressValidation::NotValidated)
            .unwrap()
    }
}

fn initial_keys() -> DirectionKeys<AwsLcBackend> {
    let secrets = InitialSecrets::derive(&AwsLcBackend, &dcid()).unwrap();
    DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client)
}

fn secret(byte: u8) -> TrafficSecret {
    TrafficSecret::new(HashAlgorithm::Sha256, &[byte; 32]).unwrap()
}

fn handshake_keys() -> DirectionKeys<AwsLcBackend> {
    DirectionKeys::derive(&AwsLcBackend, AeadAlgorithm::Aes128Gcm, &secret(3))
}

/// The 1-RTT keys of the sender, and those of the receiver.
pub(in crate::v1) fn one_rtt_keys() -> (OneRttKeys<AwsLcBackend, u64>, OneRttKeys<AwsLcBackend, u64>)
{
    let mut sender = OneRttKeys::NotYet;
    drop(sender.install(AwsLcBackend, AeadAlgorithm::Aes128Gcm, secret(1), secret(2)));
    let mut receiver = OneRttKeys::NotYet;
    drop(receiver.install(AwsLcBackend, AeadAlgorithm::Aes128Gcm, secret(2), secret(1)));
    (sender, receiver)
}

fn crypto(data: &'static [u8]) -> CryptoFrame<Bytes> {
    CryptoFrame::new(
        VarIntField::shortest(VarInt::ZERO),
        VarIntWidth::One,
        Bytes::from_static(data),
    )
    .unwrap()
}

fn stream_to_end(data: &'static [u8]) -> StreamFrame<Bytes, NoLength> {
    let id = StreamId::new(Initiator::Client, Directionality::Bidirectional, 0).unwrap();
    StreamFrame::without_length(
        VarIntField::shortest(id),
        None,
        Bytes::from_static(data),
        false,
    )
    .unwrap()
}

/// The protected packets of `datagram`.
fn packets(datagram: &[u8]) -> Vec<ProtectedPacket<BytesMut>> {
    into_packets(
        BytesMut::from(datagram),
        ConnectionIdLength::new(DCID.len()).unwrap(),
    )
    .map(|packet| match packet.unwrap() {
        Packet::Protected(packet) => packet,
        other => panic!("not a protected packet: {other:?}"),
    })
    .collect()
}

/// `packet` opened with `keys`: what was opened and the plaintext payload.
fn opened(
    keys: &DirectionKeys<AwsLcBackend>,
    packet: ProtectedPacket<BytesMut>,
) -> (Opened, Vec<u8>) {
    let pn_offset = packet_number_offset(&packet).unwrap();
    let mut bytes = packet.into_bytes();
    let opened = open(keys, &mut bytes, pn_offset, None).unwrap();
    let payload = bytes[opened.payload.clone()].to_vec();
    (opened, payload)
}

/// The record of the first packet `journals` sealed into `packet`.
fn record(
    journals: &mut Journals,
    packet: DequeSealedPacket,
) -> sakuya_recovery_v1::send_journals::SentPacketRecord<u64, Summary, ()> {
    journals.sent(packet, 1).clone()
}

#[test]
fn a_client_initial_and_a_handshake_packet_are_coalesced_and_padded_to_1200() {
    let (ik, hk) = (initial_keys(), handshake_keys());
    let (mut initial, mut handshake) = (Journals::new(), Journals::new());
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(4).unwrap());
    let finished = {
        let mut datagram = accounts.start(&mut batch, Role::Client, 1500, 1500, false);
        {
            let packet = datagram
                .start_initial_packet(initial.start_attempt(()), &ik, None, scid(), Bytes::new())
                .unwrap();
            let mut open = packet.open::<InFlightClass>();
            open.write_frame(crypto(b"hello"), Summary::Frame("crypto"))
                .unwrap();
            open.conclude(&FILL_TOKEN, true);
        }
        assert_eq!(datagram.floor(), 1200, "a client's Initial packet");
        {
            let packet = datagram
                .start_handshake_packet(handshake.start_attempt(()), &hk, None, scid())
                .unwrap();
            let mut open = packet.open::<InFlightClass>();
            open.write_frame(PingFrame, Summary::Frame("ping")).unwrap();
            open.conclude(&FILL_TOKEN, false);
        }
        datagram.finish()
    };
    assert_eq!(
        finished,
        Some(1200),
        "the size, for the connection ID's use"
    );
    let bytes: Vec<Vec<u8>> = batch.datagrams().map(<[u8]>::to_vec).collect();
    assert_eq!(bytes.len(), 1);
    assert_eq!(bytes[0].len(), 1200);

    let mut read = packets(&bytes[0]).into_iter();
    let (first, second) = (read.next().unwrap(), read.next().unwrap());
    assert!(read.next().is_none());
    let first_len = first.bytes().len();
    let second_len = second.bytes().len();
    // the Length fields split the datagram where the packets end
    assert_eq!(first_len + second_len, 1200);
    let (opened_initial, payload) = opened(&ik, first);
    assert_eq!(opened_initial.number, PacketNumber::ZERO);
    assert_eq!(payload[..2], [0x06, 0x00]); // CRYPTO, Offset 0
    assert_eq!(payload.len(), crypto(b"hello").encoded_len());
    let (opened_handshake, payload) = opened(&hk, second);
    assert_eq!(opened_handshake.number, PacketNumber::ZERO);
    assert_eq!(payload[0], 0x01); // PING, then PADDING
    assert!(payload[1..].iter().all(|&b| b == 0));

    // the end of the datagram is charged once
    assert_eq!(accounts.congestion.bytes_in_flight(), 1200);
    assert_eq!(accounts.pacer.charged, 1200);
    assert_eq!(accounts.credit(), 3000 - 1200);

    let entry = batch.take_accepted(1).next().unwrap();
    assert_eq!(entry.len(), 1200);
    assert!(batch.is_empty());
    // each packet is charged its own bytes in flight
    let (initial_packet, handshake_packet) = (entry.initial.unwrap(), entry.handshake.unwrap());
    assert_eq!(
        initial_packet.in_flight.as_ref().map(|charge| charge.bytes),
        Some(first_len)
    );
    assert_eq!(
        handshake_packet
            .in_flight
            .as_ref()
            .map(|charge| charge.bytes),
        Some(second_len)
    );
    // and is told of the bytes in flight once it is sealed: those of the
    // packets before it in the datagram, and its own
    assert_eq!(
        initial_packet
            .in_flight
            .as_ref()
            .map(|charge| charge.sent_state),
        Some(first_len)
    );
    assert_eq!(
        handshake_packet
            .in_flight
            .as_ref()
            .map(|charge| charge.sent_state),
        Some(1200)
    );
    let initial_record = record(&mut initial, initial_packet.sealed);
    assert_eq!(initial_record.bytes, first_len);
    assert_eq!(initial_record.summaries[..], [Summary::Frame("crypto")]);
    assert!(initial_record.ack_eliciting && initial_record.in_flight);
    let handshake_record = record(&mut handshake, handshake_packet.sealed);
    assert_eq!(handshake_record.bytes, second_len);
    assert_eq!(
        handshake_record.summaries[..],
        [Summary::Frame("ping"), Summary::Padding]
    );
    assert!(entry.application_data.is_none());
    assert_eq!(initial.next_packet_number(), PacketNumber::new(1).unwrap());
}

#[test]
fn a_datagram_goes_to_the_link_with_its_marking_and_each_packet_records_it() {
    let (ik, hk) = (initial_keys(), handshake_keys());
    let (mut initial, mut handshake) = (Journals::new(), Journals::new());
    let mut accounts = Accounts::new();
    accounts.ecn = EcnMarking::Ect0;
    let mut batch = Batch::new(NonZeroUsize::new(4).unwrap());
    let finished = {
        let mut datagram = accounts.start(&mut batch, Role::Client, 1500, 1500, false);
        {
            let packet = datagram
                .start_initial_packet(initial.start_attempt(()), &ik, None, scid(), Bytes::new())
                .unwrap();
            let mut open = packet.open::<InFlightClass>();
            open.write_frame(crypto(b"hello"), Summary::Frame("crypto"))
                .unwrap();
            open.conclude(&FILL_TOKEN, true);
        }
        {
            let packet = datagram
                .start_handshake_packet(handshake.start_attempt(()), &hk, None, scid())
                .unwrap();
            let mut open = packet.open::<InFlightClass>();
            open.write_frame(PingFrame, Summary::Frame("ping")).unwrap();
            open.conclude(&FILL_TOKEN, false);
        }
        datagram.finish()
    };
    assert!(finished.is_some());
    assert_eq!(batch.outgoing()[0].ecn, EcnMarking::Ect0);
    let entry = batch.take_accepted(1).next().unwrap();
    // the packets coalesced into the datagram share its IP header
    // (RFC 9000 §13.4.1)
    let initial_record = record(&mut initial, entry.initial.unwrap().sealed);
    assert_eq!(initial_record.ecn, EcnMarking::Ect0);
    let handshake_record = record(&mut handshake, entry.handshake.unwrap().sealed);
    assert_eq!(handshake_record.ecn, EcnMarking::Ect0);
}

#[test]
fn an_uncharged_datagram_is_not_ect() {
    let ik = initial_keys();
    let mut initial = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(4).unwrap());
    {
        let mut datagram = batch.start_uncharged_datagram(
            0,
            dcid(),
            Role::Client,
            accounts.local_id_length,
            1200,
            &mut accounts.congestion,
            &mut accounts.pacer,
            &mut accounts.amplification,
            (),
        );
        let packet = datagram
            .start_initial_packet(initial.start_attempt(()), &ik, None, scid(), Bytes::new())
            .unwrap();
        let mut open = packet.open::<InFlightClass>();
        open.write_frame(PingFrame, Summary::Frame("ping")).unwrap();
        open.conclude(&FILL_TOKEN, false);
    }
    assert_eq!(batch.outgoing()[0].ecn, EcnMarking::NotEct);
    let entry = batch.take_accepted(1).next().unwrap();
    let record = record(&mut initial, entry.initial.unwrap().sealed);
    assert_eq!(record.ecn, EcnMarking::NotEct);
}

#[test]
fn a_short_packet_is_padded_for_the_header_protection_sample() {
    let (sender, receiver) = one_rtt_keys();
    let mut application = Journals::new();
    let mut usage = AeadUsage::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
        let mut packet = datagram
            .start_one_rtt_packet(
                application.start_attempt(()),
                sender.send().unwrap(),
                &mut usage,
                None,
            )
            .unwrap();
        packet.mark_pmtu_probe();
        let mut open = packet.open::<InFlightClass>();
        open.write_frame(PingFrame, Summary::Frame("ping")).unwrap();
    }
    let bytes = batch.datagrams().next().unwrap().to_vec();
    // first byte, DCID, a one-byte packet number, PING and two PADDING, tag
    assert_eq!(bytes.len(), 1 + 8 + 1 + 3 + 16);
    let mut packet = BytesMut::from(&bytes[..]);
    let (opened, _) = open_one_rtt(
        receiver.receive().unwrap(),
        &crate::share::SoleLogicalPath,
        None,
        &mut packet,
        9,
        None,
    )
    .unwrap();
    assert_eq!(packet[opened.payload.clone()], [0x01, 0x00, 0x00]);
    assert_eq!(opened.first_byte & 0x24, 0, "spin bit and Key Phase 0");
    assert_eq!(usage.sealed_with_current(), 1);

    let entry = batch.take_first().unwrap();
    let record = record(&mut application, entry.application_data.unwrap().sealed);
    assert!(record.pmtu_probe);
    assert_eq!(
        record.summaries[..],
        [Summary::Frame("ping"), Summary::Padding]
    );
}

#[test]
fn a_stale_probe_size_writes_nothing_even_with_the_probe_floor_and_mark() {
    use crate::{frame_source::FrameSource, v1::pmtu_probe::PendingPmtuProbe};

    let (sender, _) = one_rtt_keys();
    let mut application = Journals::new();
    let mut usage = AeadUsage::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    let mut pending = PendingPmtuProbe::default();
    drop(pending.set(Some(1326)));
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1326, 1326, false);
        datagram.raise_floor(1326);
        let mut packet = datagram
            .start_one_rtt_packet(
                application.start_attempt(()),
                sender.send().unwrap(),
                &mut usage,
                None,
            )
            .unwrap();
        packet.mark_pmtu_probe();
        let open = packet.open::<InFlightClass>();
        let before = open.buffer_len();
        let supplied = pending.supply(1389, open);
        assert_eq!(supplied.buffer_len(), before);
        supplied.conclude(&FILL_TOKEN, false);
    }
    assert_eq!(pending.size(), Some(1326));
    assert!(batch.is_empty());
    assert_eq!(application.next_packet_number(), PacketNumber::ZERO);
    assert_eq!(usage.sealed_with_current(), 0);
}

#[test]
fn a_datagram_is_22_bytes_longer_than_the_local_connection_ids() {
    let (sender, receiver) = one_rtt_keys();
    let mut application = Journals::new();
    let mut usage = AeadUsage::new();
    let mut accounts = Accounts::new();
    accounts.local_id_length = ConnectionIdLength::new(8).unwrap();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
        let packet = datagram
            .start_one_rtt_packet(
                application.start_attempt(()),
                sender.send().unwrap(),
                &mut usage,
                None,
            )
            .unwrap();
        let mut open = packet.open::<InFlightClass>();
        open.write_frame(PingFrame, Summary::Frame("ping")).unwrap();
    }
    let bytes = batch.datagrams().next().unwrap().to_vec();
    // first byte, DCID, a one-byte packet number, PING and two PADDING for
    // the sample, tag: 29 bytes, one short of the 8-byte connection IDs
    // this side asks for and 22 (RFC 9000 §10.3)
    assert_eq!(bytes.len(), 8 + 22);
    let mut packet = BytesMut::from(&bytes[..]);
    let (opened, _) = open_one_rtt(
        receiver.receive().unwrap(),
        &crate::share::SoleLogicalPath,
        None,
        &mut packet,
        9,
        None,
    )
    .unwrap();
    assert_eq!(packet[opened.payload.clone()], [0x01, 0x00, 0x00, 0x00]);
}

#[test]
fn a_packet_after_a_key_update_has_the_next_key_phase() {
    let (mut sender, receiver) = one_rtt_keys();
    drop(sender.initiate_update());
    let mut application = Journals::new();
    let mut usage = AeadUsage::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
        let packet = datagram
            .start_one_rtt_packet(
                application.start_attempt(()),
                sender.send().unwrap(),
                &mut usage,
                None,
            )
            .unwrap();
        let mut open = packet.open::<InFlightClass>();
        open.write_frame(PingFrame, Summary::Frame("ping")).unwrap();
    }
    let mut packet = BytesMut::from(batch.datagrams().next().unwrap());
    // the receiver, still at generation 0, opens it with the next one
    let (opened, generation) = open_one_rtt(
        receiver.receive().unwrap(),
        &crate::share::SoleLogicalPath,
        None,
        &mut packet,
        9,
        None,
    )
    .unwrap();
    assert_eq!(generation, ReceiveGeneration::Next);
    assert_eq!(opened.first_byte & 0x04, 0x04, "Key Phase 1");
    assert_eq!(usage.sealed_with_current(), 1);
}

#[test]
fn padding_goes_before_the_frames_of_a_closed_packet() {
    let (sender, receiver) = one_rtt_keys();
    let mut application = Journals::new();
    let mut usage = AeadUsage::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    let response = PathResponseFrame::new([9; 8]);
    let stream = stream_to_end(b"to the end");
    let stream_len = ToPacketEndFrame::encoded_len(&stream);
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
        let packet = datagram
            .start_one_rtt_packet(
                application.start_attempt(()),
                sender.send().unwrap(),
                &mut usage,
                None,
            )
            .unwrap();
        let mut open = packet.open::<InFlightClass>();
        open.write_frame(response, Summary::Frame("path response"))
            .unwrap();
        // not the last position: it cannot close the packet
        let open = open.into_last().unwrap_err().make_last(&FILL_TOKEN);
        let closed = open.write_last(stream, Summary::Frame("stream")).unwrap();
        Supplied::<_, _, Last>::Closed(closed).conclude(&FILL_TOKEN, false);
    }
    let bytes = batch.datagrams().next().unwrap().to_vec();
    // PATH_RESPONSE expands the datagram (RFC 9000 §8.2.2)
    assert_eq!(bytes.len(), 1200);
    let mut packet = BytesMut::from(&bytes[..]);
    let (opened, _) = open_one_rtt(
        receiver.receive().unwrap(),
        &crate::share::SoleLogicalPath,
        None,
        &mut packet,
        9,
        None,
    )
    .unwrap();
    let payload = &packet[opened.payload.clone()];
    let frames = 9 + stream_len;
    let padding = payload.len() - frames;
    assert!(payload[..padding].iter().all(|&b| b == 0));
    assert_eq!(payload[padding], 0x1b); // PATH_RESPONSE
    assert_eq!(payload[padding + 9] & 0xf8, 0x08); // STREAM
    assert!(payload.ends_with(b"to the end"));

    let record = record(
        &mut application,
        batch.take_first().unwrap().application_data.unwrap().sealed,
    );
    assert_eq!(
        record.summaries[..],
        [
            Summary::Frame("path response"),
            Summary::Frame("stream"),
            Summary::Padding
        ]
    );
}

#[test]
fn a_packet_without_frames_takes_its_header_back() {
    let hk = handshake_keys();
    let mut handshake = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
        {
            let packet = datagram
                .start_handshake_packet(handshake.start_attempt(()), &hk, None, scid())
                .unwrap();
            let open = packet.open::<InFlightClass>();
            assert!(open.remaining() > 0);
        }
        assert_eq!(datagram.len(), 0);
        assert!(datagram.is_empty());
        assert_eq!(datagram.finish(), None, "an empty datagram uses nothing");
    }
    assert!(batch.is_empty());
    assert_eq!(handshake.next_packet_number(), PacketNumber::ZERO);
    assert_eq!(accounts.congestion.bytes_in_flight(), 0);
    assert_eq!(accounts.pacer.charged, 0);
    assert_eq!(accounts.credit(), 3000);
}

#[test]
fn a_frame_that_does_not_fit_comes_back_unwritten() {
    let (sender, _) = one_rtt_keys();
    let mut application = Journals::new();
    let mut usage = AeadUsage::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    let mut datagram = accounts.start(&mut batch, Role::Server, 60, 1500, false);
    let packet = datagram
        .start_one_rtt_packet(
            application.start_attempt(()),
            sender.send().unwrap(),
            &mut usage,
            None,
        )
        .unwrap();
    let mut open = packet.open::<InFlightClass>();
    // the datagram, less the header (1 + 8 + 1) and the tag
    assert_eq!(open.remaining(), 60 - 10 - 16);
    let rejected = open
        .write_frame(crypto(&[1; 40]), Summary::Frame("crypto"))
        .unwrap_err();
    assert_eq!(rejected.error().frame_len(), 43);
    assert_eq!(rejected.error().remaining(), 34);
    assert_eq!(rejected.into_frame().data().len(), 40);
    assert_eq!(open.remaining(), 34);

    let rejected = open
        .make_last(&FILL_TOKEN)
        .write_last(stream_to_end(&[2; 40]), Summary::Frame("stream"))
        .unwrap_err();
    assert_eq!(rejected.error().remaining(), 34);
    let (open, _) = rejected.into_parts();
    let open = open.into_position::<NotLast>();
    assert_eq!(open.remaining(), 34);
    drop(open);
    assert!(datagram.is_empty());
    assert_eq!(datagram.len(), 0);
}

#[test]
fn ack_only_content_is_not_limited_by_what_may_go_in_flight() {
    let hk = handshake_keys();
    let mut handshake = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 0, false);
        let packet = datagram
            .start_handshake_packet(handshake.start_attempt(()), &hk, None, scid())
            .unwrap();
        let open = packet.open::<InFlightClass>();
        assert_eq!(open.remaining(), 0);
        let mut open = open.into_class::<AckOnlyClass>(&FILL_TOKEN);
        assert!(open.remaining() > 1000);
        let ack = AckFrame::from_packet_ranges(
            [PacketNumber::ZERO..=PacketNumber::new(3).unwrap()],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap();
        open.write_frame(ack, Summary::Frame("ack")).unwrap();
    }
    let len = batch.datagrams().next().unwrap().len();
    assert_eq!(accounts.congestion.bytes_in_flight(), 0);
    assert_eq!(accounts.pacer.charged, 0);
    assert_eq!(accounts.credit(), 3000 - len as u64);
    let packet = batch.take_first().unwrap().handshake.unwrap();
    assert!(packet.in_flight.is_none());
    let record = record(&mut handshake, packet.sealed);
    assert!(!record.ack_eliciting && !record.in_flight);
    assert_eq!(record.summaries[..], [Summary::Frame("ack")]);
}

#[test]
fn a_probe_uses_a_permit() {
    let hk = handshake_keys();
    let mut handshake = Journals::new();
    let mut accounts = Accounts::new();
    accounts.congestion.grant_probe_permits(ProbeCount::Two {
        second: SecondProbe::RepeatsCrypto,
    });
    let mut batch = Batch::new(NonZeroUsize::MIN);
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, true);
        let packet = datagram
            .start_handshake_packet(handshake.start_attempt(()), &hk, None, scid())
            .unwrap();
        let mut open = packet.open::<InFlightClass>();
        open.write_frame(PingFrame, Summary::Frame("ping")).unwrap();
    }
    let len = batch.datagrams().next().unwrap().len();
    assert_eq!(accounts.congestion.probe_permits(), 1);
    assert_eq!(accounts.congestion.bytes_in_flight(), len);
    assert_eq!(accounts.pacer.charged, len);
}

#[test]
fn a_packet_of_padding_alone_brings_the_datagram_to_its_floor() {
    let (ik, hk) = (initial_keys(), handshake_keys());
    let (mut initial, mut handshake) = (Journals::new(), Journals::new());
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    {
        let mut datagram = accounts.start(&mut batch, Role::Client, 1500, 1500, false);
        {
            let packet = datagram
                .start_initial_packet(initial.start_attempt(()), &ik, None, scid(), Bytes::new())
                .unwrap();
            let mut open = packet.open::<InFlightClass>();
            open.write_frame(crypto(b"hello"), Summary::Frame("crypto"))
                .unwrap();
            open.conclude(&FILL_TOKEN, true);
        }
        // what was planned for the Handshake packet is gone
        let packet = datagram
            .start_handshake_packet(handshake.start_attempt(()), &hk, None, scid())
            .unwrap();
        drop(packet.open::<InFlightClass>());
    }
    let bytes = batch.datagrams().next().unwrap().to_vec();
    assert_eq!(bytes.len(), 1200);
    let second = packets(&bytes).pop().unwrap();
    let (_, payload) = opened(&hk, second);
    assert!(payload.iter().all(|&b| b == 0));
    let record = record(
        &mut handshake,
        batch.take_first().unwrap().handshake.unwrap().sealed,
    );
    assert_eq!(record.summaries[..], [Summary::Padding]);
    assert!(!record.ack_eliciting && record.in_flight);
}

#[test]
fn a_server_pads_only_an_ack_eliciting_initial_packet() {
    let ik = initial_keys();
    let mut initial = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(2).unwrap());
    let ack = || {
        AckFrame::from_packet_ranges(
            [PacketNumber::ZERO..=PacketNumber::ZERO],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap()
    };
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
        let packet = datagram
            .start_initial_packet(initial.start_attempt(()), &ik, None, scid(), Bytes::new())
            .unwrap();
        let mut open = packet.open::<AckOnlyClass>();
        open.write_frame(ack(), Summary::Frame("ack")).unwrap();
    }
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
        let packet = datagram
            .start_initial_packet(initial.start_attempt(()), &ik, None, scid(), Bytes::new())
            .unwrap();
        let mut open = packet.open::<AckOnlyClass>();
        open.write_frame(ack(), Summary::Frame("ack")).unwrap();
        let mut open = open.into_class::<InFlightClass>(&FILL_TOKEN);
        open.write_frame(crypto(b"hello"), Summary::Frame("crypto"))
            .unwrap();
    }
    let lens: Vec<usize> = batch.datagrams().map(<[u8]>::len).collect();
    assert!(lens[0] < 1200);
    assert_eq!(lens[1], 1200);
    assert!(batch.is_full());
    // the batch keeps its datagrams until they are taken out
    let mut discarded: Vec<_> = batch
        .take_discarded(|datagram| datagram.len() < 1200)
        .collect();
    assert_eq!(discarded.len(), 1);
    assert_eq!(batch.len(), 1);
    assert!(discarded.pop().unwrap().initial.is_some());
}

#[test]
#[should_panic(expected = "at most one packet of each packet number space")]
fn a_second_packet_of_a_space_is_a_mistake() {
    let hk = handshake_keys();
    let mut handshake = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
    {
        let packet = datagram
            .start_handshake_packet(handshake.start_attempt(()), &hk, None, scid())
            .unwrap();
        let mut open = packet.open::<InFlightClass>();
        open.write_frame(PingFrame, Summary::Frame("ping")).unwrap();
        open.conclude(&FILL_TOKEN, true);
    }
    let mut other = Journals::new();
    let _ = datagram.start_handshake_packet(other.start_attempt(()), &hk, None, scid());
}

#[test]
#[should_panic(expected = "a packet with a short header is the last of its datagram")]
fn nothing_follows_a_short_packet() {
    let (sender, _) = one_rtt_keys();
    let hk = handshake_keys();
    let (mut application, mut handshake) = (Journals::new(), Journals::new());
    let mut usage = AeadUsage::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
    {
        let packet = datagram
            .start_one_rtt_packet(
                application.start_attempt(()),
                sender.send().unwrap(),
                &mut usage,
                None,
            )
            .unwrap();
        let mut open = packet.open::<InFlightClass>();
        open.write_frame(PingFrame, Summary::Frame("ping")).unwrap();
    }
    let _ = datagram.start_handshake_packet(handshake.start_attempt(()), &hk, None, scid());
}

#[test]
fn a_panic_neither_seals_nor_batches() {
    let hk = handshake_keys();
    let mut handshake = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    let unwound = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
        let packet = datagram
            .start_handshake_packet(handshake.start_attempt(()), &hk, None, scid())
            .unwrap();
        let mut open = packet.open::<InFlightClass>();
        open.write_frame(PingFrame, Summary::Frame("ping")).unwrap();
        panic!("a frame source panicked");
    }));
    assert!(unwound.is_err());
    assert!(batch.is_empty());
    assert_eq!(handshake.next_packet_number(), PacketNumber::ZERO);
    assert_eq!(accounts.congestion.bytes_in_flight(), 0);
}

#[test]
fn a_probe_with_only_an_ack_uses_no_permit() {
    let hk = handshake_keys();
    let mut handshake = Journals::new();
    let mut accounts = Accounts::new();
    accounts.congestion.grant_probe_permits(ProbeCount::Two {
        second: SecondProbe::RepeatsCrypto,
    });
    let mut batch = Batch::new(NonZeroUsize::MIN);
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, true);
        let packet = datagram
            .start_handshake_packet(handshake.start_attempt(()), &hk, None, scid())
            .unwrap();
        let mut open = packet.open::<AckOnlyClass>();
        let ack = AckFrame::from_packet_ranges(
            [PacketNumber::ZERO..=PacketNumber::ZERO],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap();
        open.write_frame(ack, Summary::Frame("ack")).unwrap();
    }
    assert_eq!(batch.len(), 1);
    assert_eq!(accounts.congestion.probe_permits(), 2);
    assert_eq!(accounts.congestion.bytes_in_flight(), 0);
}

#[test]
fn a_datagram_taken_out_takes_its_bytes_with_it() {
    let ik = initial_keys();
    let mut initial = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(2).unwrap());
    let ack = || {
        AckFrame::from_packet_ranges(
            [PacketNumber::ZERO..=PacketNumber::ZERO],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap()
    };
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
        let packet = datagram
            .start_initial_packet(initial.start_attempt(()), &ik, None, scid(), Bytes::new())
            .unwrap();
        let mut open = packet.open::<AckOnlyClass>();
        open.write_frame(ack(), Summary::Frame("ack")).unwrap();
    }
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
        let packet = datagram
            .start_initial_packet(initial.start_attempt(()), &ik, None, scid(), Bytes::new())
            .unwrap();
        let mut open = packet.open::<InFlightClass>();
        open.write_frame(crypto(b"hello"), Summary::Frame("crypto"))
            .unwrap();
    }
    let later = batch.datagrams().nth(1).unwrap().to_vec();
    let discarded: Vec<_> = batch
        .take_discarded(|datagram| datagram.len() < 1200)
        .collect();
    assert_eq!(discarded.len(), 1);
    // what goes to the link and what settles it stay paired
    let lens: Vec<usize> = batch.entries().map(BatchedDatagram::len).collect();
    let outgoing = batch.outgoing();
    assert_eq!(outgoing.len(), lens.len());
    for (outgoing, len) in outgoing.iter().zip(lens) {
        assert_eq!(outgoing.payload.len(), len);
    }
    assert_eq!(outgoing[0].payload[..], later[..]);
    drop(outgoing);
    assert_eq!(batch.entries().next().unwrap().len(), 1200);
}

/// The datagrams of two recovery layers alternate, one of them counts
/// nothing in flight, and one more is sealed before the charges come back.
#[test]
fn a_datagram_gets_back_what_it_counted_at_its_own_recovery_layer() {
    let ik = initial_keys();
    let mut initial = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(6).unwrap());
    let layers = [0, 1].map(RecoveryLayerId::numbered);
    let ping = |batch: &mut Batch, initial: &mut Journals, accounts: &mut Accounts| {
        let mut datagram = accounts.start(batch, Role::Client, 1500, 1500, false);
        let packet = datagram
            .start_initial_packet(initial.start_attempt(()), &ik, None, scid(), Bytes::new())
            .unwrap();
        let mut open = packet.open::<InFlightClass>();
        open.write_frame(PingFrame, Summary::Frame("ping")).unwrap();
    };
    let charges = |batch: &Batch| -> Vec<Option<usize>> {
        let packets = batch.entries().map(|datagram| datagram.initial.as_ref());
        packets
            .map(|packet| packet?.in_flight.as_ref().map(|charge| charge.sent_state))
            .collect()
    };
    for layer in [0, 1, 0, 1] {
        ping(&mut batch, &mut initial, &mut accounts);
        batch.record_last_layer(layers[layer], (layer == 1).then_some(1200));
    }
    send_ack(&mut batch, &mut initial, &mut accounts);
    batch.record_last_layer(layers[0], None);
    let before = charges(&batch);
    assert_eq!(before.iter().flatten().count(), 4);

    let [first, second] = layers.map(|layer| batch.take_charges(layer).collect::<Vec<_>>());
    assert_eq!([first.len(), second.len()], [3, 2]);
    assert!(first.iter().all(|datagram| datagram.pmtu_probe.is_none()));
    assert!(
        second
            .iter()
            .all(|datagram| datagram.pmtu_probe == Some(1200))
    );
    assert!(charges(&batch).iter().all(Option::is_none));
    ping(&mut batch, &mut initial, &mut accounts);
    batch.record_last_layer(layers[0], None);
    let last = charges(&batch).pop().unwrap();
    assert!(last.is_some());

    let mut held = [first, second].map(|datagrams| {
        let mut held = HeldCharges::new();
        held.hold(&(), datagrams);
        held
    });
    // a batch of another logical path over the same link
    Batch::new(NonZeroUsize::MIN).put_back_charges(layers[0], &(), &mut held[0]);
    for (layer, held) in layers.into_iter().zip(&mut held) {
        batch.put_back_charges(layer, &(), held);
    }
    assert_eq!(charges(&batch), [before, vec![last]].concat());
}

/// Write one datagram of an ACK-only Initial packet into `batch`.
fn send_ack(batch: &mut Batch, initial: &mut Journals, accounts: &mut Accounts) {
    let ik = initial_keys();
    let mut datagram = accounts.start(batch, Role::Server, 1500, 1500, false);
    let packet = datagram
        .start_initial_packet(initial.start_attempt(()), &ik, None, scid(), Bytes::new())
        .unwrap();
    let mut open = packet.open::<AckOnlyClass>();
    open.write_frame(
        AckFrame::from_packet_ranges(
            [PacketNumber::ZERO..=PacketNumber::ZERO],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap(),
        Summary::Frame("ack"),
    )
    .unwrap();
}

#[test]
fn a_round_asks_for_room_as_it_goes_and_keeps_it_once_handed_over() {
    let mut initial = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(4).unwrap());
    // a new batch holds nothing
    assert_eq!(batch.buffer.capacity(), 0);
    assert_eq!(batch.datagrams.capacity(), 0);
    assert_eq!(batch.outgoing.capacity(), 0);

    // the first datagram of the round asks for room for one, in the buffer
    // and in both lists
    send_ack(&mut batch, &mut initial, &mut accounts);
    let first = batch.outgoing[0].len;
    assert!(batch.buffer.capacity() >= 1500 && batch.buffer.capacity() < 2 * 1500);
    assert!(batch.datagrams.capacity() < 4 && batch.outgoing.capacity() < 4);

    // the second asks for the three the round may still take
    send_ack(&mut batch, &mut initial, &mut accounts);
    assert!(batch.buffer.capacity() >= first + 3 * 1500);
    assert!(batch.datagrams.capacity() >= 4 && batch.outgoing.capacity() >= 4);
    // the datagrams lie one after the other
    assert_eq!(batch.outgoing[0].start, 0);
    assert_eq!(batch.outgoing[1].start, batch.outgoing[0].len);

    // a part handed over keeps the round going
    assert_eq!(batch.take_accepted(1).count(), 1);
    assert_eq!(batch.len(), 1);
    assert!(batch.buffer.capacity() > 0);

    // the rest handed over ends it: the memory stays, emptied
    assert_eq!(batch.take_accepted(1).count(), 1);
    assert!(batch.is_empty());
    assert!(batch.buffer.is_empty());
    let capacities = (
        batch.buffer.capacity(),
        batch.datagrams.capacity(),
        batch.outgoing.capacity(),
    );
    assert!(capacities.0 >= 3 * 1500 && capacities.1 >= 4 && capacities.2 >= 4);

    // later rounds write into the same buffer, however often
    for _ in 0..3 {
        for _ in 0..4 {
            send_ack(&mut batch, &mut initial, &mut accounts);
        }
        assert!(batch.is_full());
        assert_eq!(batch.take_accepted(usize::MAX).count(), 4);
        assert_eq!(
            capacities,
            (
                batch.buffer.capacity(),
                batch.datagrams.capacity(),
                batch.outgoing.capacity(),
            )
        );
    }
}

#[test]
fn the_payloads_lent_are_what_was_written_and_the_list_lent_is_reused() {
    let mut initial = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(3).unwrap());
    for _ in 0..3 {
        send_ack(&mut batch, &mut initial, &mut accounts);
    }
    let written: Vec<Vec<u8>> = batch.datagrams().map(<[u8]>::to_vec).collect();
    assert_eq!(written.len(), 3);
    let (pointer, capacity) = {
        let lent = batch.outgoing();
        assert_eq!(lent.len(), 3);
        for (lent, written) in lent.iter().zip(&written) {
            assert_eq!(lent.payload, &written[..]);
            assert_eq!(lent.ecn, EcnMarking::NotEct);
        }
        (lent.as_ptr() as usize, lent.list.capacity())
    };
    // the list is back in the batch, emptied, with its room: lending again
    // takes the same allocation (the standard library reuses it when a vector
    // is rebuilt from an empty iterator, which it does not promise; only
    // the allocation depends on it, not what is lent)
    assert!(batch.lent.is_empty());
    assert_eq!(batch.lent.capacity(), capacity);
    let lent = batch.outgoing();
    assert_eq!(lent.as_ptr() as usize, pointer);
    assert_eq!(lent.len(), 3);
}

#[test]
fn what_the_link_leaves_waits_in_order_and_the_buffer_does_not_grow_with_the_rounds() {
    let mut initial = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(3).unwrap());
    let mut expected: Vec<Vec<u8>> = Vec::new();
    for _ in 0..3 {
        send_ack(&mut batch, &mut initial, &mut accounts);
    }
    expected.extend(batch.datagrams().map(<[u8]>::to_vec));
    // the link takes one datagram of every round, a new one is written after
    // the ones that wait, and the waiting ones keep their bytes and order
    let capacity = batch.buffer.capacity();
    for _ in 0..50 {
        assert_eq!(batch.take_accepted(1).count(), 1);
        expected.remove(0);
        send_ack(&mut batch, &mut initial, &mut accounts);
        expected.push(batch.datagrams().last().unwrap().to_vec());
        let waiting: Vec<Vec<u8>> = batch.datagrams().map(<[u8]>::to_vec).collect();
        assert_eq!(waiting, expected);
        let lens: Vec<usize> = batch.entries().map(BatchedDatagram::len).collect();
        assert_eq!(lens, expected.iter().map(Vec::len).collect::<Vec<_>>());
        // the buffer is not made larger by rounds in which something waits on
        assert_eq!(batch.buffer.capacity(), capacity);
    }
    // partly accepted again and again: the bytes of the accepted ones were
    // moved out of the way at times
    assert!(batch.outgoing[0].start <= batch.buffer.len());
    assert_eq!(batch.take_first().unwrap().len(), expected[0].len());
    assert_eq!(batch.take_accepted(usize::MAX).count(), 2);
    assert!(batch.buffer.is_empty());
}

#[test]
fn a_datagram_given_up_in_the_middle_of_a_waiting_batch_keeps_the_others_in_order() {
    let mut initial = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(5).unwrap());
    // ACK-only datagrams are short, with an ack-eliciting Initial packet a
    // datagram is padded to 1200
    let ik = initial_keys();
    for index in 0..5 {
        if index % 2 == 1 {
            let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
            let packet = datagram
                .start_initial_packet(initial.start_attempt(()), &ik, None, scid(), Bytes::new())
                .unwrap();
            let mut open = packet.open::<InFlightClass>();
            open.write_frame(crypto(b"hello"), Summary::Frame("crypto"))
                .unwrap();
        } else {
            send_ack(&mut batch, &mut initial, &mut accounts);
        }
    }
    let before: Vec<Vec<u8>> = batch.datagrams().map(<[u8]>::to_vec).collect();
    assert_eq!(before.len(), 5);
    let long: Vec<bool> = before
        .iter()
        .map(|datagram| datagram.len() >= 1200)
        .collect();
    assert_eq!(long, [false, true, false, true, false]);
    // the first one went to the link
    assert_eq!(batch.take_accepted(1).count(), 1);
    // the link would not take the long ones
    let mut order = Vec::new();
    let taken: Vec<_> = batch
        .take_discarded(|datagram| {
            order.push(datagram.len());
            datagram.len() >= 1200
        })
        .collect();
    assert_eq!(taken.len(), 2);
    // asked once of each datagram, in order
    assert_eq!(
        order,
        [
            before[1].len(),
            before[2].len(),
            before[3].len(),
            before[4].len()
        ]
    );
    assert!(taken.iter().all(|datagram| datagram.len() >= 1200));
    // the others kept their bytes and order, and lie from the start
    let after: Vec<Vec<u8>> = batch.datagrams().map(<[u8]>::to_vec).collect();
    assert_eq!(after, [before[2].clone(), before[4].clone()]);
    assert_eq!(batch.outgoing[0].start, 0);
    assert_eq!(
        batch.buffer.len(),
        after.iter().map(Vec::len).sum::<usize>()
    );
    // and a datagram written after them lies after them
    send_ack(&mut batch, &mut initial, &mut accounts);
    let after: Vec<Vec<u8>> = batch.datagrams().map(<[u8]>::to_vec).collect();
    assert_eq!(after.len(), 3);
    assert_eq!(after[0], before[2]);
    assert_eq!(after[1], before[4]);
    // none left: the buffer is emptied
    assert_eq!(batch.take_discarded(|_| true).count(), 3);
    assert!(batch.is_empty() && batch.buffer.is_empty());
}

#[test]
fn a_close_packet_sent_again_is_copied_into_the_buffer_after_the_waiting_datagrams() {
    let mut initial = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(4).unwrap());
    send_ack(&mut batch, &mut initial, &mut accounts);
    let first = batch.datagrams().next().unwrap().to_vec();
    let close = Bytes::from_static(b"a sealed close packet");
    batch.push_close_packet(&close);
    batch.push_close_packet(&close);
    send_ack(&mut batch, &mut initial, &mut accounts);
    // the bytes were copied: the close packet is no longer borrowed
    drop(close);
    let datagrams: Vec<&[u8]> = batch.datagrams().collect();
    assert_eq!(datagrams.len(), 4);
    assert_eq!(datagrams[0], &first[..]);
    assert_eq!(datagrams[1], b"a sealed close packet");
    assert_eq!(datagrams[2], b"a sealed close packet");
    assert_eq!(datagrams[3].len(), first.len());
    let lent = batch.outgoing();
    assert_eq!(lent[1].payload, b"a sealed close packet");
    assert_eq!(lent[1].ecn, EcnMarking::NotEct);
    drop(lent);
    let entries: Vec<&BatchedDatagram<_, _, _, _>> = batch.entries().collect();
    assert_eq!(entries[1].len(), 21);
    assert!(entries[1].initial.is_none() && entries[1].application_data.is_none());
    assert_eq!(batch.take_accepted(usize::MAX).count(), 4);
    assert!(batch.buffer.is_empty());
}

#[test]
fn dropping_take_accepted_early_leaves_the_rest_in_order() {
    let mut initial = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(5).unwrap());
    let ik = initial_keys();
    for index in 0..5 {
        if index % 2 == 1 {
            let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
            let packet = datagram
                .start_initial_packet(initial.start_attempt(()), &ik, None, scid(), Bytes::new())
                .unwrap();
            let mut open = packet.open::<InFlightClass>();
            open.write_frame(crypto(b"hello"), Summary::Frame("crypto"))
                .unwrap();
        } else {
            send_ack(&mut batch, &mut initial, &mut accounts);
        }
    }
    let all: Vec<Vec<u8>> = batch.datagrams().map(<[u8]>::to_vec).collect();
    assert_eq!(all.len(), 5);

    // Take 3 accepted datagrams, consume only 1 item, then drop the iterator.
    {
        let mut accepted = batch.take_accepted(3);
        let first = accepted.next().unwrap();
        assert_eq!(first.len(), all[0].len());
    }

    assert_eq!(batch.len(), 2);
    let rest: Vec<Vec<u8>> = batch.datagrams().map(<[u8]>::to_vec).collect();
    assert_eq!(rest, [all[3].clone(), all[4].clone()]);
    let lens: Vec<usize> = batch.entries().map(BatchedDatagram::len).collect();
    assert_eq!(lens, [all[3].len(), all[4].len()]);
    {
        let lent = batch.outgoing();
        assert_eq!(lent.len(), 2);
        assert_eq!(lent[0].payload, &all[3][..]);
        assert_eq!(lent[1].payload, &all[4][..]);
    }

    send_ack(&mut batch, &mut initial, &mut accounts);
    assert_eq!(batch.len(), 3);
    assert_eq!(batch.take_accepted(usize::MAX).count(), 3);
    assert!(batch.is_empty() && batch.buffer.is_empty());
}

#[test]
fn event_packet_snapshots_stay_unallocated_when_unused_and_stay_aligned_across_settlement() {
    use crate::v1::events::PlainPacketSnapshot;
    use sakuya_wire_v1::encryption_level::EncryptionLevel;

    let mut initial = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(4).unwrap());

    // Without recorded event snapshots, no event buffer is allocated.
    send_ack(&mut batch, &mut initial, &mut accounts);
    assert_eq!(batch.event_packets.capacity(), 0);
    let (taken, packets) = batch.take_accepted_with_events(1);
    assert_eq!(taken.count(), 1);
    assert!(packets.is_empty());
    assert_eq!(batch.event_packets.capacity(), 0);

    let snapshot = |number| PlainPacketSnapshot {
        level: EncryptionLevel::Initial,
        number,
        bytes: vec![number as u8],
        header_len: 1,
        wire_len: 17,
        pmtu_probe: false,
    };

    for number in 0..4 {
        send_ack(&mut batch, &mut initial, &mut accounts);
        batch.record_last_packets(vec![snapshot(number)]);
    }

    // Drop index 1 via take_discarded, leaving 0, 2, 3.
    let mut index = 0usize;
    let discarded = batch.take_discarded(|_| {
        let drop_this = index == 1;
        index += 1;
        drop_this
    });
    assert_eq!(discarded.count(), 1);

    // Give up front (index 0), leaving 2, 3.
    assert!(batch.take_first().is_some());

    // Accept prefix 1 (index 2), leaving 3.
    let (accepted, packets) = batch.take_accepted_with_events(1);
    assert_eq!(accepted.count(), 1);
    assert_eq!(packets, [snapshot(2)]);

    let (accepted, packets) = batch.take_accepted_with_events(1);
    assert_eq!(accepted.count(), 1);
    assert_eq!(packets, [snapshot(3)]);
    assert!(batch.event_packets.is_empty());
}

#[test]
fn take_discarded_preserves_partial_event_snapshot_prefix_without_rotation() {
    use crate::v1::events::PlainPacketSnapshot;
    use sakuya_wire_v1::encryption_level::EncryptionLevel;

    let snapshot = |number| PlainPacketSnapshot {
        level: EncryptionLevel::Initial,
        number,
        bytes: vec![number as u8],
        header_len: 1,
        wire_len: 17,
        pmtu_probe: false,
    };

    // Case 1: prefix has snapshots (0, 1), tail has none (2); discard the tail.
    let mut initial = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(4).unwrap());
    for number in 0..3 {
        send_ack(&mut batch, &mut initial, &mut accounts);
        if number < 2 {
            batch.record_last_packets(vec![snapshot(number)]);
        }
    }
    assert_eq!(batch.event_packets.len(), 2);
    assert_eq!(batch.len(), 3);

    let mut index = 0usize;
    let discarded = batch.take_discarded(|_| {
        let drop_this = index == 2;
        index += 1;
        drop_this
    });
    assert_eq!(discarded.count(), 1);
    assert_eq!(batch.len(), 2);
    assert_eq!(batch.event_packets.len(), 2);

    let (accepted, packets) = batch.take_accepted_with_events(2);
    assert_eq!(accepted.count(), 2);
    assert_eq!(packets, [snapshot(0), snapshot(1)]);
    assert!(batch.event_packets.is_empty());

    // Case 2: prefix has snapshots (0, 1), tail has none (2); keep all.
    for number in 0..3 {
        send_ack(&mut batch, &mut initial, &mut accounts);
        if number < 2 {
            batch.record_last_packets(vec![snapshot(number + 10)]);
        }
    }
    assert_eq!(batch.event_packets.len(), 2);
    assert_eq!(batch.len(), 3);

    assert_eq!(batch.take_discarded(|_| false).count(), 0);
    assert_eq!(batch.len(), 3);
    assert_eq!(batch.event_packets.len(), 2);

    let (accepted, packets) = batch.take_accepted_with_events(1);
    assert_eq!(accepted.count(), 1);
    assert_eq!(packets, [snapshot(10)]);

    let (accepted, packets) = batch.take_accepted_with_events(1);
    assert_eq!(accepted.count(), 1);
    assert_eq!(packets, [snapshot(11)]);

    let (accepted, packets) = batch.take_accepted_with_events(1);
    assert_eq!(accepted.count(), 1);
    assert!(packets.is_empty());
    assert!(batch.event_packets.is_empty());
}

// A PING took the packet in flight, and with it the ACK frame after it.
#[test]
fn an_ack_after_a_frame_in_flight_keeps_within_the_congestion_window() {
    const ROOM: usize = 45;
    let ack = || {
        AckFrame::from_packet_ranges(
            (0..10).rev().map(|n| {
                let number = PacketNumber::from(VarInt::from_u32(2 * n));
                number..=number
            }),
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap()
    };
    let (sender, _) = one_rtt_keys();
    let mut application = Journals::new();
    let mut usage = AeadUsage::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(2).unwrap());
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, ROOM, false);
        let packet = datagram
            .start_one_rtt_packet(
                application.start_attempt(()),
                sender.send().unwrap(),
                &mut usage,
                None,
            )
            .unwrap();
        let mut open = packet.open::<InFlightClass>();
        open.write_frame(PingFrame, Summary::Frame("ping")).unwrap();
        let mut open = open.into_class::<AckOnlyClass>(&FILL_TOKEN);
        assert!(open.write_frame(ack(), Summary::Frame("ack")).is_err());
    }
    let in_flight = accounts.congestion.bytes_in_flight();
    assert!(in_flight > 0 && in_flight <= ROOM, "{in_flight}");
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, ROOM, false);
        let packet = datagram
            .start_one_rtt_packet(
                application.start_attempt(()),
                sender.send().unwrap(),
                &mut usage,
                None,
            )
            .unwrap();
        let mut open = packet.open::<AckOnlyClass>();
        open.write_frame(ack(), Summary::Frame("ack")).unwrap();
    }
    // alone, the frame is longer than the window has room for
    assert!(batch.datagrams().nth(1).unwrap().len() > ROOM);
    assert_eq!(accounts.congestion.bytes_in_flight(), in_flight);
}
