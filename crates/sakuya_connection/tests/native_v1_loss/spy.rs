use std::{cell::RefCell, time::Duration};

use bytes::Bytes;
use sakuya_connection::{
    layer::LogicalPathKey,
    v1::crypto::send::{CryptoSendBuffer, OffsetMapCryptoSendBuffer},
};
use sakuya_recovery_v1::{
    factory::{NewRenoRecoveryFactory, NewRenoRecoveryFactoryConfig},
    pacing::{Pacer, PacingInput},
};
use sakuya_var_int::VarInt;

use crate::common::{TestLink, TestLinkId};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Feedback {
    Acknowledged(u64),
    Lost(u64),
    CongestionAcknowledged {
        bytes: usize,
        in_flight: usize,
        sampled: bool,
    },
    CongestionLost {
        bytes: usize,
        in_flight: usize,
    },
    Spurious(Vec<Duration>),
    DatagramSize {
        size: usize,
        confirmed: bool,
    },
}

thread_local! {
    static FEEDBACK: RefCell<Vec<Feedback>> = const { RefCell::new(Vec::new()) };
}

fn record(event: Feedback) {
    FEEDBACK.with_borrow_mut(|feedback| feedback.push(event));
}

pub(super) fn take() -> Vec<Feedback> {
    FEEDBACK.with_borrow_mut(std::mem::take)
}

#[derive(Default)]
pub struct RecordingCrypto(OffsetMapCryptoSendBuffer);

impl CryptoSendBuffer for RecordingCrypto {
    fn append(&mut self, data: Bytes) {
        self.0.append(data);
    }
    fn written_end(&self) -> VarInt {
        self.0.written_end()
    }
    fn first_unsent(&self) -> Option<VarInt> {
        self.0.first_unsent()
    }
    fn take_unsent(&mut self, max_len: usize) -> Option<(VarInt, Bytes)> {
        self.0.take_unsent(max_len)
    }
    fn acknowledged(&mut self, offset: VarInt, len: usize) {
        record(Feedback::Acknowledged(offset.get()));
        self.0.acknowledged(offset, len);
    }
    fn lost(&mut self, offset: VarInt, len: usize) {
        record(Feedback::Lost(offset.get()));
        self.0.lost(offset, len);
    }
}

use sakuya_connection::v1::recovery::OtherCongestionParts;
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    congestion::{
        CongestionContext, CongestionController, InFlightPacket, RemovedPacket, SealedPacket,
        SpuriouslyLostPacket,
    },
    ecn::{EcnContext, EcnPolicy},
    factory::{LendCongestion, PacedNewReno, RecoveryFactory},
    pto::{PtoAction, PtoExpiry, PtoPolicy},
};

#[derive(Debug)]
pub struct SpyFactory<V>(NewRenoRecoveryFactory<V>);
impl<V> RecoveryFactory<TestLink> for SpyFactory<V> {
    type Config = NewRenoRecoveryFactoryConfig;
    type Via = V;
    type Rtt = <NewRenoRecoveryFactory<V> as RecoveryFactory<TestLink>>::Rtt;
    type CongestionPart = PacedNewReno<Duration>;
    type Pmtu = <NewRenoRecoveryFactory<V> as RecoveryFactory<TestLink>>::Pmtu;
    fn new(config: &NewRenoRecoveryFactoryConfig) -> Self {
        Self(RecoveryFactory::<TestLink>::new(config))
    }
    fn create(
        &mut self,
        link: &TestLink,
        initial_rtt: Option<Duration>,
    ) -> (Self::Rtt, Self::CongestionPart, Self::Pmtu) {
        self.0.create(link, initial_rtt)
    }
}
impl<'s, V, K: LogicalPathKey>
    LendCongestion<Duration, OtherCongestionParts<'s, K, TestLinkId, PacedNewReno<Duration>>>
    for SpyFactory<V>
{
    type Part = PacedNewReno<Duration>;
    type SentState = <PacedNewReno<Duration> as CongestionController<Duration>>::SentState;
    type LossState = <PacedNewReno<Duration> as CongestionController<Duration>>::LossState;
    type Access<'a>
        = Logged<'a>
    where
        Self: 'a,
        's: 'a;
    fn lend<'a>(
        &'a mut self,
        this: &'a mut PacedNewReno<Duration>,
        _others: &'a OtherCongestionParts<'s, K, TestLinkId, PacedNewReno<Duration>>,
    ) -> Logged<'a> {
        Logged(this)
    }
    fn next_deadline(&self, this: &PacedNewReno<Duration>) -> Option<Duration> {
        LendCongestion::<Duration, ()>::next_deadline(&self.0, this)
    }
}

/// What the spy lends: sakuya's controller, logging the events of
/// congestion control as it hears of them.
pub struct Logged<'a>(&'a mut PacedNewReno<Duration>);
impl CongestionController<Duration> for Logged<'_> {
    type SentState = ();
    type LossState = ();
    fn window(&self) -> usize {
        self.0.window()
    }
    fn on_packet_sealed(&mut self, packet: &SealedPacket<Duration>) {
        self.0.on_packet_sealed(packet);
    }
    fn on_spurious_loss(
        &mut self,
        loss: (),
        packets: impl Iterator<Item = SpuriouslyLostPacket<Duration>>,
        context: &CongestionContext<Duration>,
    ) {
        let packets: Vec<_> = packets.collect();
        record(Feedback::Spurious(
            packets.iter().map(|packet| packet.sent_at).collect(),
        ));
        self.0.on_spurious_loss(loss, packets.into_iter(), context);
    }
    fn on_ce(
        &mut self,
        increase: u64,
        reference_sent_at: Duration,
        context: &CongestionContext<Duration>,
    ) {
        self.0.on_ce(increase, reference_sent_at, context);
    }
    fn on_lost(
        &mut self,
        packets: impl Iterator<Item = InFlightPacket<Duration, ()>>,
        context: &CongestionContext<Duration>,
    ) {
        let packets: Vec<_> = packets.collect();
        record(Feedback::CongestionLost {
            bytes: packets.iter().map(|packet| packet.bytes).sum(),
            in_flight: context.bytes_in_flight,
        });
        self.0.on_lost(packets.into_iter(), context);
    }
    fn on_persistent_congestion(&mut self, context: &CongestionContext<Duration>) {
        self.0.on_persistent_congestion(context);
    }
    fn wants_recovery_send(&mut self) -> bool {
        self.0.wants_recovery_send()
    }
    fn on_acked(
        &mut self,
        packets: impl Iterator<Item = InFlightPacket<Duration, ()>>,
        context: &CongestionContext<Duration>,
    ) {
        let packets: Vec<_> = packets.collect();
        record(Feedback::CongestionAcknowledged {
            bytes: packets.iter().map(|packet| packet.bytes).sum(),
            in_flight: context.bytes_in_flight,
            sampled: context.rtt_sampled,
        });
        self.0.on_acked(packets.into_iter(), context);
    }
    fn on_removed(
        &mut self,
        packets: impl Iterator<Item = RemovedPacket<()>>,
        context: &CongestionContext<Duration>,
    ) {
        self.0.on_removed(packets, context);
    }
    fn on_max_datagram_size_changed(
        &mut self,
        new: usize,
        handshake_confirmed: bool,
        context: &CongestionContext<Duration>,
    ) {
        record(Feedback::DatagramSize {
            size: new,
            confirmed: handshake_confirmed,
        });
        self.0
            .on_max_datagram_size_changed(new, handshake_confirmed, context);
    }
}
impl Pacer<Duration> for Logged<'_> {
    fn next_release(&self) -> Option<Duration> {
        self.0.next_release()
    }
    fn allowance(&self) -> usize {
        self.0.allowance()
    }
    fn refill(&mut self, at: Duration, input: PacingInput) -> bool {
        self.0.refill(at, input)
    }
    fn on_charged(&mut self, bytes: usize) {
        self.0.on_charged(bytes);
    }
}
impl PtoPolicy<Duration> for Logged<'_> {
    fn on_pto_expired(&mut self, expiry: &PtoExpiry<Duration>) -> PtoAction {
        self.0.on_pto_expired(expiry)
    }
    fn on_duplicate_initial_crypto(&mut self) -> bool {
        self.0.on_duplicate_initial_crypto()
    }
}
impl EcnPolicy<Duration> for Logged<'_> {
    fn marking(&mut self, context: &EcnContext<Duration>) -> EcnMarking {
        self.0.marking(context)
    }
    fn wants_revalidation(&mut self, context: &EcnContext<Duration>) -> bool {
        self.0.wants_revalidation(context)
    }
}
