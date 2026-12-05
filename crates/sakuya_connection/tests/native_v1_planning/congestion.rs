use std::{cell::RefCell, time::Duration};

use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    congestion::{
        CongestionContext, CongestionController, InFlightPacket, RemovedPacket, SealedPacket,
        SpuriouslyLostPacket,
    },
    ecn::{EcnContext, EcnPolicy},
    factory::{
        LendCongestion, NewRenoRecoveryFactory, NewRenoRecoveryFactoryConfig, PacedNewReno,
        RecoveryFactory,
    },
    pacing::{Pacer, PacingInput},
    pto::{PtoAction, PtoExpiry, PtoPolicy},
};
use sakuya_test_support::common::TestLink;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Observed {
    PtoConsulted,
    Removed { bytes: usize, remaining: usize },
    Lost,
    PersistentCongestion,
    DatagramSize { size: usize, confirmed: bool },
}

thread_local! {
    static OBSERVED: RefCell<Vec<Observed>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn take() -> Vec<Observed> {
    OBSERVED.with(|events| std::mem::take(&mut *events.borrow_mut()))
}

fn record(event: Observed) {
    OBSERVED.with(|events| events.borrow_mut().push(event));
}

pub(crate) struct RecordingRecovery<V>(NewRenoRecoveryFactory<V>);

impl<V> RecoveryFactory<TestLink> for RecordingRecovery<V> {
    type Config = NewRenoRecoveryFactoryConfig;
    type Via = V;
    type Rtt = <NewRenoRecoveryFactory<V> as RecoveryFactory<TestLink>>::Rtt;
    type CongestionPart = PacedNewReno<Duration>;
    type Pmtu = <NewRenoRecoveryFactory<V> as RecoveryFactory<TestLink>>::Pmtu;

    fn new(config: &Self::Config) -> Self {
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

impl<V, Others> LendCongestion<Duration, Others> for RecordingRecovery<V> {
    type Part = PacedNewReno<Duration>;
    type SentState = ();
    type LossState = ();
    type Access<'a>
        = RecordingAccess<'a>
    where
        Self: 'a,
        Others: 'a;

    fn lend<'a>(&'a mut self, current: &'a mut Self::Part, _: &'a Others) -> Self::Access<'a> {
        RecordingAccess(current)
    }

    fn next_deadline(&self, current: &Self::Part) -> Option<Duration> {
        LendCongestion::<Duration, Others>::next_deadline(&self.0, current)
    }
}

pub(crate) struct RecordingAccess<'a>(&'a mut PacedNewReno<Duration>);

impl CongestionController<Duration> for RecordingAccess<'_> {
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
        self.0.on_spurious_loss(loss, packets, context);
    }

    fn on_ce(&mut self, increase: u64, sent_at: Duration, context: &CongestionContext<Duration>) {
        self.0.on_ce(increase, sent_at, context);
    }

    fn on_lost(
        &mut self,
        packets: impl Iterator<Item = InFlightPacket<Duration, ()>>,
        context: &CongestionContext<Duration>,
    ) {
        record(Observed::Lost);
        self.0.on_lost(packets, context);
    }

    fn on_persistent_congestion(&mut self, context: &CongestionContext<Duration>) {
        record(Observed::PersistentCongestion);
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
        self.0.on_acked(packets, context);
    }

    fn on_removed(
        &mut self,
        packets: impl Iterator<Item = RemovedPacket<()>>,
        context: &CongestionContext<Duration>,
    ) {
        let packets: Vec<_> = packets.collect();
        record(Observed::Removed {
            bytes: packets.iter().map(|packet| packet.bytes).sum(),
            remaining: context.bytes_in_flight,
        });
        self.0.on_removed(packets.into_iter(), context);
    }

    fn on_max_datagram_size_changed(
        &mut self,
        size: usize,
        confirmed: bool,
        context: &CongestionContext<Duration>,
    ) {
        record(Observed::DatagramSize { size, confirmed });
        self.0
            .on_max_datagram_size_changed(size, confirmed, context);
    }
}

impl Pacer<Duration> for RecordingAccess<'_> {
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

impl PtoPolicy<Duration> for RecordingAccess<'_> {
    fn on_pto_expired(&mut self, expiry: &PtoExpiry<Duration>) -> PtoAction {
        record(Observed::PtoConsulted);
        self.0.on_pto_expired(expiry)
    }

    fn on_duplicate_initial_crypto(&mut self) -> bool {
        self.0.on_duplicate_initial_crypto()
    }
}

impl EcnPolicy<Duration> for RecordingAccess<'_> {
    fn marking(&mut self, context: &EcnContext<Duration>) -> EcnMarking {
        self.0.marking(context)
    }

    fn wants_revalidation(&mut self, context: &EcnContext<Duration>) -> bool {
        self.0.wants_revalidation(context)
    }
}
