//! The usual test strategies, with a one-shot deadline on the destination side.

use super::{Duration, TestLinkId, common};
use common::{TestConnectionIdFactory, TestDestinationConnectionIds, TestResetTokenRegistrar};
use sakuya_connection::{
    connection_id::{
        DestinationConnectionIdStrategy, NewConnectionId,
        factory::{
            ConnectionIdFactory, DestinationConnectionIdFactory, LocalConnectionIdFactory,
            LocalConnectionIdStart,
        },
        sequence_map::PendingRetireConnectionId,
        violation::NewConnectionIdViolationError,
    },
    feedback::InjectSummary,
    frame_source::FrameSource,
    v1::send::{RetireConnectionIdIntent, RetireConnectionIdSummary},
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_v1::send_options::destination::Unfulfilled;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, StatelessResetToken},
    frame::write::InFlightClass,
    transport_parameters::integer::ActiveConnectionIdLimit,
};

pub struct TimedFactory(TestConnectionIdFactory);

impl ConnectionIdFactory for TimedFactory {
    type Config = <TestConnectionIdFactory as ConnectionIdFactory>::Config;

    fn new(config: &Self::Config) -> Self {
        Self(TestConnectionIdFactory::new(config))
    }
}

impl LocalConnectionIdFactory<TestLinkId, Duration, ()> for TimedFactory {
    type Local = common::TestLocalConnectionIds;

    fn create_local(&mut self, start: LocalConnectionIdStart<()>) -> Self::Local {
        LocalConnectionIdFactory::<TestLinkId, Duration, ()>::create_local(&mut self.0, start)
    }
}

impl DestinationConnectionIdFactory<TestLinkId, Duration, TestResetTokenRegistrar>
    for TimedFactory
{
    type Destination = TimedDestination;

    fn create_destination(&mut self, limit: ActiveConnectionIdLimit) -> Self::Destination {
        TimedDestination {
            ids: DestinationConnectionIdFactory::<TestLinkId, Duration, TestResetTokenRegistrar>::create_destination(&mut self.0, limit),
            timer: Timer::Idle,
        }
    }
}

pub struct TimedDestination {
    ids: TestDestinationConnectionIds,
    pub(super) timer: Timer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Timer {
    Idle,
    Armed(Duration),
    Expired(Duration),
}

impl TimedDestination {
    pub(super) fn peek_pending(&self, sequence: u64) -> Option<PendingRetireConnectionId> {
        self.ids.peek_pending(sequence)
    }

    pub(super) fn mark_written(&mut self, sequence: u64) -> bool {
        self.ids.mark_written(sequence)
    }

    pub(super) fn on_lost(&mut self, sequence: u64) {
        self.ids.on_lost(sequence);
    }
}

type Inner = TestDestinationConnectionIds;
impl DestinationConnectionIdStrategy<TestLinkId, Duration, TestResetTokenRegistrar>
    for TimedDestination
{
    type Offer<'a> = <Inner as DestinationConnectionIdStrategy<
        TestLinkId,
        Duration,
        TestResetTokenRegistrar,
    >>::Offer<'a>;

    fn next_deadline(&self) -> Option<Duration> {
        match self.timer {
            Timer::Armed(at) => Some(at),
            Timer::Idle | Timer::Expired(_) => None,
        }
    }

    fn on_deadline(&mut self, now: Duration) -> bool {
        assert_eq!(self.timer, Timer::Armed(now));
        self.timer = Timer::Expired(now);
        true
    }

    fn on_handshake_connection_id(&mut self, id: ConnectionId) -> bool {
        DestinationConnectionIdStrategy::<TestLinkId, Duration, TestResetTokenRegistrar>::on_handshake_connection_id(&mut self.ids, id)
    }

    fn on_handshake_reset_token(&mut self, token: StatelessResetToken) -> bool {
        DestinationConnectionIdStrategy::<TestLinkId, Duration, TestResetTokenRegistrar>::on_handshake_reset_token(&mut self.ids, token)
    }

    fn offer(&self, link: &TestLinkId) -> Self::Offer<'_> {
        DestinationConnectionIdStrategy::<TestLinkId, Duration, TestResetTokenRegistrar>::offer(
            &self.ids, link,
        )
    }

    fn on_used(
        &mut self,
        registrar: &mut TestResetTokenRegistrar,
        sequence: u64,
        link: &TestLinkId,
        len: usize,
    ) -> bool {
        DestinationConnectionIdStrategy::<TestLinkId, Duration, TestResetTokenRegistrar>::on_used(
            &mut self.ids,
            registrar,
            sequence,
            link,
            len,
        )
    }

    fn on_new_connection_id(
        &mut self,
        issued: NewConnectionId,
    ) -> Result<bool, NewConnectionIdViolationError> {
        DestinationConnectionIdStrategy::<TestLinkId, Duration, TestResetTokenRegistrar>::on_new_connection_id(&mut self.ids, issued)
    }

    fn on_link_path_added(&mut self, link: &TestLinkId, switched: bool) -> bool {
        DestinationConnectionIdStrategy::<TestLinkId, Duration, TestResetTokenRegistrar>::on_link_path_added(&mut self.ids, link, switched)
    }

    fn on_peer_address_changed(&mut self, link: &TestLinkId, other: &TestLinkId) -> bool {
        DestinationConnectionIdStrategy::<TestLinkId, Duration, TestResetTokenRegistrar>::on_peer_address_changed(&mut self.ids, link, other)
    }

    fn is_bound(&self, sequence: u64, link: &TestLinkId) -> bool {
        DestinationConnectionIdStrategy::<TestLinkId, Duration, TestResetTokenRegistrar>::is_bound(
            &self.ids, sequence, link,
        )
    }

    fn on_link_path_ended(&mut self, link: &TestLinkId) -> bool {
        DestinationConnectionIdStrategy::<TestLinkId, Duration, TestResetTokenRegistrar>::on_link_path_ended(&mut self.ids, link)
    }

    fn waiting_retirements(&self) -> impl Iterator<Item = RetireConnectionIdIntent> + '_ {
        DestinationConnectionIdStrategy::<TestLinkId, Duration, TestResetTokenRegistrar>::waiting_retirements(&self.ids)
    }
}

impl FrameSource for TimedDestination {
    type Summary = RetireConnectionIdSummary;
    type Class = InFlightClass;
    type Item<'a> = u64;

    fn supply<W, P, Idx>(
        &mut self,
        sequence: u64,
        packet: OpenPacket<W, Self::Class, P>,
    ) -> Supplied<W, Self::Class, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        P: PacketPosition,
    {
        self.ids.supply::<W, P, Idx>(sequence, packet)
    }

    fn delivered(&mut self, space: PacketNumberSpaceKind, summary: Self::Summary) {
        self.ids.delivered(space, summary);
    }

    fn lost(&mut self, space: PacketNumberSpaceKind, summary: &Self::Summary) {
        self.ids.lost(space, summary);
    }

    fn unfulfilled(&mut self, item: u64, cause: Unfulfilled) {
        self.ids.unfulfilled(item, cause);
    }
}
