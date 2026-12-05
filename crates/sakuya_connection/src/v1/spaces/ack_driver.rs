//! Construct and schedule a logical path's ACK obligations.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Clock, EmptyPos, Fire, Mut, Pos, Ref, SequentialNeeds, View, WakerOf},
    react::{NodeStarted, Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::{
    ack_obligation::{AckDue, AckObligation},
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces},
    receive_journals::ReceiveJournals,
};

use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::{ConnectionChoices, InstantOf, MonotonicClock},
    feedback::InjectSummary,
    frame_source::driver::{FrameWriteEvent, PacketForFrameSource},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{
        AckObligationOf, Choices, DriverConnectionArgs, Part,
        component_events::AckPendingChanged,
        feedback::AckSummary,
        first_flight::FirstFlightStart,
        key_phase::KeyPhaseNumbers,
        keys::{HandshakeKeys, InitialKeys},
        parameters::LocalTransportParameters,
        pto::driver::RecoveryThresholds,
        send::{AckFrameSource, AckFrameState},
        state_choices::StateMakerChoices,
    },
    write::{ClassOfSource, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

use super::{
    DEFAULT_MAX_ACK_DELAY, driver::live_spaces, max_ack_delay,
    receive_journals_driver::PathReceiveJournals,
};

/// The obligations of one logical path and their earliest armed deadline.
pub struct PathAckObligations<I, A> {
    pub(in crate::v1) spaces: PacketNumberSpaces<A>,
    armed: Option<I>,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathAckObligations;

    #[derive(nitori_driver::id::Numbered)]
    pub struct AckPendingChanged;
}

impl<I, A> Numbered for PathAckObligations<I, A> {
    type Number = <number::PathAckObligations as Numbered>::Number;
}

impl Numbered for AckPendingChanged {
    type Number = <number::AckPendingChanged as Numbered>::Number;
}

impl ReactionPoint for AckPendingChanged {
    type Payload<'a> = ();
}

/// The acknowledgement obligations held by a logical path of the choices.
#[doc(hidden)]
pub type PathAckObligationsOf<T> = PathAckObligations<InstantOf<T>, AckObligationOf<T>>;
type TimerNeeds<C, A> = ::nitori_driver::nitori_hetero::List![
    Mut<TimerTable<C, ConnectionPriority>>,
    WakerOf<PathAckObligations<<C as MonotonicClock>::Instant, A>>
];

pub(in crate::v1) type WriteAckNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<PathReceiveJournals<InstantOf<T>>>,
    Mut<PathAckObligationsOf<T>>,
    Mut<KeyPhaseNumbers>,
    TimerNeeds<<T as ConnectionChoices>::Clock, AckObligationOf<T>>,
    Clock<<T as ConnectionChoices>::Clock>,
];

pub(in crate::v1) fn supply_ack<T, W, Position, S>(
    ::nitori_driver::nitori_hetero::list_pat![journals, acks, key_phase, timer, clock]: View<
        '_,
        WriteAckNeeds<T>,
        EmptyPos,
    >,
    space: PacketNumberSpaceKind,
    packet: PacketForFrameSource<'_, W, Position>,
) -> Supplied<W, ClassOfSource, Position>
where
    T: Choices<Clock: 'static>,
    W: PacketWriting,
    Position: PacketPosition,
    SummaryOf<W>: InjectSummary<AckSummary<InstantOf<T>>, S>,
{
    let mut written = false;
    let mut source = AckFrameSource::new(
        DriverAckFrameState {
            journals: &mut journals.0,
            obligations: &mut acks.spaces,
            key_phase,
            written: &mut written,
        },
        clock.now(),
    );
    let supplied = packet.supply_reporting::<_, S>(&mut source, space, FrameWriteEvent::Ack);
    if written {
        acks.update_timer::<T::Clock>(timer);
    }
    supplied
}

struct DriverAckFrameState<'a, I, A> {
    journals: &'a mut PacketNumberSpaces<ReceiveJournals<I>>,
    obligations: &'a mut PacketNumberSpaces<A>,
    key_phase: &'a mut KeyPhaseNumbers,
    written: &'a mut bool,
}

impl<I: Copy, A: AckObligation<I>> AckFrameState<I> for DriverAckFrameState<'_, I, A> {
    fn journals(&self, space: PacketNumberSpaceKind) -> Option<&ReceiveJournals<I>> {
        self.journals.get(space)
    }

    fn ack_written(&mut self, space: PacketNumberSpaceKind, largest: PacketNumber) -> AckDue<I> {
        *self.written = true;
        if let Some(journals) = self.journals.get_mut(space) {
            journals.on_ack_written();
        }
        if space == PacketNumberSpaceKind::ApplicationData {
            self.key_phase.ack_frame_sent(largest);
        }
        self.obligations
            .get_mut(space)
            .map_or(AckDue::NotDue, |obligation| obligation.ack_written(largest))
    }

    fn ack_delivered(&mut self, space: PacketNumberSpaceKind, largest: PacketNumber) {
        if let Some(journals) = self.journals.get_mut(space) {
            journals.acknowledged_up_to(largest);
        }
    }

    fn ack_lost(&mut self, space: PacketNumberSpaceKind, before: AckDue<I>) {
        if let Some(obligation) = self.obligations.get_mut(space) {
            obligation.ack_lost(before);
        }
    }
}

impl<I: Copy + Ord + 'static, A: AckObligation<I> + 'static> PathAckObligations<I, A> {
    pub(in crate::v1) fn update_timer<C: MonotonicClock<Instant = I> + 'static>(
        &mut self,
        ::nitori_driver::nitori_hetero::list_pat![timers, waker]: View<
            '_,
            TimerNeeds<C, A>,
            EmptyPos,
        >,
    ) {
        self.armed = self
            .spaces
            .iter()
            .filter_map(|(_, ack)| ack.due().deadline())
            .min();
        if let Some(at) = self.armed {
            timers.set(at, &waker, ConnectionPriority::Timer);
        } else {
            timers.clear(&waker);
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathAckObligationsOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
        Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
        Mut<FirstFlightStart<T>>,
        Ref<LocalTransportParameters<Part>>,
        Ref<RecoveryThresholds>,
    ];

    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![
            initial,
            handshake,
            first_flight,
            local,
            thresholds
        ]: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        let mut received = first_flight.take_initial_ack_obligation();
        let delay = local
            .sent()
            .or(local.configured())
            .map_or(DEFAULT_MAX_ACK_DELAY, max_ack_delay)
            .saturating_sub(thresholds.0.clock_granularity());
        let spaces = live_spaces(initial, handshake, |space| match space {
            PacketNumberSpaceKind::Initial => received
                .take()
                .unwrap_or_else(|| AckObligationOf::<T>::new(None)),
            PacketNumberSpaceKind::Handshake => AckObligationOf::<T>::new(None),
            PacketNumberSpaceKind::ApplicationData => AckObligationOf::<T>::new(Some(delay)),
        });
        Self {
            spaces,
            armed: None,
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathAckObligationsOf<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = SequentialNeeds<
        ::nitori_driver::nitori_hetero::List![
            ::nitori_driver::nitori_hetero::List![
                Mut<Self>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<Self>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Fire<AckPendingChanged>,
        ],
    >;

    fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
        use ::nitori_driver::nitori_hetero::{list, list_pat};
        let (changed, steps) = steps.next(|list_pat![acks, timers, waker, clock]| {
            if timers.get(&waker).is_some() {
                return false;
            }
            let Some(armed) = acks.armed else {
                return false;
            };
            let now = clock.now().max(armed);
            let mut due = false;
            for (_, ack) in acks.spaces.iter_mut() {
                if ack.due().deadline().is_some_and(|at| at <= now) {
                    ack.on_deadline(now);
                    due = true;
                }
            }
            acks.update_timer::<T::Clock>(list![timers, waker]);
            due
        });
        if changed {
            steps.next(|mut firing| firing.fire(()));
        }
    }

    fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        use ::nitori_driver::nitori_hetero::list_pat;
        steps.next(|list_pat![_, timers, waker, _]| timers.clear(&waker));
    }
}

/// Arms the ACK deadline when a logical path starts.
pub struct StartAckTimer<T>(PhantomData<fn() -> T>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for StartAckTimer<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<PathAckObligationsOf<T>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<PathAckObligationsOf<T>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![acks, timers, waker]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        acks.update_timer::<T::Clock>(::nitori_driver::nitori_hetero::list![timers, waker]);
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use sakuya_recovery_v1::ack_obligation::Rfc9000AckObligation;

    use super::*;

    fn pn(number: u64) -> PacketNumber {
        PacketNumber::new(number).unwrap()
    }

    /// The components an ACK frame is written from, of a logical path whose
    /// peer last updated its keys with packet 9 of the Application Data space.
    struct Components {
        journals: PacketNumberSpaces<ReceiveJournals<Duration>>,
        obligations: PacketNumberSpaces<Rfc9000AckObligation<Duration>>,
        numbers: KeyPhaseNumbers,
    }

    impl Components {
        fn new() -> Self {
            let mut numbers = KeyPhaseNumbers::new();
            numbers.promoted(1, pn(9));
            Self {
                journals: PacketNumberSpaces {
                    initial: None,
                    handshake: Some(ReceiveJournals::new()),
                    application_data: ReceiveJournals::new(),
                },
                obligations: PacketNumberSpaces {
                    initial: None,
                    handshake: Some(Rfc9000AckObligation::new(None)),
                    application_data: Rfc9000AckObligation::new(Some(Duration::from_millis(25))),
                },
                numbers,
            }
        }

        /// Write an ACK frame up to `largest` in `space`, through the state
        /// the frame source of a sending call is given.
        fn ack_written(&mut self, space: PacketNumberSpaceKind, largest: u64) {
            let mut written = false;
            let mut state = DriverAckFrameState {
                journals: &mut self.journals,
                obligations: &mut self.obligations,
                key_phase: &mut self.numbers,
                written: &mut written,
            };
            state.ack_written(space, pn(largest));
        }
    }

    #[test]
    fn an_ack_frame_of_the_application_data_space_acknowledges_the_key_update() {
        let mut components = Components::new();
        components.ack_written(PacketNumberSpaceKind::ApplicationData, 8);
        assert_eq!(components.numbers.trigger(1), Some((pn(9), false)));
        components.ack_written(PacketNumberSpaceKind::ApplicationData, 9);
        assert_eq!(components.numbers.trigger(1), Some((pn(9), true)));
    }

    #[test]
    fn an_ack_frame_of_another_space_leaves_the_key_update_unacknowledged() {
        let mut components = Components::new();
        // the Handshake space numbers its packets on its own: its ACK frame
        // goes in a Handshake packet and says nothing of packet 9 of the
        // Application Data space
        components.ack_written(PacketNumberSpaceKind::Handshake, 12);
        assert_eq!(components.numbers.trigger(1), Some((pn(9), false)));
    }
}
