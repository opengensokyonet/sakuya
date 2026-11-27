//! Construct and schedule a logical path's ACK obligations.

use core::marker::PhantomData;

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Cap, Clock, EmptyPos, Mut, Plus, Pos, Ref, View, WakerOf},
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

pub(in crate::v1) type PathAckObligationsOf<T> =
    PathAckObligations<InstantOf<T>, AckObligationOf<T>>;
type Timers<C> = TimerTable<C, ConnectionPriority>;
type TimerNeeds<C, A> = HList![
    Mut<Timers<C>>,
    WakerOf<PathAckObligations<<C as MonotonicClock>::Instant, A>>
];

pub(in crate::v1) type WriteAckNeeds<T> = HList![
    Mut<PathReceiveJournals<InstantOf<T>>>,
    Mut<PathAckObligationsOf<T>>,
    Mut<KeyPhaseNumbers>,
    TimerNeeds<<T as ConnectionChoices>::Clock, AckObligationOf<T>>,
    Clock<<T as ConnectionChoices>::Clock>,
];

pub(in crate::v1) fn supply_ack<T, W, Position, S>(
    hlist_pat![journals, acks, key_phase, timer, clock]: View<'_, WriteAckNeeds<T>, EmptyPos>,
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

pub(in crate::v1) type RestoreAck<T> = Plus<
    HList![
        HList![Mut<PathAckObligationsOf<T>>, TimerNeeds<<T as crate::clock::ConnectionChoices>::Clock, AckObligationOf<T>>],
        Cap<AckPendingChanged>,
    ],
>;

pub(in crate::v1) fn restore_ack<T: Choices<Clock: 'static>, I: Pos>(
    mut needs: View<'_, RestoreAck<T>, I>,
    space: PacketNumberSpaceKind,
    before: AckDue<InstantOf<T>>,
) {
    {
        let hlist_pat![acks, timer] = needs.take::<HList![Mut<PathAckObligationsOf<T>>, TimerNeeds<T::Clock, AckObligationOf<T>>], _>();
        let Some(ack) = acks.spaces.get_mut(space) else {
            return;
        };
        ack.ack_lost(before);
        acks.update_timer::<T::Clock>(timer);
    }
    needs.take::<Cap<AckPendingChanged>, _>().fire(());
}

impl<I: Copy + Ord + 'static, A: AckObligation<I> + 'static> PathAckObligations<I, A> {
    pub(in crate::v1) fn update_timer<C: MonotonicClock<Instant = I> + 'static>(
        &mut self,
        hlist_pat![timers, waker]: View<'_, TimerNeeds<C, A>, EmptyPos>,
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

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>> for PathAckObligationsOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = HList![
        Ref<InitialKeys<T::Crypto>>,
        Ref<HandshakeKeys<T::Crypto>>,
        Mut<FirstFlightStart<T>>,
        Ref<LocalTransportParameters<Part>>,
        Ref<RecoveryThresholds>,
    ];

    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        hlist_pat![initial, handshake, first_flight, local, thresholds]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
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

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>>
    for PathAckObligationsOf<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs =
        HList![TimerNeeds<T::Clock, AckObligationOf<T>>, Clock<T::Clock>, Cap<AckPendingChanged>];

    fn wake<I: Pos>(
        hlist_pat![acks, timer, clock, mut changed]: ComponentView<'_, Self, Self::Needs, I>,
    ) {
        if timer.head.get(&timer.tail.head).is_some() {
            return;
        }
        let Some(armed) = acks.armed else {
            return;
        };
        let now = clock.now().max(armed);
        let mut due = false;
        for (_, ack) in acks.spaces.iter_mut() {
            if ack.due().deadline().is_some_and(|at| at <= now) {
                ack.on_deadline(now);
                due = true;
            }
        }
        acks.update_timer::<T::Clock>(timer);
        if due {
            changed.fire(());
        }
    }

    fn end<I: Pos>(
        hlist_pat![_, hlist_pat![timers, waker], _, _]: ComponentView<'_, Self, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        timers.clear(&waker);
    }
}

pub struct StartAckTimer<T>(PhantomData<fn() -> T>);

impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for StartAckTimer<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
{
    type Needs = HList![Mut<PathAckObligationsOf<T>>, TimerNeeds<T::Clock, AckObligationOf<T>>];

    fn run<I: Pos>(hlist_pat![acks, timer]: View<'_, Self::Needs, I>, (): ()) {
        acks.update_timer::<T::Clock>(timer);
    }
}
