//! Schedule the connection's idle timeout and record its silent end.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{
        At, Clock, EmptyPos, Fire, Members, Mut, OwnAddress, Pos, Ref, Requests, SequentialNeeds,
        Under, View, WakerOf,
    },
    nitori_hetero::{List, list_pat},
    react::{NodeEnding, Point, Reaction, ReactionPoint},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;
use sakuya_recovery_v1::rtt::{RttEstimate, RttEstimator};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{List as ParameterList, Lookup};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, integer::MaxIdleTimeout,
    },
};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, ConnectionRequest},
    part::{DriverPart, position::ParameterPosition},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, Part,
        close::CloseReasonRecord,
        component_events::CloseReasonWritten,
        confirmation::HandshakeConfirmation,
        keys::timer::longest_pto,
        max_idle_timeout,
        parameters::{LocalTransportParameters, PeerTransportParameters},
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
    },
};

use super::IdleTimeout;

type TimerNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
    WakerOf<IdleTimeout<InstantOf<T>>>,
    Clock<<T as ConnectionChoices>::Clock>
];

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct IdleTimeout;

    #[derive(nitori_driver::id::Numbered)]
    pub struct IdleDeadlineChanged;
}

impl<I> Numbered for IdleTimeout<I> {
    type Number = <number::IdleTimeout as Numbered>::Number;
}

/// The idle timer must be rearmed: an input to the idle deadline changed,
/// or a restart moved the deadline earlier, or no timer is armed. A restart
/// that only moves the deadline later is not reported; the armed timer fires
/// at the earlier deadline and is rearmed then.
pub struct IdleDeadlineChanged;

impl Numbered for IdleDeadlineChanged {
    type Number = <number::IdleDeadlineChanged as Numbered>::Number;
}

impl ReactionPoint for IdleDeadlineChanged {
    type Payload<'a> = ();
}

type MaxIdleTimeoutOffset = ParameterList![()];
type MaxIdleTimeoutSlot<P> = <P as ParameterPosition<Part, MaxIdleTimeoutOffset>>::Index;
type IdleInputTypes<T, P, E> = fn() -> (T, P, E);

/// Refresh the idle inputs after a transport parameter or recovery change.
#[doc(hidden)]
pub struct RefreshIdleInputs<T, P, E>(PhantomData<IdleInputTypes<T, P, E>>);

#[nitori_driver::export_needs(export)]
impl<T, P, E> Reaction<E> for RefreshIdleInputs<T, P, E>
where
    T: Choices,
    P: LogicalPathKeys
        + ParametersOf<TransportParameterSpace>
        + ParameterPosition<Part, MaxIdleTimeoutOffset>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<MaxIdleTimeout>, MaxIdleTimeoutSlot<P>> + 'static,
    E: Point,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<IdleTimeout<InstantOf<T>>>,
                Ref<LocalTransportParameters<Part>>,
                Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
                Ref<RecoveryThresholds>,
                Ref<RecoveryPeerLimits>,
                Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
            ],
            At<HandshakeConfirmation, Fire<IdleDeadlineChanged>>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: E::Payload<'_>) {
        let (changed, fire) =
            steps.next(|list_pat![idle, local, peer, thresholds, limits, rtts]| {
                refresh_inputs(
                    idle,
                    local,
                    peer,
                    thresholds,
                    limits,
                    rtts.iter().map(|(_, rtt)| rtt.0.estimate()),
                )
            });
        if changed {
            fire.next(|mut firing| firing.fire(()));
        }
    }
}

/// Refresh the idle inputs using the recovery layers that will remain.
#[doc(hidden)]
pub struct RefreshIdleInputsOnRecoveryEnd<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::Recovery<T, P>>> for RefreshIdleInputsOnRecoveryEnd<T, P>
where
    T: Choices,
    P: LogicalPathKeys
        + ParametersOf<TransportParameterSpace>
        + ParameterPosition<Part, MaxIdleTimeoutOffset>
        + PartStarts<T, P>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<MaxIdleTimeout>, MaxIdleTimeoutSlot<P>> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<IdleTimeout<InstantOf<T>>>,
                Ref<LocalTransportParameters<Part>>,
                Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
                Ref<RecoveryThresholds>,
                Ref<RecoveryPeerLimits>,
                OwnAddress<KeyAddress<kind::Connection<T, P>, kind::Recovery<T, P>>>,
                Under<HandshakeConfirmation, List![
                    OwnAddress<KeyAddress<kind::Connection<T, P>, kind::Recovery<T, P>>>,
                    Ref<RecoveryRtt<RttOf<T, P>>>,
                ]>,
            ],
            At<HandshakeConfirmation, Fire<IdleDeadlineChanged>>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, (): ()) {
        let (changed, fire) = steps.next(
            |list_pat![idle, local, peer, thresholds, limits, ending, rtts]| {
                // NodeEnding runs before the ending recovery is removed.
                let remaining = rtts
                    .iter()
                    .filter(|(_, list_pat![address, _])| *address != ending)
                    .map(|(_, list_pat![_, rtt])| rtt.0.estimate());
                refresh_inputs(idle, local, peer, thresholds, limits, remaining)
            },
        );
        if changed {
            fire.next(|mut firing| firing.fire(()));
        }
    }
}

fn refresh_inputs<I, S, Ip>(
    idle: &mut IdleTimeout<I>,
    local: &LocalTransportParameters<Part>,
    peer: &PeerTransportParameters<S>,
    thresholds: &RecoveryThresholds,
    limits: &RecoveryPeerLimits,
    rtts: impl Iterator<Item = RttEstimate>,
) -> bool
where
    I: Ord + Copy,
    S: Lookup<Option<MaxIdleTimeout>, Ip>,
{
    let local = local
        .sent()
        .or(local.configured())
        .and_then(max_idle_timeout);
    let peer = peer.known().map(max_idle_timeout).unwrap_or(idle.peer());
    let pto = longest_pto(
        rtts,
        thresholds.0.granularity(),
        limits.max_ack_delay,
        idle.probe_timeout(),
    );
    if (idle.local(), idle.peer(), idle.probe_timeout()) == (local, peer, pto) {
        return false;
    }
    idle.set_local(local);
    idle.set_peer(peer);
    idle.set_probe_timeout(pto);
    true
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for IdleTimeout<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new(max_idle_timeout(&args.common.transport_parameters))
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for IdleTimeout<InstantOf<T>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = SequentialNeeds<
        nitori_driver::nitori_hetero::List![
            nitori_driver::nitori_hetero::List![
                Mut<Self>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<Self>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Mut<CloseReasonRecord<CloseCauseOf<T, P>>>,
            Fire<CloseReasonWritten>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
        ],
    >;

    fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
        use nitori_driver::nitori_hetero::{list, list_pat};
        let (expired, steps) = steps.next(|list_pat![idle, timers, waker, clock]| {
            poll_idle_timeout::<T>(idle, list![timers, waker, clock])
        });
        if !expired {
            return;
        }
        let (written, steps) =
            steps.next(|record| record.record(CloseReason::IdleTimeout).is_some());
        let steps = if written {
            steps.next(|mut firing| firing.fire(())).1
        } else {
            steps.skip()
        };
        steps.next(|requests| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::EndConnection,
            ))
        });
    }

    fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        steps.next(
            |nitori_driver::nitori_hetero::list_pat![_, timers, waker, _]| timers.clear(&waker),
        );
    }
}

/// Rearms the idle timer after its deadline inputs changed.
pub struct RefreshIdleTimeout<T>(PhantomData<fn() -> T>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Clock: 'static>> Reaction<IdleDeadlineChanged> for RefreshIdleTimeout<T> {
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<IdleTimeout<InstantOf<T>>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<IdleTimeout<InstantOf<T>>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![idle, timers, waker, clock]: View<
            '_,
            Self::Needs,
            I,
        >,
        (): (),
    ) {
        update_timer::<T>(
            idle,
            ::nitori_driver::nitori_hetero::list![timers, waker, clock],
        );
    }
}

/// Check the idle deadline while the component and timer columns are borrowed.
#[doc(hidden)]
pub fn poll_idle_timeout<T: Choices<Clock: 'static>>(
    idle: &mut IdleTimeout<InstantOf<T>>,
    timer: View<'_, TimerNeeds<T>, EmptyPos>,
) -> bool {
    if timer.0.get(&timer.1).is_some() {
        return false;
    }
    let Some(armed) = idle.armed else {
        return false;
    };
    let clock = timer.2;
    let due = idle.deadline(|at, by| clock.checked_add(at, by));
    if due.is_some_and(|at| at <= clock.now().max(armed)) {
        idle.armed = None;
        true
    } else {
        update_timer::<T>(idle, timer);
        false
    }
}

fn update_timer<T: Choices<Clock: 'static>>(
    idle: &mut IdleTimeout<InstantOf<T>>,
    ::nitori_driver::nitori_hetero::list_pat![timers, waker, clock]: View<
        '_,
        TimerNeeds<T>,
        EmptyPos,
    >,
) {
    idle.armed = idle.deadline(|at, by| clock.checked_add(at, by));
    if let Some(at) = idle.armed {
        timers.set(at, &waker, ConnectionPriority::Timer);
    } else {
        timers.clear(&waker);
    }
}
