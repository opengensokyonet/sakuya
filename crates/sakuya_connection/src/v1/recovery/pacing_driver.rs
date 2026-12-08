//! The deadline of the link path's congestion control and pacer.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    driver::child_key_step,
    id::Numbered,
    need::{
        At, Clock, Defer, Members, Mut, OwnAddress, Pos, Ref, SequentialNeeds, Under, View, WakerOf,
    },
    react::{NodeStarted, Point, Reaction, ReactionPoint},
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;
use sakuya_link::Link;
use sakuya_recovery_v1::{factory::LendCongestion, pmtu::PmtuPolicy, rtt::RttEstimator};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, DriverConnectionArgs, Part, component_events::CongestionChanged,
        confirmation::HandshakeConfirmation, link::LinkClone,
    },
};

use super::{
    CongestionPartOf, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    congestion_driver::{CongestionPeer, SelectedCongestion},
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
    max_datagram_size_in_use,
    pmtu_driver::RecoveryPmtu,
    refill,
    timeout_driver::RecoveryPeerLimits,
};

/// Tracks the armed deadline of a recovery's congestion controller and pacer.
pub struct CongestionTimer<I> {
    armed: Option<Armed<I>>,
}

#[derive(Clone, Copy)]
struct Armed<I> {
    at: I,
    peer_max_udp_payload: Option<usize>,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct CongestionTimer;

    #[derive(nitori_driver::id::Numbered)]
    pub struct CongestionChanged;

    #[derive(nitori_driver::id::Numbered)]
    pub struct CongestionDeadlineChanged;
}

impl<I> Numbered for CongestionTimer<I> {
    type Number = <number::CongestionTimer as Numbered>::Number;
}

impl Numbered for CongestionChanged {
    type Number = <number::CongestionChanged as Numbered>::Number;
}

impl ReactionPoint for CongestionChanged {
    type Payload<'a> = ();
    type Timing = nitori_driver::react::Deferred;
}

/// The congestion deadline may have changed. Its reactions read the peer's
/// UDP payload limit, if known, from the connection's `RecoveryPeerLimits`.
pub struct CongestionDeadlineChanged;

impl Numbered for CongestionDeadlineChanged {
    type Number = <number::CongestionDeadlineChanged as Numbered>::Number;
}

impl ReactionPoint for CongestionDeadlineChanged {
    type Payload<'a> = ();
    type Timing = nitori_driver::react::Deferred;
}

type Factory<T, P> = ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>;
type PartState<T, P> = RecoveryCongestion<CongestionPartOf<T, P>>;
/// The timer registration and congestion state used to read and arm the next deadline.
pub type Update<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
    WakerOf<CongestionTimer<InstantOf<T>>>,
    Ref<Factory<T, P>>,
    Ref<PartState<T, P>>,
    Clock<<T as ConnectionChoices>::Clock>,
];

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Recovery<T, P>>
    for CongestionTimer<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut kind::RecoveryBuildStart<T::Link>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self { armed: None }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Recovery<T, P>>
    for CongestionTimer<InstantOf<T>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = SequentialNeeds<
        nitori_hetero::List![
            nitori_hetero::List![
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<Self>
            ],
            nitori_hetero::List![
                Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
                OwnAddress<KeyAddress<kind::Connection<T, P>, kind::Recovery<T, P>>>,
                Under<HandshakeConfirmation, nitori_hetero::List![
                    OwnAddress<KeyAddress<kind::Connection<T, P>, kind::Recovery<T, P>>>,
                    Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
                    Ref<RecoveryRtt<RttOf<T, P>>>,
                    Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
                    Mut<CongestionTimer<InstantOf<T>>>,
                    WakerOf<CongestionTimer<InstantOf<T>>>,
                ]>,
                At<LinkClone<<T as ConnectionChoices>::Link>, Ref<LinkClone<<T as ConnectionChoices>::Link>>>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                Clock<<T as ConnectionChoices>::Clock>,
                Defer<CongestionChanged>,
            ],
        ],
    >;

    fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
        use nitori_hetero::list_pat;
        steps.skip().next(
            |list_pat![
                factory,
                at,
                mut members,
                link,
                table,
                clock,
                congestion_changed
            ]| {
                let mut own = None;
                let mut peers = Vec::new();
                for (_, list_pat![address, part, rtt, pmtu, timer, waker]) in members.iter_mut() {
                    if *address == at {
                        own = Some((&mut **part, &**rtt, &**pmtu, &mut **timer, *waker));
                    } else {
                        let path =
                            child_key_step::<kind::Connection<T, P>, kind::LogicalPath<T, P>, _>(
                                address.route(),
                            )
                            .expect("a recovery belongs to a logical path");
                        let link =
                            child_key_step::<kind::LogicalPath<T, P>, kind::LinkPath<T, P>, _>(
                                path.below,
                            )
                            .expect("a recovery belongs to a link path");
                        peers.push(CongestionPeer {
                            path: path.key.clone(),
                            link: link.key.clone(),
                            part,
                            rtt,
                        });
                    }
                }
                let (current, rtt, pmtu, timer, waker) =
                    own.expect("the live recovery is a member");
                let Some(armed) = timer.armed else {
                    return;
                };
                if table.get(&waker).is_some() {
                    return;
                }
                let now = clock.now().max(armed.at);
                let mut congestion = SelectedCongestion::<T, P> {
                    factory,
                    current,
                    peers,
                };
                let changed = if congestion.next_deadline().is_some_and(|at| at <= now) {
                    let size = max_datagram_size_in_use(
                        pmtu.policy.conclusion(),
                        armed.peer_max_udp_payload,
                        link.0.max_datagram_size().ok(),
                    );
                    congestion.lend(|mut access| refill(&mut access, now, &rtt.0.estimate(), size))
                } else {
                    false
                };
                timer.set_deadline::<T>(
                    table,
                    waker,
                    congestion.next_deadline(),
                    armed.peer_max_udp_payload,
                );
                if changed {
                    congestion_changed.defer();
                }
            },
        );
    }

    fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        steps.next(|nitori_hetero::list_pat![table, waker]| table.clear(&waker));
    }
}

fn update<T, P>(
    timer: &mut CongestionTimer<InstantOf<T>>,
    ::nitori_driver::nitori_hetero::list_pat![table, waker, factory, part, _]: View<
        '_,
        Update<T, P>,
        nitori_driver::need::EmptyPos,
    >,
    peer_max_udp_payload: Option<usize>,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    timer.set_deadline::<T>(
        table,
        waker,
        factory.0.next_deadline(&part.0),
        peer_max_udp_payload,
    );
}

impl<I: Copy + 'static> CongestionTimer<I> {
    fn set_deadline<T>(
        &mut self,
        table: &mut TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>,
        waker: nitori_driver::need::ComponentWaker,
        at: Option<I>,
        peer_max_udp_payload: Option<usize>,
    ) where
        T: Choices<Clock: crate::clock::MonotonicClock<Instant = I> + 'static>,
    {
        self.armed = at.map(|at| Armed {
            at,
            peer_max_udp_payload,
        });
        if let Some(armed) = self.armed {
            table.set(armed.at, &waker, ConnectionPriority::Timer);
        } else {
            table.clear(&waker);
        }
    }
}

/// Chooses the peer's maximum UDP payload size when the pacing timer is refreshed.
#[doc(hidden)]
pub trait CongestionTimerPoint: for<'a> Point<Payload<'a> = ()> {
    /// Picks the peer limit the timer arms with from the connection's peer limits.
    fn peer_limit(limits: &RecoveryPeerLimits) -> Option<usize>;
}

impl<T: Choices, P: LogicalPathKeys + 'static> CongestionTimerPoint
    for NodeStarted<kind::Recovery<T, P>>
{
    /// A recovery that starts arms its timer without a peer limit. A link path
    /// built after the handshake may start with the peer's limit already
    /// known; this keeps the behavior from before the limit was an input.
    fn peer_limit(_: &RecoveryPeerLimits) -> Option<usize> {
        None
    }
}

impl CongestionTimerPoint for CongestionDeadlineChanged {
    fn peer_limit(limits: &RecoveryPeerLimits) -> Option<usize> {
        limits.max_udp_payload
    }
}

/// Update the pacing timer when recovery starts or the congestion deadline changes.
pub struct RefreshCongestionTimer<T, P, E, Q>(
    PhantomData<CongestionTimerReactionTypes<T, P, E, Q>>,
);

type CongestionTimerReactionTypes<T, P, E, Q> = fn() -> (T, P, E, Q);

#[nitori_driver::export_needs(export)]
impl<T, P, E, Q> Reaction<E> for RefreshCongestionTimer<T, P, E, Q>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    E: CongestionTimerPoint,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    #[rustfmt::skip]
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<CongestionTimer<InstantOf<T>>>,
        ::nitori_driver::nitori_hetero::List![
            Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
            WakerOf<CongestionTimer<InstantOf<T>>>,
            Ref<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
            Ref<RecoveryCongestion<CongestionPartOf<T, P>>>,
            Clock<nitori_driver::call::ClockOf<Q>>,
        ],
        Ref<RecoveryPeerLimits>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![timer, needs, limits]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        update::<T, P>(timer, needs, E::peer_limit(limits));
    }
}
