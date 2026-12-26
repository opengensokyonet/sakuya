//! The recovery layer's probe timeout in the connection driver.

use crate::clock::ConnectionChoices;
use nitori_driver::need::{Defer, EachChild, Fire, SequentialNeeds};

use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{At, Cap, Clock, EmptyPos, Members, Mut, OwnKey, Pos, Ref, Under, View, WakerOf, Wakes},
    react::{NodeStarted, Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;
use sakuya_link::Link;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::{
    factory::LendCongestion, loss::LossThresholds, packet_number_space::PacketNumberSpaceKind,
    pto::PtoExpiry,
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::DestinationConnectionIdStrategy,
    kind::{self, ConnectionPriority, PathEntryKey},
    part::DriverPart,
    protocol::{ProtocolList, VersionOf},
    role::{ActiveLinkPath, ActiveLinkPathChanged},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, Part,
        amplification::AntiAmplification,
        close_request::DatagramAcceptance,
        component_events::HandshakeConfirmed,
        confirmation::{HandshakeConfirmation, HandshakePhase},
        connection_ids::{
            LocalHandshakeConnectionId, PathDestinationConnectionIdsOf, ResetTokenRegistrarOf,
        },
        key_phase::KeyPhaseNumbers,
        keys::HandshakeKeys,
        link::{LinkClone, LinkFacts},
        loss_detection::driver::RecoveryLossDetection,
        recovery::timeout_driver::{ProbeExpiry, RecoveryPeerLimits},
        recovery::{
            CongestionPartOf, LinkPathCongestionState, OthersOf, RecoveryFactoryOf, RttOf,
            driver::RecoveryRtt,
        },
        send::PendingProbePings,
        spaces::{DEFAULT_MAX_ACK_DELAY, driver::PacketNumbers},
        state_choices::{StateMakerChoices, StateSide},
    },
};

use super::{ProbeTimeout, credit_fits_probe, in_flight_spaces};

struct ProbeRearm<I> {
    now: I,
    peer: RecoveryPeerLimits,
    expired: Option<ProbeExpiry<I>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ArmedProbeTimeout<I> {
    at: I,
    peer: RecoveryPeerLimits,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ProbeTimeout;

    #[derive(nitori_driver::id::Numbered)]
    pub struct ProbeTimeoutExpired;

    #[derive(nitori_driver::id::Numbered)]
    pub struct ProbeTimeoutInputsChanged;
}

impl<I> Numbered for ProbeTimeout<I> {
    type Number = <number::ProbeTimeout as Numbered>::Number;
}

/// A recovery layer's current PTO expired.
pub struct ProbeTimeoutExpired<I>(PhantomData<fn() -> I>);

impl<I> Numbered for ProbeTimeoutExpired<I> {
    type Number = <number::ProbeTimeoutExpired as Numbered>::Number;
}

impl<I: Copy + 'static> ReactionPoint for ProbeTimeoutExpired<I> {
    type Payload<'a> = ProbeExpiry<I>;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Recovery<T, P>>
    for ProbeTimeout<InstantOf<T>>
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
        Self::new()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Recovery<T, P>>
    for ProbeTimeout<InstantOf<T>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    // The end borrows the first step alone: when the whole tree ends, the
    // link entry can be gone before a recovery layer over its link, whose
    // path was added later.
    type Needs = SequentialNeeds<
        ::nitori_hetero::List![
            ::nitori_hetero::List![
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<Self>,
            ],
            ::nitori_hetero::List![
                At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
                Under<
                    PathEntryKey<P>,
                    ::nitori_hetero::List![
                        Ref<ActiveLinkPath<LinkIdOf<T>>>,
                        Ref<PathDestinationConnectionIdsOf<T>>,
                    ],
                >,
            ],
            ::nitori_hetero::List![
                Mut<Self>,
                ::nitori_hetero::List![
                    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                    WakerOf<Self>,
                    Clock<<T as ConnectionChoices>::Clock>
                ],
                ::nitori_hetero::List![
                    Clock<<T as ConnectionChoices>::Clock>,
                    Ref<RecoveryLossDetection<T, P>>,
                    Ref<RecoveryRtt<RttOf<T, P>>>,
                    Ref<RecoveryThresholds>,
                    Cap<HandshakePhase>,
                    Ref<PacketNumbers>,
                    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
                    Ref<LocalHandshakeConnectionId>,
                    At<
                        LinkClone<<T as ConnectionChoices>::Link>,
                        ::nitori_hetero::List![Ref<AntiAmplification>, Ref<LinkFacts>],
                    >,
                    Ref<RecoveryPeerLimits>,
                ],
            ],
            Fire<ProbeTimeoutExpired<InstantOf<T>>>,
        ],
    >;
    fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
        use nitori_hetero::{list, list_pat};
        let (path_probe, mut steps) = steps.skip().next(|list_pat![link, sides]| {
            sides
                .iter()
                .next()
                .map_or(PathProbeState::INACTIVE, |(_, list_pat![active, ids])| {
                    path_probe_state::<T>(&link, active, ids)
                })
        });
        let (rearm, next) = steps.reborrow().next(
            |list_pat![
                timeout,
                timer,
                list_pat![
                    c,
                    detection,
                    rtt,
                    thresholds,
                    confirmation,
                    pn,
                    hs,
                    local_id,
                    list_pat![credit, facts],
                    peer
                ]
            ]| {
                let inputs = list![
                    c,
                    detection,
                    rtt,
                    thresholds,
                    confirmation,
                    pn,
                    hs,
                    local_id,
                    credit,
                    facts
                ];
                let list_pat![timers, waker, clock] = timer;
                if core::mem::take(&mut timeout.path_changed) {
                    return Some(ProbeRearm {
                        now: clock.now(),
                        peer: *peer,
                        expired: None,
                    });
                }
                let armed = timeout.armed?;
                if timers.get(&waker).is_some() {
                    // A stale wake for a timer that has already been rearmed.
                    return None;
                }
                // A timer can end before the clock's reading reaches its instant.
                let now = clock.now().max(armed.at);
                let delay = armed.peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY);
                let expired = deadline::<T, P>(timeout, inputs, path_probe, now, delay)
                    .filter(|due| due.at <= now)
                    .map(|mut expiry| {
                        timeout.expired(now);
                        expiry.at = now;
                        expiry.backoff = timeout.backoff();
                        ProbeExpiry {
                            expiry,
                            peer: armed.peer,
                        }
                    });
                Some(ProbeRearm {
                    now,
                    peer: armed.peer,
                    expired,
                })
            },
        );
        let Some(rearm) = rearm else {
            return;
        };
        if let Some(expiry) = rearm.expired {
            next.next(|mut firing| firing.fire(expiry));
        } else {
            drop(next);
        }
        steps.next(
            |list_pat![
                timeout,
                timer,
                list_pat![
                    c,
                    detection,
                    rtt,
                    thresholds,
                    confirmation,
                    pn,
                    hs,
                    local_id,
                    list_pat![credit, facts],
                    _
                ]
            ]| {
                let inputs = list![
                    c,
                    detection,
                    rtt,
                    thresholds,
                    confirmation,
                    pn,
                    hs,
                    local_id,
                    credit,
                    facts
                ];
                rearm_probe::<T, P>(
                    list![timeout, timer, inputs],
                    path_probe,
                    rearm.now,
                    rearm.peer,
                );
            },
        );
    }
    fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        use nitori_hetero::list_pat;
        steps.next(|list_pat![table, waker]| table.clear(&waker));
    }
}

/// Record confirmation for loss detection and carry it into the deferred
/// PTO refresh that also sees the retirement of the Handshake space.
#[doc(hidden)]
pub struct ConfirmProbeTimeout<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Clock: 'static>, P: LogicalPathKeys + 'static> Reaction<HandshakeConfirmed>
    for ConfirmProbeTimeout<T, P>
{
    type Needs = EachChild<
        DatagramAcceptance,
        PathEntryKey<P>,
        EachChild<
            PathEntryKey<P>,
            PacketNumbers,
            EachChild<
                PacketNumbers,
                PendingProbePings,
                EachChild<
                    PendingProbePings,
                    ProbeTimeout<InstantOf<T>>,
                    nitori_hetero::List![
                        Mut<ProbeTimeout<InstantOf<T>>>,
                        Mut<LinkPathCongestionState<InstantOf<T>>>,
                        Clock<<T as ConnectionChoices>::Clock>,
                        Defer<ProbeTimeoutInputsChanged>
                    ],
                >,
            >,
        >,
    >;
    fn run<I: Pos>(mut entries: View<'_, Self::Needs, I>, _: ()) {
        entries.for_each_mut(|_, mut paths| {
            paths.for_each_mut(|_, mut links| {
                links.for_each_mut(|_, mut recoveries| {
                    recoveries.for_each_mut(
                        |_, nitori_hetero::list_pat![timeout, state, clock, refresh]| {
                            state.handshake_confirmed(clock.now());
                            timeout.confirmation_pending = true;
                            refresh.defer();
                        },
                    );
                });
            });
        });
    }
}

/// Rearm after the role changes and any recovery move has been applied.
#[doc(hidden)]
pub struct RefreshProbeTimeoutAfterRoleChange<T>(PhantomData<fn() -> T>);

#[nitori_driver::export_needs(export)]
impl<T: Choices> Reaction<ActiveLinkPathChanged> for RefreshProbeTimeoutAfterRoleChange<T> {
    type Needs = ::nitori_driver::nitori_hetero::List![
        Under<KeyPhaseNumbers, ::nitori_driver::nitori_hetero::List![
            Mut<ProbeTimeout<InstantOf<T>>>,
            WakerOf<ProbeTimeout<InstantOf<T>>>,
        ]>,
        Wakes<ConnectionPriority>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![mut recoveries, wakes]: View<'_, Self::Needs, I>,
        _: (),
    ) {
        for (_, ::nitori_driver::nitori_hetero::list_pat![timeout, waker]) in recoveries.iter_mut()
        {
            timeout.path_changed = true;
            // The waker follows the recovery if this batch moves it to a new link.
            wakes.wake(waker, ConnectionPriority::Receive);
        }
    }
}

/// The configured thresholds of all the connection's recoveries.
#[derive(Numbered)]
pub struct RecoveryThresholds(pub LossThresholds);

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for RecoveryThresholds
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
        Self(args.state.loss_thresholds)
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for RecoveryThresholds
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// A recovery update changed inputs to the probe timeout. Its payload is
/// the peer's current limits when its transport parameters are known.
pub struct ProbeTimeoutInputsChanged;

impl Numbered for ProbeTimeoutInputsChanged {
    type Number = <number::ProbeTimeoutInputsChanged as Numbered>::Number;
}

impl ReactionPoint for ProbeTimeoutInputsChanged {
    type Payload<'a> = ();
    type Timing = nitori_driver::react::Deferred;
}

/// Recompute the probe timeout after its inputs change.
pub struct RefreshProbeTimeout<T, P, Q, K>(PhantomData<ProbeRefreshTypes<T, P, Q, K>>);

type ProbeRefreshTypes<T, P, Q, K> = fn() -> (T, P, Q, K);

/// The connection timer table, this recovery's timer waker, and the driver clock.
type TimerNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
    WakerOf<ProbeTimeout<InstantOf<T>>>,
    Clock<<T as crate::clock::ConnectionChoices>::Clock>,
];

/// The recovery, handshake, and link state used to select the earliest probe deadline.
type DeadlineReads<T, P> = ::nitori_driver::nitori_hetero::List![
    Clock<<T as crate::clock::ConnectionChoices>::Clock>,
    Ref<RecoveryLossDetection<T, P>>,
    Ref<RecoveryRtt<RttOf<T, P>>>,
    Ref<RecoveryThresholds>,
    Cap<HandshakePhase>,
    Ref<PacketNumbers>,
    Ref<HandshakeKeys<<T as crate::v1::state_choices::StateMakerChoices>::Crypto, VersionOf<P>>>,
    Ref<LocalHandshakeConnectionId>,
    Ref<AntiAmplification>,
    Ref<LinkFacts>,
];

/// Whether this link path is active and the shortest destination CID length
/// currently offered for it (0 if none is offered).
#[derive(Clone, Copy)]
struct PathProbeState {
    is_active: bool,
    dcid_len: usize,
}

impl PathProbeState {
    const INACTIVE: Self = Self {
        is_active: false,
        dcid_len: 0,
    };
}

fn path_probe_state<T: Choices>(
    link: &LinkIdOf<T>,
    active: &ActiveLinkPath<LinkIdOf<T>>,
    ids: &PathDestinationConnectionIdsOf<T>,
) -> PathProbeState {
    PathProbeState {
        is_active: active.is_active(link),
        dcid_len: DestinationConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            ResetTokenRegistrarOf<T>,
        >::shortest_offered_len(ids.destination(), link)
        .unwrap_or(0),
    }
}

/// The timer and recovery fields used to recompute the probe deadline.
type RefreshNeeds<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<ProbeTimeout<InstantOf<T>>>, TimerNeeds<T>, DeadlineReads<T, P>
];

/// Arm a declared recovery's probe timeout with the credit of its link entry.
#[doc(hidden)]
pub struct StartProbeTimeoutWithNeeds<T, P, Q, K>(PhantomData<ProbeRefreshTypes<T, P, Q, K>>);

// Share the timer inputs between refresh and start. The macro passes literal
// fields to export_needs so the composition can bind the relocated loan.
macro_rules! probe_refresh_needs {
    ([$($field:tt)+]) => {
        type ProbeRefreshNeeds<T, P, Q, K> = ::nitori_driver::nitori_hetero::List![$($field)+];

        #[nitori_driver::export_needs(export)]
        impl<T, P, Q, K> Reaction<ProbeTimeoutInputsChanged> for RefreshProbeTimeout<T, P, Q, K>
        where
            T: Choices<Clock: 'static, Link = K>,
            P: LogicalPathKeys + ProtocolList + 'static,
            VersionOf<P>: VersionProtection<T::Crypto>,
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
            K: Link + 'static,
            RecoveryFactoryOf<T, P>: LendCongestion<
                InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>,
            >,
        {
            type Needs = SequentialNeeds<
                ::nitori_driver::nitori_hetero::List![
                    ::nitori_driver::nitori_hetero::List![
                        At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
                        Under<
                            PathEntryKey<P>,
                            ::nitori_driver::nitori_hetero::List![
                                Ref<ActiveLinkPath<LinkIdOf<T>>>,
                                Ref<PathDestinationConnectionIdsOf<T>>,
                            ],
                        >,
                    ],
                    ::nitori_driver::nitori_hetero::List![
                        ::nitori_driver::nitori_hetero::List![$($field)+],
                        Ref<RecoveryPeerLimits>,
                    ],
                ],
            >;

            fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
                let (path_probe, next) = steps.next(|::nitori_driver::nitori_hetero::list_pat![link, sides]| {
                    sides
                        .iter()
                        .next()
                        .map_or(PathProbeState::INACTIVE, |(_, ::nitori_driver::nitori_hetero::list_pat![active, ids])| {
                            path_probe_state::<T>(&link, active, ids)
                        })
                });
                next.next(|::nitori_driver::nitori_hetero::list_pat![view, peer]| {
                    refresh_with_entry::<
                        T,
                        P,
                        Q,
                        K,
                        <<<<I as Pos>::Inner as Pos>::Tail as Pos>::Head as Pos>::Head,
                    >(view, *peer, path_probe, None);
                });
            }
        }

        #[nitori_driver::export_needs(export)]
        impl<T, P, Q, K> Reaction<NodeStarted<kind::Recovery<T, P>>>
            for StartProbeTimeoutWithNeeds<T, P, Q, K>
        where
            T: Choices<Clock: 'static, Link = K>,
            P: LogicalPathKeys + ProtocolList + 'static,
            VersionOf<P>: VersionProtection<T::Crypto>,
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
            K: Link + 'static,
            RecoveryFactoryOf<T, P>: LendCongestion<
                InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>,
            >,
        {
            type Needs = SequentialNeeds<
                ::nitori_driver::nitori_hetero::List![
                    ::nitori_driver::nitori_hetero::List![
                        At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
                        Under<
                            PathEntryKey<P>,
                            ::nitori_driver::nitori_hetero::List![
                                Ref<ActiveLinkPath<LinkIdOf<T>>>,
                                Ref<PathDestinationConnectionIdsOf<T>>,
                            ],
                        >,
                    ],
                    ::nitori_driver::nitori_hetero::List![
                        ::nitori_driver::nitori_hetero::List![$($field)+],
                        Ref<RecoveryPeerLimits>,
                        Mut<LinkPathCongestionState<InstantOf<T>>>,
                    ],
                ],
            >;

            fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
                let (path_probe, next) = steps.next(|::nitori_driver::nitori_hetero::list_pat![link, sides]| {
                    sides
                        .iter()
                        .next()
                        .map_or(PathProbeState::INACTIVE, |(_, ::nitori_driver::nitori_hetero::list_pat![active, ids])| {
                            path_probe_state::<T>(&link, active, ids)
                        })
                });
                next.next(|::nitori_driver::nitori_hetero::list_pat![view, peer, state]| {
                    refresh_with_entry::<
                        T,
                        P,
                        Q,
                        K,
                        <<<<I as Pos>::Inner as Pos>::Tail as Pos>::Head as Pos>::Head,
                    >(view, *peer, path_probe, Some(state));
                });
            }
        }
    };
}

probe_refresh_needs! { [
        Mut<ProbeTimeout<InstantOf<T>>>,
        ::nitori_driver::nitori_hetero::List![
            Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
            WakerOf<ProbeTimeout<InstantOf<T>>>,
            Clock<nitori_driver::call::ClockOf<Q>>,
        ],
        ::nitori_driver::nitori_hetero::List![
            Clock<nitori_driver::call::ClockOf<Q>>,
            Ref<RecoveryLossDetection<T, P>>,
            Ref<RecoveryRtt<RttOf<T, P>>>,
            Ref<RecoveryThresholds>,
            Cap<HandshakePhase>,
            Ref<PacketNumbers>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
            Ref<LocalHandshakeConnectionId>,
            At<
                LinkClone<K>,
                ::nitori_driver::nitori_hetero::List![Ref<AntiAmplification>, Ref<LinkFacts>],
            >,
        ],
] }

fn refresh_with_entry<T, P, Q, K, I: Pos>(
    view: View<'_, ProbeRefreshNeeds<T, P, Q, K>, I>,
    peer: RecoveryPeerLimits,
    path_probe: PathProbeState,
    starting: Option<&mut LinkPathCongestionState<InstantOf<T>>>,
) where
    T: Choices<Clock: 'static, Link = K>,
    P: LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    K: Link + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    use nitori_hetero::{list, list_pat};
    let list_pat![
        timeout,
        timer,
        list_pat![
            clock,
            detection,
            rtt,
            thresholds,
            confirmation,
            numbers,
            keys,
            local_id,
            list_pat![credit, facts]
        ],
    ] = view;
    let confirmation = if core::mem::take(&mut timeout.confirmation_pending) {
        HandshakeConfirmation::Confirmed
    } else {
        confirmation
    };
    // A new layer has no sends before its start, even on a path that
    // already existed when the handshake was confirmed.
    if let Some(state) = starting
        && confirmation == HandshakeConfirmation::Confirmed
    {
        state.handshake_confirmed(clock.now());
    }
    refresh::<T, P>(
        list![
            timeout,
            timer,
            list![
                clock,
                detection,
                rtt,
                thresholds,
                confirmation,
                numbers,
                keys,
                local_id,
                credit,
                facts
            ],
        ],
        path_probe,
        peer,
    );
}

fn refresh<T, P>(
    view: View<'_, RefreshNeeds<T, P>, EmptyPos>,
    path_probe: PathProbeState,
    peer: RecoveryPeerLimits,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    let now = view.2.0.now();
    rearm_probe::<T, P>(view, path_probe, now, peer);
}

/// Computes the next deadline from the fields after the expiry reactions.
fn rearm_probe<T, P>(
    view: View<'_, RefreshNeeds<T, P>, EmptyPos>,
    path_probe: PathProbeState,
    now: InstantOf<T>,
    peer: RecoveryPeerLimits,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    let nitori_hetero::list_pat![timeout, timer, inputs] = view;
    let delay = peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY);
    let expiry = deadline::<T, P>(timeout, inputs, path_probe, now, delay);
    update_timer::<T>(timeout, timer, expiry, peer);
}

fn update_timer<T: Choices<Clock: 'static>>(
    timeout: &mut ProbeTimeout<InstantOf<T>>,
    ::nitori_driver::nitori_hetero::list_pat![timers, waker, _]: View<
        '_,
        TimerNeeds<T>,
        nitori_driver::need::EmptyPos,
    >,
    expiry: Option<PtoExpiry<InstantOf<T>>>,
    peer: RecoveryPeerLimits,
) {
    timeout.armed = expiry.map(|expiry| ArmedProbeTimeout {
        at: expiry.at,
        peer,
    });
    if let Some(armed) = timeout.armed {
        timers.set(armed.at, &waker, ConnectionPriority::Timer);
    } else {
        timers.clear(&waker);
    }
}

fn deadline<T, P>(
    timeout: &mut ProbeTimeout<InstantOf<T>>,
    view: View<'_, DeadlineReads<T, P>, EmptyPos>,
    path_probe: PathProbeState,
    now: InstantOf<T>,
    peer_max_ack_delay: Duration,
) -> Option<PtoExpiry<InstantOf<T>>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    let ::nitori_driver::nitori_hetero::list_pat![
        clock,
        detection,
        rtt,
        thresholds,
        confirmation,
        numbers,
        handshake_keys,
        local_id,
        amplification,
        facts
    ] = view;
    let in_flight_spaces = in_flight_spaces(&detection.0);
    let unacknowledged_handshake = numbers
        .0
        .handshake
        .as_ref()
        .is_none_or(|handshake| handshake.largest_acked().is_none());
    // 0-RTT packets in flight set no timeout before the handshake is
    // confirmed, so they do not count here.
    let handshake_in_flight = in_flight_spaces
        .iter()
        .any(|space| space != PacketNumberSpaceKind::ApplicationData);
    let anti_deadlock = !<T::Side as StateSide>::peer_validates_address_implicitly()
        && confirmation != HandshakeConfirmation::Confirmed
        && unacknowledged_handshake
        && !handshake_in_flight;
    let since = anti_deadlock.then(|| timeout.anti_deadlock_since().unwrap_or(now));
    timeout.set_anti_deadlock_since(since);

    if !path_probe.is_active {
        return None;
    }
    let anti_deadlock_space = if handshake_keys.send().is_some() {
        PacketNumberSpaceKind::Handshake
    } else {
        PacketNumberSpaceKind::Initial
    };
    if amplification
        .credit(facts.validation)
        .is_some_and(|credit| {
            !credit_fits_probe(
                credit,
                anti_deadlock,
                anti_deadlock_space,
                in_flight_spaces,
                confirmation,
                path_probe.dcid_len,
                local_id.get().len(),
            )
        })
    {
        return None;
    }
    let rtt = sakuya_recovery_v1::rtt::RttEstimator::estimate(&rtt.0);
    let (at, expired_space) = timeout.earliest_with(
        &detection.0,
        &rtt,
        thresholds.0.granularity(),
        peer_max_ack_delay,
        confirmation,
        anti_deadlock_space,
        |at, by| clock.checked_add(at, by),
    )?;
    Some(PtoExpiry {
        at,
        expired_space,
        in_flight_spaces,
        backoff: timeout.backoff(),
        rtt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_recovery_v1::{
        loss::PacketThreshold,
        loss_detection::{InFlightCharge, LossDetectionState},
        packet_number_space::PacketNumberSpaces,
        rtt::RttEstimate,
    };
    use sakuya_wire_v1::packet_number::PacketNumber;

    #[test]
    fn a_loss_time_in_any_space_disarms_the_probe_timeout() {
        let mut spaces = PacketNumberSpaces {
            initial: Some(LossDetectionState::<Duration, (), ()>::new()),
            handshake: None,
            application_data: LossDetectionState::new(),
        };
        let now = Duration::from_millis(5);
        let first = PacketNumber::new(0).unwrap();
        let second = PacketNumber::new(1).unwrap();
        let initial = spaces.initial.as_mut().unwrap();
        initial.accept(first, Duration::ZERO, true, false, None);
        initial.accept(second, now, true, false, None);
        let timeout = ProbeTimeout::new();
        let rtt = RttEstimate::initial(Duration::from_millis(10));
        let earliest = |spaces: &_| {
            timeout.earliest_with(
                spaces,
                &rtt,
                Duration::from_millis(1),
                DEFAULT_MAX_ACK_DELAY,
                HandshakeConfirmation::NotConfirmed,
                PacketNumberSpaceKind::Initial,
                Duration::checked_add,
            )
        };
        assert_eq!(
            earliest(&spaces),
            Some((Duration::from_millis(35), PacketNumberSpaceKind::Initial))
        );

        let initial = spaces.initial.as_mut().unwrap();
        initial.take_acknowledged(&(second..=second)).for_each(drop);
        let delay = Duration::from_millis(10);
        let lost = initial.detect_lost(now, second, delay, PacketThreshold::RECOMMENDED);
        assert_eq!(lost.packets().len(), 0);
        drop(lost);
        assert_eq!(initial.loss_time(), Some(delay));
        assert_eq!(earliest(&spaces), None);
    }

    type Spaces = PacketNumberSpaces<LossDetectionState<Duration, (), ()>>;

    /// One ack-eliciting packet outstanding in the Initial space, sent at
    /// 10 ms.
    fn one_initial_packet() -> Spaces {
        let mut spaces = Spaces {
            initial: Some(LossDetectionState::new()),
            handshake: Some(LossDetectionState::new()),
            application_data: LossDetectionState::new(),
        };
        let charge = InFlightCharge {
            bytes: 1200,
            app_limited: false,
            path_challenge_past_window: false,
            sent_state: (),
        };
        spaces.initial.as_mut().unwrap().accept(
            PacketNumber::new(0).unwrap(),
            Duration::from_millis(10),
            true,
            false,
            Some(charge),
        );
        spaces
    }

    fn earliest_initial_timeout(
        pto: &ProbeTimeout<Duration>,
    ) -> Option<(Duration, PacketNumberSpaceKind)> {
        pto.earliest_with(
            &one_initial_packet(),
            &RttEstimate::initial(Duration::from_millis(333)),
            Duration::from_millis(1),
            Duration::from_millis(25),
            HandshakeConfirmation::NotConfirmed,
            PacketNumberSpaceKind::Initial,
            Duration::checked_add,
        )
    }

    #[test]
    fn counts_from_the_last_ack_eliciting_packet() {
        assert_eq!(
            earliest_initial_timeout(&ProbeTimeout::new()),
            Some((Duration::from_millis(1009), PacketNumberSpaceKind::Initial))
        );
    }

    #[test]
    fn the_probe_timeout_still_has_a_deadline_after_32_expiries() {
        let mut pto = ProbeTimeout::new();
        let sent_at = Duration::from_millis(10);
        for _ in 0..32 {
            pto.expired(sent_at);
        }
        let timeout = Duration::new(4_290_672_328, 704_000_000);
        assert_eq!(
            earliest_initial_timeout(&pto),
            Some((sent_at + timeout, PacketNumberSpaceKind::Initial))
        );
    }

    #[test]
    fn a_timeout_past_the_last_representable_instant_gives_no_deadline() {
        let mut pto = ProbeTimeout::new();
        // A base of 999 ms still fits after 64 doublings.
        for _ in 0..65 {
            pto.expired(Duration::from_millis(10));
        }
        assert_eq!(earliest_initial_timeout(&pto), None);
    }
}
