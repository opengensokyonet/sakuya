//! Tell the send strategy about the driver's connection state.

use core::marker::PhantomData;

use nitori_driver::{
    id::Numbered,
    need::{Cap, EmptyPos, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list, list_pat},
    react::{NodeStarted, Point, Reaction, ReactionPoint},
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind,
    protocol::{InitialKeysOf, OneRttKeyOf, ProtocolList, VersionOf},
    send_strategy::SendStrategyTypes,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, SendTypes,
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        common_choices::V1Choices,
        component_events::{HandshakeConfirmed, SendIntentsChanged, SharedSendInputsChanged},
        confirmation::{HandshakeConfirmation, HandshakePhase},
        keys::{HandshakeKeys, InitialKeySlot, OneRttKeys},
        spaces::driver::PacketNumbers,
        state_choices::{OwnZeroRttKeysOf, StateMakerChoices, StateSide},
    },
};

use super::{
    HostSendStrategyTypes, SendStrategyCore, SendStrategyOf, ToldEvents,
    link_path_driver::DriverLinkPathPlannerOf,
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct SendKeysChanged;
    #[derive(nitori_driver::id::Numbered)]
    pub struct HandshakeConfirmed;
    #[derive(nitori_driver::id::Numbered)]
    pub struct SendIntentsChanged;
    #[derive(nitori_driver::id::Numbered)]
    pub struct SharedSendInputsChanged;
}

/// Sending keys at an encryption level may now be available.
pub struct SendKeysChanged;

impl Numbered for SendKeysChanged {
    type Number = <number::SendKeysChanged as Numbered>::Number;
}

impl ReactionPoint for SendKeysChanged {
    type Payload<'a> = ();
}

impl Numbered for HandshakeConfirmed {
    type Number = <number::HandshakeConfirmed as Numbered>::Number;
}

impl ReactionPoint for HandshakeConfirmed {
    type Payload<'a> = ();
}

impl Numbered for SendIntentsChanged {
    type Number = <number::SendIntentsChanged as Numbered>::Number;
}

impl ReactionPoint for SendIntentsChanged {
    type Payload<'a> = ();
}

impl Numbered for SharedSendInputsChanged {
    type Number = <number::SharedSendInputsChanged as Numbered>::Number;
}

impl ReactionPoint for SharedSendInputsChanged {
    type Payload<'a> = ();
    type Timing = nitori_driver::react::Deferred;
}

type Planner<T, P> = DriverLinkPathPlannerOf<T, P>;
type State<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
    Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
    Ref<OwnZeroRttKeysOf<T, P>>,
    Ref<
        OneRttKeys<
            <T as StateMakerChoices>::Crypto,
            InstantOf<T>,
            VersionOf<P>,
            OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
        >,
    >,
    Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
];

/// Report a possible change before the next send plan. A sender may
/// still be waiting on the link, and several changes can coalesce.
#[doc(hidden)]
pub struct NotifyDatagramRoom<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P, E> Reaction<E> for NotifyDatagramRoom<T, P>
where
    T: Choices,
    P: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    E: for<'a> ReactionPoint<Payload<'a> = ()>,
{
    type Needs = Under<DatagramAcceptance, Mut<SendStrategyCore<SendStrategyOf<T, P>>>>;

    fn run<I: Pos>(mut cores: View<'_, Self::Needs, I>, _: ()) {
        if let Some((_, core)) = cores.iter_mut().next()
            && let Some(changed) = core.room_inputs_changed
        {
            changed(core.strategy_mut());
        }
    }
}

/// Let the sender recheck this link path's changed inputs.
pub struct WakeLinkPlanner<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P, E> Reaction<E> for WakeLinkPlanner<T, P>
where
    T: Choices,
    P: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    Planner<T, P>: 'static,
    E: for<'a> Point<Payload<'a> = ()>,
{
    type Needs = ::nitori_driver::nitori_hetero::List![Mut<DriverLinkPathPlannerOf<T, P>>];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![planner]: View<'_, Self::Needs, I>,
        _: (),
    ) {
        planner.wake();
    }
}

/// Let the affected senders recheck shared inputs.
#[allow(
    clippy::type_complexity,
    reason = "the reaction identity includes the choices, parts, point and anchor"
)]
pub struct WakeLinkPlanners<T, P, E, A>(PhantomData<fn() -> (T, P, E, A)>);

/// Wake the planners that use the logical link that changed.
pub struct WakeLinkEntryPlanners<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P, E> Reaction<E> for WakeLinkEntryPlanners<T, P>
where
    T: Choices,
    P: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    Planner<T, P>: 'static,
    E: for<'a> ReactionPoint<Payload<'a> = ()>,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        OwnKey<LinkIdOf<T>>,
        Under<DatagramAcceptance, ::nitori_driver::nitori_hetero::List![
            OwnKey<LinkIdOf<T>>, Mut<DriverLinkPathPlannerOf<T, P>>,
        ]>,
    ];

    fn run<I: Pos>(list_pat![key, mut planners]: View<'_, Self::Needs, I>, _: ()) {
        let mut batch = crate::shared::writer_wakes::WakeBatch::default();
        for (_, list_pat![link, planner]) in planners.iter_mut() {
            if *link == key {
                batch.run(|| planner.wake());
            }
        }
    }
}

/// Wake the planners of the logical path's other link paths: the link path
/// that changed the shared inputs plans again before it waits.
pub struct WakeOtherLinkPlanners<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P, E> Reaction<E> for WakeOtherLinkPlanners<T, P>
where
    T: Choices,
    P: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    Planner<T, P>: 'static,
    E: for<'a> ReactionPoint<Payload<'a> = ()>,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        OwnKey<LinkIdOf<T>>,
        Under<PacketNumbers, ::nitori_driver::nitori_hetero::List![
            OwnKey<LinkIdOf<T>>, Mut<DriverLinkPathPlannerOf<T, P>>,
        ]>,
    ];

    fn run<I: Pos>(list_pat![key, mut planners]: View<'_, Self::Needs, I>, _: ()) {
        let mut batch = crate::shared::writer_wakes::WakeBatch::default();
        for (_, list_pat![link, planner]) in planners.iter_mut() {
            if *link != key {
                batch.run(|| planner.wake());
            }
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, E, A> Reaction<E> for WakeLinkPlanners<T, P, E, A>
where
    T: Choices,
    P: 'static,
    A: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    Planner<T, P>: 'static,
    E: for<'a> Point<Payload<'a> = ()>,
{
    type Needs = Under<A, Mut<DriverLinkPathPlannerOf<T, P>>>;

    fn run<I: Pos>(mut planners: View<'_, Self::Needs, I>, _: ()) {
        Self::wake(planners.iter_mut().map(|(_, planner)| &mut **planner));
    }
}

impl<T, P, E, A> WakeLinkPlanners<T, P, E, A>
where
    T: Choices,
    SendTypes<T, P>: HostSendStrategyTypes,
{
    /// Wake the planners selected by this reaction's lending scope.
    #[doc(hidden)]
    pub fn wake<'a>(planners: impl Iterator<Item = &'a mut DriverLinkPathPlannerOf<T, P>>)
    where
        Planner<T, P>: 'a,
    {
        let mut batch = crate::shared::writer_wakes::WakeBatch::default();
        for planner in planners {
            batch.run(|| planner.wake());
        }
    }
}

fn refresh<T, P>(
    list_pat![core, initial, handshake, early, one, record]: View<'_, State<T, P>, EmptyPos>,
    confirmed: HandshakeConfirmation,
) -> bool
where
    T: Choices,
    P: ProtocolList + ConnectionErrorsOf + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    SendTypes<T, P>: HostSendStrategyTypes + SendStrategyTypes<CloseCause = CloseCauseOf<T, P>>,
    SendStrategyOf<T, P>: 'static,
{
    let observed = ToldEvents {
        initial_keys: initial.send_keys().is_some(),
        handshake_keys: handshake.send().is_some(),
        zero_rtt_keys: <T::Side as StateSide>::zero_rtt_send_keys(early).is_some(),
        one_rtt_keys: one.send().is_some(),
        confirmed: confirmed == HandshakeConfirmation::Confirmed,
        closed: record.is_written(),
    };
    core.update::<SendTypes<T, P>>(observed, record.reason())
        .is_possible()
}

/// Update the send strategy when the node before draining starts.
pub struct StartSendStrategy<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::BeforeDraining<T, P>>> for StartSendStrategy<T, P>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    SendTypes<T, P>: HostSendStrategyTypes + SendStrategyTypes<CloseCause = CloseCauseOf<T, P>>,
    SendStrategyOf<T, P>: 'static,
{
    #[rustfmt::skip]
    type Needs = List![
        Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
        Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
        Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
        Ref<OwnZeroRttKeysOf<T, P>>,
        Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>, OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    ];

    fn run<I: Pos>(state: View<'_, Self::Needs, I>, _: ()) {
        // The strategy starts before the first link path.
        refresh::<T, P>(state, HandshakeConfirmation::NotConfirmed);
    }
}

/// Update the core and wake senders if its plans may change.
pub struct RefreshSendStrategy<T, P, E>(PhantomData<RefreshStrategyReactionTypes<T, P, E>>);

type RefreshStrategyReactionTypes<T, P, E> = fn() -> (T, P, E);

#[nitori_driver::export_needs(export)]
impl<T, P, E> Reaction<E> for RefreshSendStrategy<T, P, E>
where
    T: Choices,
    P: ProtocolList + ConnectionErrorsOf + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    SendTypes<T, P>: HostSendStrategyTypes + SendStrategyTypes<CloseCause = CloseCauseOf<T, P>>,
    SendStrategyOf<T, P>: 'static,
    Planner<T, P>: 'static,
    E: for<'a> ReactionPoint<Payload<'a> = ()>,
{
    #[rustfmt::skip]
    type Needs = SequentialNeeds<List![
        Cap<HandshakePhase>,
        List![
            Under<DatagramAcceptance, Mut<SendStrategyCore<SendStrategyOf<T, P>>>>,
            Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
            Ref<OwnZeroRttKeysOf<T, P>>,
            Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>, OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>>>,
            Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
            Under<DatagramAcceptance, Mut<DriverLinkPathPlannerOf<T, P>>>,
        ],
    ]>;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        // The confirmation reaction runs before the handshake node ends.
        let (confirmed, next) = steps.next(|phase| {
            if core::any::TypeId::of::<E>() == core::any::TypeId::of::<HandshakeConfirmed>() {
                HandshakeConfirmation::Confirmed
            } else {
                phase
            }
        });
        next.next(
            |list_pat![
                mut cores,
                initial,
                handshake,
                early,
                one,
                record,
                mut planners
            ]| {
                let Some((_, core)) = cores.iter_mut().next() else {
                    return;
                };
                if refresh::<T, P>(
                    list![*core, initial, handshake, early, one, record],
                    confirmed,
                ) {
                    let mut batch = crate::shared::writer_wakes::WakeBatch::default();
                    for (_, planner) in planners.iter_mut() {
                        batch.run(|| planner.wake());
                    }
                }
            },
        );
    }
}

/// Start the send strategy with the side's registered early keys.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker names the components and choices of the declared loan"
)]
pub struct StartSendStrategyWithNeeds<T, P, Early>(PhantomData<fn() -> (T, P, Early)>);

#[nitori_driver::export_needs(export)]
impl<T, P, Early> Reaction<NodeStarted<kind::BeforeDraining<T, P>>>
    for StartSendStrategyWithNeeds<T, P, Early>
where
    T: Choices,
    <T as V1Choices>::Side: StateSide<
        OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
    >,
    Early: 'static,
    P: ProtocolList + LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    SendTypes<T, P>: HostSendStrategyTypes + SendStrategyTypes<CloseCause = CloseCauseOf<T, P>>,
    SendStrategyOf<T, P>: 'static,
{
    #[rustfmt::skip]
    type Needs = List![
        Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
        Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
        Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
        Ref<Early>,
        Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>, OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    ];

    fn run<I: Pos>(state: View<'_, Self::Needs, I>, payload: ()) {
        <StartSendStrategy<T, P> as Reaction<NodeStarted<kind::BeforeDraining<T, P>>>>::run::<I>(
            state, payload,
        );
    }
}

/// Refresh the send strategy using the side's registered early keys.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker names the components and choices of the declared loan"
)]
pub struct RefreshSendStrategyWithNeeds<T, P, E, Early>(PhantomData<fn() -> (T, P, E, Early)>);

#[nitori_driver::export_needs(export)]
impl<T, P, E, Early> Reaction<E> for RefreshSendStrategyWithNeeds<T, P, E, Early>
where
    T: Choices,
    <T as V1Choices>::Side: StateSide<
        OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
    >,
    Early: 'static,
    P: ProtocolList + ConnectionErrorsOf + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    SendTypes<T, P>: HostSendStrategyTypes + SendStrategyTypes<CloseCause = CloseCauseOf<T, P>>,
    SendStrategyOf<T, P>: 'static,
    Planner<T, P>: 'static,
    E: for<'a> ReactionPoint<Payload<'a> = ()>,
{
    #[rustfmt::skip]
    type Needs = SequentialNeeds<List![
        Cap<HandshakePhase>,
        List![
            Under<DatagramAcceptance, Mut<SendStrategyCore<SendStrategyOf<T, P>>>>,
            Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
            Ref<Early>,
            Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>, OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>>>,
            Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
            Under<DatagramAcceptance, Mut<DriverLinkPathPlannerOf<T, P>>>,
        ],
    ]>;

    fn run<I: Pos>(state: View<'_, Self::Needs, I>, payload: ()) {
        <RefreshSendStrategy<T, P, E> as Reaction<E>>::run::<I>(state, payload);
    }
}
