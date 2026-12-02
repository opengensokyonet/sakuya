//! Tell the send strategy about the driver's connection state.

use core::marker::PhantomData;

use nitori_driver::{
    id::Numbered,
    need::{Members, Mut, Need, OwnKey, Pos, Ref, Under, View},
    nitori_hetero::list_pat,
    react::{NodeStarted, Reaction, ReactionPoint},
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind,
    send_strategy::SendStrategyTypes,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, SendTypes,
        close::CloseReasonRecord,
        component_events::{
            AckPendingChanged, CloseReasonWritten, DestinationConnectionIdsChanged,
            HandshakeConfirmed, HandshakeDonePendingChanged, LocalConnectionIdsChanged,
            NewTokenPendingChanged, SendIntentsChanged,
        },
        confirmation::HandshakeConfirmation,
        keys::{HandshakeKeys, InitialKeys, OneRttKeys},
        state_choices::{OwnZeroRttKeysOf, StateSide},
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

type Planner<T, P> = DriverLinkPathPlannerOf<T, P>;
/// Borrows the link path planners selected by a wake reaction in tree order.
pub struct PlannerFields<T, P>(PhantomData<fn() -> (T, P)>);
impl<T: Choices, P: 'static> Need for PlannerFields<T, P>
where
    SendTypes<T, P>: HostSendStrategyTypes,
    Planner<T, P>: 'static,
{
    type View<'a, I: Pos> = Vec<&'a mut Planner<T, P>>;
}
type State<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
    Ref<InitialKeys<<T as crate::v1::state_choices::StateMakerChoices>::Crypto>>,
    Ref<HandshakeKeys<<T as crate::v1::state_choices::StateMakerChoices>::Crypto>>,
    Ref<OwnZeroRttKeysOf<T>>,
    Ref<OneRttKeys<<T as crate::v1::state_choices::StateMakerChoices>::Crypto, InstantOf<T>>>,
    Ref<HandshakeConfirmation>,
    Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
];

/// Let the sender recheck this link path's changed inputs.
pub struct WakeLinkPlanner<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P, E> Reaction<E> for WakeLinkPlanner<T, P>
where
    T: Choices,
    P: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    Planner<T, P>: 'static,
    E: for<'a> ReactionPoint<Payload<'a> = ()>,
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
pub struct WakeLinkPlanners<T, P>(PhantomData<fn() -> (T, P)>);

/// Wake the planners that use the logical link that changed.
pub struct WakeLinkEntryPlanners<T, P>(PhantomData<fn() -> (T, P)>);

impl<Lk, P, J> crate::v1::link_ceiling::driver::CeilingInputs<Lk>
    for nitori_driver::driver::MatchedPeers<
        '_,
        crate::v1::link::LinkClone<Lk>,
        super::link_path_driver::DriverLinkPathPlanner<P, J>,
    >
where
    Lk: sakuya_link::Link + 'static,
{
    fn observe(&mut self) -> Lk::MaxDatagramSizeChanged {
        let watch = self.local.0.max_datagram_size_changed();
        for planner in &mut self.peers {
            planner.wake();
        }
        watch
    }
}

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
        Under<HandshakeConfirmation, ::nitori_driver::nitori_hetero::List![
            OwnKey<LinkIdOf<T>>, Mut<DriverLinkPathPlannerOf<T, P>>,
        ]>,
    ];

    fn run<I: Pos>(list_pat![key, mut planners]: View<'_, Self::Needs, I>, _: ()) {
        for (_, list_pat![link, planner]) in planners.iter_mut() {
            if *link == key {
                planner.wake();
            }
        }
    }
}

macro_rules! wake_planners_for {
    ($event:ty, $below:ty) => {
        impl<T, P> Reaction<$event> for WakeLinkPlanners<T, P>
        where
            T: Choices,
            P: 'static,
            SendTypes<T, P>: HostSendStrategyTypes,
            Planner<T, P>: 'static,
        {
            type Needs = PlannerFields<T, P>;

            fn run<I: Pos>(planners: View<'_, Self::Needs, I>, _: ()) {
                for planner in planners {
                    planner.wake();
                }
            }
        }
    };
}

wake_planners_for!(AckPendingChanged, PacketNumbers);
wake_planners_for!(DestinationConnectionIdsChanged, PacketNumbers);
wake_planners_for!(LocalConnectionIdsChanged, PacketNumbers);
wake_planners_for!(SendIntentsChanged, HandshakeConfirmation);
wake_planners_for!(HandshakeDonePendingChanged, HandshakeConfirmation);
wake_planners_for!(NewTokenPendingChanged, HandshakeConfirmation);

/// Update the core and wake senders if its plans may change.
pub struct RefreshSendStrategy<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> RefreshSendStrategy<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes + SendStrategyTypes<CloseCause = CloseCauseOf<T, P>>,
    SendStrategyOf<T, P>: 'static,
    Planner<T, P>: 'static,
{
    fn refresh(
        ::nitori_driver::nitori_hetero::list_pat![
            core, initial, handshake, early, one, confirmed, record
        ]: View<'_, State<T, P>, nitori_driver::need::EmptyPos>,
    ) -> bool {
        let observed = ToldEvents {
            initial_keys: initial.send().is_some(),
            handshake_keys: handshake.send().is_some(),
            zero_rtt_keys: <T::Side as StateSide>::zero_rtt_send_keys(early).is_some(),
            one_rtt_keys: one.send().is_some(),
            confirmed: *confirmed == HandshakeConfirmation::Confirmed,
            closed: record.is_written(),
        };
        core.update::<SendTypes<T, P>>(observed, record.reason())
            .is_possible()
    }
}

/// The root send strategy and its descendant planners for one ordered reaction.
#[doc(hidden)]
pub struct RefreshStrategyLoan<'a, T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes + SendStrategyTypes<CloseCause = CloseCauseOf<T, P>>,
    SendStrategyOf<T, P>: 'static,
    Planner<T, P>: 'static,
{
    pub state: View<'a, State<T, P>, nitori_driver::need::EmptyPos>,
    pub planners: Vec<&'a mut Planner<T, P>>,
}

/// Borrow the send strategy and the planners in connection tree order.
#[doc(hidden)]
pub struct RefreshStrategyNeeds<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> nitori_driver::need::Need for RefreshStrategyNeeds<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes + SendStrategyTypes<CloseCause = CloseCauseOf<T, P>>,
    SendStrategyOf<T, P>: 'static,
    Planner<T, P>: 'static,
{
    type View<'a, I: Pos> = RefreshStrategyLoan<'a, T, P>;
}

macro_rules! refresh_scoped {
    ($point:ty) => {
        impl<T, P> Reaction<$point> for RefreshSendStrategy<T, P>
        where
            T: Choices,
            P: ConnectionErrorsOf + 'static,
            SendTypes<T, P>:
                HostSendStrategyTypes + SendStrategyTypes<CloseCause = CloseCauseOf<T, P>>,
            SendStrategyOf<T, P>: 'static,
            Planner<T, P>: 'static,
        {
            type Needs = RefreshStrategyNeeds<T, P>;

            fn run<I: Pos>(loan: View<'_, Self::Needs, I>, _: ()) {
                if Self::refresh(loan.state) {
                    for planner in loan.planners {
                        planner.wake();
                    }
                }
            }
        }
    };
}
impl<T, P> Reaction<NodeStarted<kind::Connection<T, P>>> for RefreshSendStrategy<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes + SendStrategyTypes<CloseCause = CloseCauseOf<T, P>>,
    SendStrategyOf<T, P>: 'static,
    Planner<T, P>: 'static,
{
    type Needs = State<T, P>;

    fn run<I: Pos>(state: View<'_, Self::Needs, I>, _: ()) {
        // The root's start fires before any link path can be added.
        Self::refresh(state);
    }
}
refresh_scoped!(SendKeysChanged);
refresh_scoped!(HandshakeConfirmed);
refresh_scoped!(CloseReasonWritten);
