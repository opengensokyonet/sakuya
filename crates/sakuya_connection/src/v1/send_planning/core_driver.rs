//! Tell the send strategy about the driver's connection state.

use core::marker::PhantomData;

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    id::Numbered,
    need::{At, Members, Mut, OwnKey, Plus, Pos, Ref, Under, View},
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
        spaces::driver::PacketNumbers,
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
type PlannersBelow<A, T, P> = Under<A, At<Planner<T, P>, Mut<Planner<T, P>>>>;
type Planners<T, P> = PlannersBelow<HandshakeConfirmation, T, P>;
type State<T, P> = HList![
    Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
    Ref<InitialKeys<<T as crate::v1::state_choices::StateMakerChoices>::Crypto>>,
    Ref<HandshakeKeys<<T as crate::v1::state_choices::StateMakerChoices>::Crypto>>,
    Ref<OwnZeroRttKeysOf<T>>,
    Ref<OneRttKeys<<T as crate::v1::state_choices::StateMakerChoices>::Crypto, InstantOf<T>>>,
    Ref<HandshakeConfirmation>,
    Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
];
type Refresh<T, P> = Plus<HList![State<T, P>, Planners<T, P>]>;

/// Let the sender recheck this link path's changed inputs.
pub struct WakeLinkPlanner<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P, E> Reaction<E> for WakeLinkPlanner<T, P>
where
    T: Choices,
    P: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    Planner<T, P>: 'static,
    E: for<'a> ReactionPoint<Payload<'a> = ()>,
{
    type Needs = HList![Mut<Planner<T, P>>];

    fn run<I: Pos>(hlist_pat![planner]: View<'_, Self::Needs, I>, _: ()) {
        planner.wake();
    }
}

/// Let the affected senders recheck shared inputs.
pub struct WakeLinkPlanners<T, P>(PhantomData<fn() -> (T, P)>);

/// Wake the planners that use the logical link that changed.
pub struct WakeLinkEntryPlanners<T, P>(PhantomData<fn() -> (T, P)>);

type PlannersWithLink<T, P> = At<
    HandshakeConfirmation,
    Under<
        HandshakeConfirmation,
        At<Planner<T, P>, HList![OwnKey<LinkIdOf<T>>, Mut<Planner<T, P>>]>,
    >,
>;

impl<T, P, E> Reaction<E> for WakeLinkEntryPlanners<T, P>
where
    T: Choices,
    P: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    Planner<T, P>: 'static,
    E: for<'a> ReactionPoint<Payload<'a> = ()>,
{
    type Needs = HList![OwnKey<LinkIdOf<T>>, PlannersWithLink<T, P>];

    fn run<I: Pos>(hlist_pat![link, mut planners]: View<'_, Self::Needs, I>, _: ()) {
        for (_, hlist_pat![over, planner]) in planners.iter_mut() {
            if over == &link {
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
            type Needs = HList![PlannersBelow<$below, T, P>];

            fn run<I: Pos>(hlist_pat![mut planners]: View<'_, Self::Needs, I>, _: ()) {
                for (_, planner) in planners.iter_mut() {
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
    fn update<I: Pos>(mut needs: View<'_, Refresh<T, P>, I>) {
        let hlist_pat![core, initial, handshake, early, one, confirmed, record] =
            needs.take::<State<T, P>, _>();
        let observed = ToldEvents {
            initial_keys: initial.send().is_some(),
            handshake_keys: handshake.send().is_some(),
            zero_rtt_keys: <T::Side as StateSide>::zero_rtt_send_keys(early).is_some(),
            one_rtt_keys: one.send().is_some(),
            confirmed: *confirmed == HandshakeConfirmation::Confirmed,
            closed: record.is_written(),
        };
        if core
            .update::<SendTypes<T, P>>(observed, record.reason())
            .is_possible()
        {
            for (_, planner) in needs.take::<Planners<T, P>, _>().iter_mut() {
                planner.wake();
            }
        }
    }
}

macro_rules! refresh_for {
    ($point:ty) => {
        impl<T, P> Reaction<$point> for RefreshSendStrategy<T, P>
        where
            T: Choices,
            P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
            SendTypes<T, P>:
                HostSendStrategyTypes + SendStrategyTypes<CloseCause = CloseCauseOf<T, P>>,
            SendStrategyOf<T, P>: 'static,
            Planner<T, P>: 'static,
        {
            type Needs = Refresh<T, P>;

            fn run<I: Pos>(needs: View<'_, Self::Needs, I>, _: ()) {
                Self::update::<I>(needs);
            }
        }
    };
}

refresh_for!(NodeStarted<kind::Connection<T, P>>);
refresh_for!(SendKeysChanged);
refresh_for!(HandshakeConfirmed);
refresh_for!(CloseReasonWritten);
