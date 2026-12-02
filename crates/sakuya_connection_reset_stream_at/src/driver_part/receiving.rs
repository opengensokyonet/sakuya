//! Receive RESET_STREAM_AT through the established layer's stream set.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    capability::{Contribute, DispatchRun},
    driver::{ScopedNeed, ScopedOperation},
    need::{Pos, View},
};
use sakuya_connection::{
    clock::InstantOf,
    dispatch::{DispatchFacts, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    kind::LogicalPath,
    part::{FirstParameterPosition, PartPosition},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices, CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        parameters::LocalTransportParameters,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{
            StreamSet, StreamsOf,
            native_set::{DriverStreamSetOf, StreamSetPositions, receive_stream_reset_fields},
            send::StreamIntent,
        },
    },
};
use sakuya_stream_sets::resets::{StreamResets, StreamResetsOf, StreamResetsOfParts};
use sakuya_wire::parts::{Alternative, Lookup, PartsError};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};
use snafu::ResultExt as _;

use crate::{
    NoEstablishedLayerSnafu, Part, ResetStreamAt, ResetStreamAtConnectionErrorOf,
    ResetStreamAtFrame, StreamSetSnafu, check_announced,
};

/// The reliable reset extension's receiver.
#[allow(clippy::type_complexity)]
pub struct ReceiveResetStreamAt<T, P, Q>(PhantomData<fn() -> (T, P, Q)>);

/// The logical path's declared receive operation for a reliable reset.
#[doc(hidden)]
pub struct ResetStreamAtPlan<T, P>(PhantomData<fn() -> (T, P)>);

/// The independently borrowed frame phases in the current receive operation.
#[doc(hidden)]
pub trait ResetStreamAtInputs<P: ConnectionErrorsOf> {
    /// Check the announcement, receive the frame, and notify its publisher in order.
    fn receive(
        &mut self,
        frame: ResetStreamAtFrame,
        closing: bool,
    ) -> Result<(), ConnectionErrorOf<P>>;
}

impl<T, P, Q> Contribute<FrameReceivers> for ReceiveResetStreamAt<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    Q: Composition,
    ResetStreamAtPlan<T, P>: ScopedOperation<Q, LogicalPath<T, P>>,
{
    type Needs = ScopedNeed<Q, LogicalPath<T, P>, ResetStreamAtPlan<T, P>>;
}

impl<T, P, Q>
    DispatchRun<
        FrameReceivers,
        ResetStreamAtFrame,
        (
            &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
            bool,
        ),
        Result<(), ConnectionErrorOf<P>>,
    > for ReceiveResetStreamAt<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + 'static,
    Q: Composition,
    ResetStreamAtPlan<T, P>:
        for<'a> ScopedOperation<Q, LogicalPath<T, P>, View<'a>: ResetStreamAtInputs<P>>,
{
    fn dispatch_run<I: Pos>(
        mut needs: View<'_, Self::Needs, I>,
        frame: ResetStreamAtFrame,
        (_, closing): (
            &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
            bool,
        ),
    ) -> Result<(), ConnectionErrorOf<P>> {
        needs.receive(frame, closing)
    }
}

/// The stream set and publisher borrowed only when the established layer is live.
#[doc(hidden)]
pub struct ResetStreamAtFields<'a, T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    pub stream_set: &'a mut DriverStreamSetOf<T, P>,
    pub publisher: &'a mut SendStrategyPublisher<PublisherOf<T, P>>,
}

impl<T, P, Q> ReceiveResetStreamAt<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys
        + ParametersOf<TransportParameterSpace>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + FirstParameterPosition<Part>
        + PartPosition<Part>,
    TransportParameterSlots<P>:
        Lookup<Option<ResetStreamAt>, <P as FirstParameterPosition<Part>>::Index>,
    P::ConnectionErrors:
        Alternative<ResetStreamAtConnectionErrorOf<P>, <P as PartPosition<Part>>::Index>,
    StreamResetsOfParts<P>: StreamResets<ResetFrame = ResetStreamAtFrame>,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
{
    /// Validate the extension before inspecting the established layer.
    #[doc(hidden)]
    pub fn check_announcement(
        announced: &LocalTransportParameters<Part>,
    ) -> Result<(), ConnectionErrorOf<P>> {
        check_announced(announced)
            .map_err(P::ConnectionErrors::inject)
            .map_err(PartsError)
    }

    /// Receive the reset and report whether to notify the publisher's reactions.
    #[doc(hidden)]
    pub fn receive_fields(
        fields: ResetStreamAtFields<'_, T, P>,
        frame: ResetStreamAtFrame,
    ) -> (Result<(), ConnectionErrorOf<P>>, bool) {
        let (received, changed) =
            receive_stream_reset_fields::<T, P>(fields.stream_set, fields.publisher, frame);
        (
            received
                .context(StreamSetSnafu)
                .map_err(P::ConnectionErrors::inject)
                .map_err(PartsError),
            changed,
        )
    }

    /// Handle a reset after the established layer is gone.
    #[doc(hidden)]
    pub fn missing_streams(closing: bool) -> Result<(), ConnectionErrorOf<P>> {
        if closing {
            Ok(())
        } else {
            NoEstablishedLayerSnafu
                .fail()
                .map_err(P::ConnectionErrors::inject)
                .map_err(PartsError)
        }
    }
}

/// Declares the announcement, established-layer borrow, and send-intent notification.
#[doc(hidden)]
#[macro_export]
macro_rules! __reset_stream_at_receive_operations {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [ResetStreamAtAnnouncement] [&'a ::sakuya_connection::v1::parameters::LocalTransportParameters<$crate::Part>]
                    on [::sakuya_connection::kind::LogicalPath<$choices, $parts>] {
                    |root, _at, _context| {
                        let root = root.into_parts();
                        Some(&root.data.reset_stream_at_local_transport_parameters)
                    }
                }
                scoped [ResetStreamAtEstablished] [Option<$crate::ResetStreamAtFields<'a, $choices, $parts>>]
                    on [::sakuya_connection::kind::LogicalPath<$choices, $parts>] {
                    |root, _at, _context| {
                        let root = root.into_parts();
                        use ::nitori_driver::nitori_hetero::list_pat;
                        let list_pat![layers, _, _] = root.children.into_mut();
                        Some(layers.as_mut().map(|layer| $crate::ResetStreamAtFields {
                            stream_set: &mut layer.data.stream_set,
                            publisher: &mut root.data.send_strategy_publisher,
                        }))
                    }
                }
                scoped [ReceiveResetStreamAtBatch] [ReceiveResetStreamAtLoan<'a>]
                    on [::sakuya_connection::kind::LogicalPath<$choices, $parts>] {
                    phases {
                        announcement => [ResetStreamAtAnnouncement],
                        streams => [ResetStreamAtEstablished],
                        intents_changed => [ResetStreamAtSendIntents],
                    }
                }
            ]
        }
    };
}

/// Binds the reset extension's static phases to the composition's root notification.
#[doc(hidden)]
#[macro_export]
macro_rules! __reset_stream_at_bind_receive_operations {
    ($q:ty, $choices:ty, $parts:ty, $send_intents:ty) => {
        struct ResetStreamAtSendIntents;

        impl
            ::nitori_driver::driver::ScopedOperation<
                $q,
                ::sakuya_connection::kind::LogicalPath<$choices, $parts>,
            > for ResetStreamAtSendIntents
        {
            type View<'a> = <$send_intents as ::nitori_driver::driver::ScopedOperation<
                $q,
                ::sakuya_connection::kind::Connection<$choices, $parts>,
            >>::View<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                _: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    ::sakuya_connection::kind::LogicalPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{driver::ScopedOperation, structure::KeyAddress};
                type Root = ::sakuya_connection::kind::Connection<$choices, $parts>;
                <$send_intents as ScopedOperation<$q, Root>>::lend(
                    root,
                    &KeyAddress::here(),
                    context,
                    f,
                )
            }
        }

        impl
            ::nitori_driver::driver::PlanDepth<
                $q,
                ::sakuya_connection::kind::LogicalPath<$choices, $parts>,
            > for ResetStreamAtSendIntents
        {
            const DEPTH: usize = 1 + <$send_intents as ::nitori_driver::driver::PlanDepth<
                $q,
                ::sakuya_connection::kind::Connection<$choices, $parts>,
            >>::DEPTH;
        }

        impl $crate::ResetStreamAtInputs<$parts> for ReceiveResetStreamAtLoan<'_> {
            fn receive(
                &mut self,
                frame: ::sakuya_wire_reset_stream_at::ResetStreamAtFrame,
                closing: bool,
            ) -> Result<(), ::sakuya_connection::error::ConnectionErrorOf<$parts>> {
                type Receiver = $crate::ReceiveResetStreamAt<$choices, $parts, $q>;
                // Dispatch is on a live logical path with its declared parameter fields.
                self.announcement(Receiver::check_announcement)
                    .expect("the logical path must lend the RESET_STREAM_AT announcement plan")?;
                // The logical path lives independently of the optional established layer.
                let Some((received, changed)) = self
                    .streams(|fields| fields.map(|fields| Receiver::receive_fields(fields, frame)))
                    .expect("the logical path must lend the RESET_STREAM_AT stream plan")
                else {
                    return Receiver::missing_streams(closing);
                };
                if changed {
                    // The receiving path's root is live until this operation returns.
                    self.intents_changed(|mut firing| firing.fire(()))
                        .flatten()
                        .expect("the connection root must lend RESET_STREAM_AT's send-intent reaction plan");
                }
                received
            }
        }

        impl
            ::nitori_driver::driver::ScopedOperation<
                $q,
                ::sakuya_connection::kind::LogicalPath<$choices, $parts>,
            > for $crate::ResetStreamAtPlan<$choices, $parts>
        {
            type View<'a> = ReceiveResetStreamAtLoan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    ::sakuya_connection::kind::LogicalPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                <ReceiveResetStreamAtBatch as ::nitori_driver::driver::ScopedOperation<
                    $q,
                    ::sakuya_connection::kind::LogicalPath<$choices, $parts>,
                >>::lend(root, at, context, f)
            }
        }

        impl
            ::nitori_driver::driver::PlanDepth<
                $q,
                ::sakuya_connection::kind::LogicalPath<$choices, $parts>,
            > for $crate::ResetStreamAtPlan<$choices, $parts>
        {
            const DEPTH: usize =
                <ReceiveResetStreamAtBatch as ::nitori_driver::driver::PlanDepth<
                    $q,
                    ::sakuya_connection::kind::LogicalPath<$choices, $parts>,
                >>::DEPTH;
        }
    };
}

/// Registers the reliable reset branch of a composed frame dispatch.
#[doc(hidden)]
#[macro_export]
macro_rules! __reset_stream_at_bind_receive_branch {
    ($q:ty, $choices:ty, $parts:ty, $loan:ident, $phase:ident) => {
        struct ReceiveResetStreamAtBranch;
        impl ::nitori_driver::capability::BranchOwner for ReceiveResetStreamAtBranch {
            type Part = $crate::Part;
        }

        impl
            ::nitori_driver::capability::DispatchBranch<
                $loan<'_>,
                ::sakuya_wire_reset_stream_at::ResetStreamAtFrame,
                (
                    &::sakuya_connection::dispatch::DispatchFacts<
                        ::sakuya_connection::clock::InstantOf<$choices>,
                        ::sakuya_connection::share::LinkPathIdentifierOf<$choices, $parts>,
                    >,
                    bool,
                ),
                Result<(), ::sakuya_connection::error::ConnectionErrorOf<$parts>>,
            > for ReceiveResetStreamAtBranch
        {
            fn run(
                loan: &mut $loan<'_>,
                frame: ::sakuya_wire_reset_stream_at::ResetStreamAtFrame,
                arg: (
                    &::sakuya_connection::dispatch::DispatchFacts<
                        ::sakuya_connection::clock::InstantOf<$choices>,
                        ::sakuya_connection::share::LinkPathIdentifierOf<$choices, $parts>,
                    >,
                    bool,
                ),
            ) -> Result<(), ::sakuya_connection::error::ConnectionErrorOf<$parts>> {
                type Family = ::sakuya_connection::dispatch::FrameReceivers;
                type Owner = ::sakuya_connection::part::DriverPart<$crate::Part, $choices, $parts>;
                type Contribution = ::nitori_driver::capability::ContributionOf<Owner, Family, $q>;
                // Dispatch already holds the operation on this live logical path.
                loan.$phase(|receiver| {
                    ::nitori_driver::driver::ShortContribution::<Family, Contribution>::HANDLE
                        .dispatch(receiver, frame, arg)
                })
                .expect("the logical path must lend the RESET_STREAM_AT receive plan")
            }
        }
    };
}
