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

/// Lend the reset inputs in the order required by frame processing.
#[doc(hidden)]
#[macro_export]
macro_rules! __reset_stream_at_bind_receive_operations {
    ($q:ty, $choices:ty, $parts:ty, $send_intents:ty) => {
        $crate::__reset_stream_at_bind_receive_operations! {
            @bind [$q, $choices, $parts, $send_intents] [SequentialNeeds<List![
                Ref<LocalTransportParameters<Part>>,
                List![
                    Under<HandshakeConfirmation, Mut<DriverStreamSetOf<Choices, Protocol>>>,
                    Mut<SendStrategyPublisher<PublisherOf<Choices, Protocol>>>,
                ],
            ]>]
        }
    };
    (@bind [$q:ty, $choices:ty, $parts:ty, $send_intents:ty] [$($needs:tt)+]) => {
        ::sakuya_connection::__v1_bind_frame_dispatch!(
            $q, $choices, $parts; ReceiveResetStreamAtBatch, ReceiveResetStreamAtLoan
        );
        const _: () = {
            use ::nitori_driver::{
                call::{BindLoan, ContextOf, RootMut},
                driver::{PlanDepth, ScopedOperation, expect_live_plan},
                need::{Mut, Ref, SequentialNeeds, Under},
                nitori_hetero::{List, list_pat},
                structure::KeyAddress,
            };
            use ::sakuya_connection::{
                clock::{ConnectionChoices, LinkIdOf},
                part::DriverPart,
                share::PathKey,
                v1::{
                    self, confirmation::HandshakeConfirmation,
                    parameters::LocalTransportParameters,
                    send_planning::{PublisherOf, SendStrategyPublisher},
                    streams::native_set::DriverStreamSetOf,
                },
            };
            use $crate::Part;
            type Q = $q;
            type Choices = $choices;
            type Protocol = $parts;
            type Root = ::sakuya_connection::kind::Connection<Choices, Protocol>;
            type Established = ::sakuya_connection::kind::Established<Choices, Protocol>;
            type Entry = ::sakuya_connection::kind::LinkEntry<Choices, Protocol>;
            type Path = ::sakuya_connection::kind::LogicalPath<Choices, Protocol>;
            type V1Owner = DriverPart<v1::Part, Choices, Protocol>;
            type ResetOwner = DriverPart<Part, Choices, Protocol>;
            type Needs = $($needs)+;
            type Receiver = $crate::ReceiveResetStreamAt<Choices, Protocol, Q>;
            type Plan = $crate::ResetStreamAtPlan<Choices, Protocol>;

            struct ReceiveResetStreamAtFields;
            ::nitori_driver::__migration_lend! {
                tree {
                    [ReceiveResetStreamAtFields] on [Path] needs [$($needs)+];
                    layout {
                        impl for Q: Root, <Choices as ConnectionChoices>::Clock,
                            ::sakuya_connection::kind::ConnectionPriority;
                        parts [V1Owner, ResetOwner];
                        views {
                            RootView for Root;
                            EstablishedView for Established under Root;
                            EntryView for Entry under Root key LinkIdOf<Choices>;
                            PathView for Path under Root key PathKey<Protocol>;
                        }
                    }
                    fields [V1Owner: [
                        Root: [
                            handshake_confirmation: HandshakeConfirmation,
                            send_strategy_publisher: SendStrategyPublisher<PublisherOf<Choices, Protocol>>,
                        ],
                        Established: [stream_set: DriverStreamSetOf<Choices, Protocol>],
                    ], ResetOwner: [Root: [reset_stream_at_local_transport_parameters: LocalTransportParameters<Part>]]];
                }
            }

            impl $crate::ResetStreamAtInputs<Protocol> for ReceiveResetStreamAtLoan<'_> {
                fn receive(
                    &mut self,
                    frame: ::sakuya_wire_reset_stream_at::ResetStreamAtFrame,
                    closing: bool,
                ) -> Result<(), ::sakuya_connection::error::ConnectionErrorOf<Protocol>> {
                    let result = <ReceiveResetStreamAtFields as BindLoan<Q, Path, Needs>>::bind(
                        self.root.reborrow(), &self.path, self.context, |sequence| {
                            let (announced, sequence) = sequence.next(Receiver::check_announcement);
                            announced?;
                            let (received, _) = sequence.next(|list_pat![streams, publisher]| {
                                streams.map(|stream_set| Receiver::receive_fields(
                                    $crate::ResetStreamAtFields { stream_set, publisher }, frame,
                                ))
                            });
                            Ok(received)
                        },
                    );
                    let Some((received, changed)) =
                        expect_live_plan::<Path, ReceiveResetStreamAtFields, _>(result, "RESET_STREAM_AT frame")?
                    else {
                        return Receiver::missing_streams(closing);
                    };
                    if changed {
                        // The frame loan keeps the root live. The N5 reaction still uses its old runner.
                        <$send_intents as ScopedOperation<Q, Root>>::lend(
                            self.root.reborrow(), &KeyAddress::here(), self.context, |mut firing| firing.fire(()),
                        ).flatten().expect(
                            "the connection root must lend RESET_STREAM_AT's send-intent reaction plan",
                        );
                    }
                    received
                }
            }

            impl ScopedOperation<Q, Path> for Plan {
                type View<'a> = ReceiveResetStreamAtLoan<'a>;

                fn lend<R>(
                    root: RootMut<'_, Q>,
                    at: &KeyAddress<Root, Path>,
                    context: &mut ContextOf<Q>,
                    f: impl for<'a> FnOnce(Self::View<'a>) -> R,
                ) -> Option<R> {
                    <ReceiveResetStreamAtBatch as ScopedOperation<Q, Path>>::lend(root, at, context, f)
                }
            }
            impl PlanDepth<Q, Path> for Plan {
                const DEPTH: usize = 1 + <$send_intents as PlanDepth<Q, Root>>::DEPTH;
            }
        };
    };
}

/// Registers the reliable reset branch of a composed frame dispatch.
#[doc(hidden)]
#[macro_export]
macro_rules! __reset_stream_at_bind_receive_branch {
    ($q:ty, $choices:ty, $parts:ty, $loan:ident) => {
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
                use ::nitori_driver::driver::{
                    ScopedOperation, ShortContribution, expect_live_plan,
                };
                type Family = ::sakuya_connection::dispatch::FrameReceivers;
                type Owner = ::sakuya_connection::part::DriverPart<$crate::Part, $choices, $parts>;
                type Contribution = ::nitori_driver::capability::ContributionOf<Owner, Family, $q>;
                type Path = ::sakuya_connection::kind::LogicalPath<$choices, $parts>;
                type Plan = $crate::ResetStreamAtPlan<$choices, $parts>;
                let result = <Plan as ScopedOperation<$q, Path>>::lend(
                    loan.root.reborrow(),
                    &loan.path,
                    loan.context,
                    |receiver| {
                        ShortContribution::<Family, Contribution>::HANDLE
                            .dispatch(receiver, frame, arg)
                    },
                );
                expect_live_plan::<Path, Plan, _>(result, "RESET_STREAM_AT frame")
            }
        }
    };
}
