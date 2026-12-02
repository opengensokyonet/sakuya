//! The DATAGRAM extension's shares in the connection's driver.

use nitori_driver::nitori_hetero::{List, list::List0};
use nitori_driver::{
    capability::Contribution,
    component::{ArgsOf, Component, Constructors, Group, One, PartList},
    id::Numbered,
    need::{Pos, View},
    react::ReactsTo,
    structure::Share,
};
use sakuya_connection::{
    feedback::FrameFeedback,
    kind,
    part::{ConnectionPart, DriverPart},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStart, PartStarts},
    v1::{
        Choices,
        component_events::PeerTransportParametersKnown,
        parameters::{
            LocalParameterResumers, LocalParameterWriters, LocalTransportParameters,
            LocalTransportParametersArgs, PartResumedParametersPolicy, PartSlots,
            RememberedParameterLimits, ResumePartParameters, WritePartParameters,
        },
    },
};

impl<T, P> PartStart<T, P> for Part {}

impl<C, R: Clone + 'static> LocalTransportParametersArgs<Part> for DatagramConnectionArgs<C, R> {
    type ResumedParametersPolicy = R;

    fn configured(&self) -> PartSlots<Part> {
        self.transport_parameters
    }

    fn resumed_parameters_policy(&self) -> R {
        self.resumed_parameters_policy.clone()
    }
}

use super::{
    DatagramChoices, DatagramConnectionArgs, DatagramQueuesConfig, DatagramQueuesConfigOf,
    DatagramQueuesRemains, DatagramQueuesRemainsOf, DatagramResumedParametersPolicyOf,
    DatagramSide, Part,
    driver::{BuildDatagramQueues, DatagramFrameFeedback, UpdateDatagramPeer},
};

impl<T, P, L> ConnectionPart<T, P, L> for Part
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + 'static,
{
    type Args =
        DatagramConnectionArgs<DatagramQueuesConfigOf<T>, DatagramResumedParametersPolicyOf<T>>;
    type Contributions = List![
        Contribution<FrameFeedback, DatagramFrameFeedback<T, P>>,
        Contribution<LocalParameterWriters, WritePartParameters<Part>>,
        Contribution<LocalParameterResumers, ResumePartParameters<Part, DatagramResumedParametersPolicyOf<T>>>,
    ];
    type Shares = List![
        Share<
            kind::Connection<T, P>,
            Constructors<
                List![
                    One<LocalTransportParameters<Part>>,
                    One<PartResumedParametersPolicy<Part, DatagramResumedParametersPolicyOf<T>>>,
                    One<DatagramQueuesConfig<DatagramQueuesConfigOf<T>>>,
                    One<DatagramQueuesRemainsOf<T>>,
                ],
            >,
            List0,
            List![ReactsTo<PeerTransportParametersKnown, UpdateDatagramPeer<T, P, L>>],
        >,
        Share<kind::Established<T, P>, Constructors<List![Group<BuildDatagramQueues<T, P>>]>>,
    ];
}

/// Named fields of the DATAGRAM part's connection share.
#[doc(hidden)]
#[macro_export]
macro_rules! __datagram_connection_root_view {
    ([$($callback:tt)+] ($($state:tt)*) ($choices:ty)) => {
        $($callback)+! {
            $($state)* => [
                datagram_local_transport_parameters: ::sakuya_connection::v1::parameters::LocalTransportParameters<$crate::Part>,
                datagram_resumed_parameters_policy: ::sakuya_connection::v1::parameters::PartResumedParametersPolicy<
                    $crate::Part, $crate::DatagramResumedParametersPolicyOf<$choices>
                >,
                datagram_queues_config: $crate::DatagramQueuesConfig<$crate::DatagramQueuesConfigOf<$choices>>,
                datagram_queues_remains: $crate::DatagramQueuesRemainsOf<$choices>,
            ]
        }
    };
}

/// Named fields of the DATAGRAM part's child shares.
#[doc(hidden)]
#[macro_export]
macro_rules! __datagram_connection_node_view {
    ([$($callback:tt)+] ($($state:tt)*) (established, $choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                datagram_queues: $crate::driver::DriverDatagramQueues<$crate::DatagramQueuesOf<$choices, $parts>>,
            ]
        }
    };
    ([$($callback:tt)+] ($($state:tt)*) (empty)) => {
        $($callback)+! { $($state)* => [] }
    };
}

/// Register the peer DATAGRAM parameter reaction in the composition's part order.
#[doc(hidden)]
#[macro_export]
macro_rules! __datagram_queue_operations {
    (reactions [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::driver::UpdateDatagramPeer<$choices, $parts, ::nitori_driver::call::PartsOf<$q>>]
                    with [ReadDatagramPeerFields]
            ]
        }
    };
}

/// Pair DATAGRAM receive and lifecycle needs with the migrating tree.
#[doc(hidden)]
#[macro_export]
macro_rules! __datagram_bind_inputs {
    ($q:ty, $choices:ty, $parts:ty;
        $contributions:tt;
        $($plan:ident on $kind:ident: [$($needs:tt)+];)*
    ) => {
        $(struct $plan;)*
        #[allow(dead_code, unused_imports, reason = "each loan takes its own subset of DATAGRAM fields")]
        const _: () = {
            use ::nitori_driver::{
                capability::PartNeeds,
                need::{Mut, Ref, SequentialNeeds, Under},
                nitori_hetero::List,
            };
            use ::sakuya_connection::{
                clock::{ConnectionChoices, LinkIdOf},
                dispatch::FrameReceivers,
                feedback::FrameFeedback,
                part::DriverPart,
                share::PathKey,
                v1::{
                    self, application_handles::connection::ConnectionHandleStateOf,
                    close::CloseReasonRecord, confirmation::HandshakeConfirmation,
                    parameters::{LocalTransportParameters, PeerTransportParameters},
                    send_planning::{PublisherOf, SendStrategyPublisher},
                },
            };
            use $crate::{
                DatagramQueuesOf, DatagramQueuesRemainsOf, Part,
                driver::{DatagramFrameFeedback, DriverDatagramQueues, ReceiveDatagram,
                    __nitori_Contribute_DatagramFrameFeedback, __nitori_Contribute_ReceiveDatagram},
            };
            use ::sakuya_wire_v1::transport_parameters::TransportParameterSlots;
            type Q = $q;
            type Choices = $choices;
            type Protocol = $parts;
            type Root = ::sakuya_connection::kind::Connection<Choices, Protocol>;
            type Established = ::sakuya_connection::kind::Established<Choices, Protocol>;
            type Entry = ::sakuya_connection::kind::LinkEntry<Choices, Protocol>;
            type Path = ::sakuya_connection::kind::LogicalPath<Choices, Protocol>;
            type DatagramOwner = DriverPart<Part, Choices, Protocol>;
            type V1Owner = DriverPart<v1::Part, Choices, Protocol>;

            $(
                $crate::__datagram_bind_inputs!(@pair [$plan] [$kind] [$($needs)+] $contributions);
            )*
        };
    };
    (@pair [$plan:ident] [$kind:ident] [$($needs:tt)+] [$($contributions:tt)*]) => {
        ::nitori_driver::__migration_lend! {
            tree {
                [$plan] on [$kind] needs [$($needs)+];
                layout {
                    impl for Q: Root, <Choices as ConnectionChoices>::Clock,
                        ::sakuya_connection::kind::ConnectionPriority $($contributions)*;
                    parts [V1Owner, DatagramOwner];
                    views {
                        RootView for Root;
                        EstablishedView for Established under Root;
                        EntryView for Entry under Root key LinkIdOf<Choices>;
                        PathView for Path under Root key PathKey<Protocol>;
                    }
                }
                fields [V1Owner: [Root: [
                    handshake_confirmation: HandshakeConfirmation,
                    peer_transport_parameters: PeerTransportParameters<TransportParameterSlots<Protocol>>,
                    close_reason: CloseReasonRecord<v1::CloseCauseOf<Choices, Protocol>>,
                    send_strategy_publisher: SendStrategyPublisher<PublisherOf<Choices, Protocol>>,
                    handle_state: ConnectionHandleStateOf<Choices, Protocol>,
                ]], DatagramOwner: [
                    Root: [
                        datagram_local_transport_parameters: LocalTransportParameters<Part>,
                        datagram_queues_remains: DatagramQueuesRemainsOf<Choices>,
                    ],
                    Established: [datagram_queues: DriverDatagramQueues<DatagramQueuesOf<Choices, Protocol>>],
                ]];
            }
        }
    };
}

/// Lend the DATAGRAM contribution after dispatch selects its frame.
#[doc(hidden)]
#[macro_export]
macro_rules! __datagram_bind_receive_branch {
    ($q:ty, $choices:ty, $parts:ty, $error_position:ty; $branch:ident, $loan:ident) => {
        $crate::__datagram_bind_inputs! { $q, $choices, $parts;
            [, List![PartContribution<DatagramOwner, FrameReceivers, ReceiveDatagram<Choices, Protocol, $error_position>>]];
            DatagramReceiveInputs on Path: [SequentialNeeds<List![PartNeeds<FrameReceivers, Q, DatagramOwner>]>];
        }

        #[doc(hidden)]
        pub struct $branch;
        impl ::nitori_driver::capability::BranchOwner for $branch {
            type Part = $crate::Part;
        }

        impl ::nitori_driver::capability::DispatchBranch<
            $loan<'_>, ::sakuya_wire_datagram::DatagramFrame<::bytes::Bytes>,
            (&::sakuya_connection::dispatch::DispatchFacts<
                ::sakuya_connection::clock::InstantOf<$choices>,
                ::sakuya_connection::share::LinkPathIdentifierOf<$choices, $parts>,
            >, bool),
            Result<(), ::sakuya_connection::error::ConnectionErrorOf<$parts>>,
        > for $branch {
            fn run(
                loan: &mut $loan<'_>,
                frame: ::sakuya_wire_datagram::DatagramFrame<::bytes::Bytes>,
                arg: (&::sakuya_connection::dispatch::DispatchFacts<
                    ::sakuya_connection::clock::InstantOf<$choices>,
                    ::sakuya_connection::share::LinkPathIdentifierOf<$choices, $parts>,
                >, bool),
            ) -> Result<(), ::sakuya_connection::error::ConnectionErrorOf<$parts>> {
                use ::nitori_driver::{
                    call::BindLoan,
                    capability::{ContributionOf, DispatchRun, PartNeeds},
                    driver::expect_live_plan,
                    need::{Pos, SequentialNeeds},
                    nitori_hetero::List,
                };
                use ::sakuya_connection::{dispatch::FrameReceivers, kind::LogicalPath, part::DriverPart};
                type Path = LogicalPath<$choices, $parts>;
                type Owner = DriverPart<$crate::Part, $choices, $parts>;
                type Receiver = ContributionOf<Owner, FrameReceivers, $q>;
                type Needs = SequentialNeeds<List![PartNeeds<FrameReceivers, $q, Owner>]>;
                type Position = <DatagramReceiveInputs as BindLoan<$q, Path, Needs>>::Position;
                let result = <DatagramReceiveInputs as BindLoan<$q, Path, Needs>>::bind(
                    loan.root.reborrow(), &loan.path, loan.context,
                    |sequence| sequence.next(|fields| {
                        Receiver::dispatch_run::<<<Position as Pos>::Inner as Pos>::Head>(fields, frame, arg)
                    }).0,
                );
                expect_live_plan::<Path, DatagramReceiveInputs, _>(result, "DATAGRAM frame")
            }
        }
    };
}

/// Lend the DATAGRAM contribution after dispatch selects its summary.
#[doc(hidden)]
#[macro_export]
macro_rules! __datagram_bind_feedback_branch {
    ($q:ty, $choices:ty, $parts:ty; $branch:ident, $loan:ident) => {
        $crate::__datagram_bind_inputs! { $q, $choices, $parts;
            [, List![PartContribution<DatagramOwner, FrameFeedback, DatagramFrameFeedback<Choices, Protocol>>]];
            DatagramFeedbackInputs on Path: [SequentialNeeds<List![PartNeeds<FrameFeedback, Q, DatagramOwner>]>];
        }

        #[doc(hidden)]
        pub struct $branch;
        impl ::nitori_driver::capability::BranchOwner for $branch {
            type Part = $crate::Part;
        }

        impl<Arg> ::nitori_driver::capability::DispatchBranch<
            $loan<'_>,
            ::sakuya_connection::feedback::SummaryFeedback<'_, ::sakuya_wire::parts::Sum1<$crate::send::DatagramSummary>>,
            Arg, (),
        > for $branch {
            fn run(
                loan: &mut $loan<'_>,
                feedback: ::sakuya_connection::feedback::SummaryFeedback<'_, ::sakuya_wire::parts::Sum1<$crate::send::DatagramSummary>>,
                arg: Arg,
            ) {
                use ::nitori_driver::{
                    call::BindLoan,
                    capability::{ContributionOf, DispatchRun, PartNeeds},
                    driver::expect_live_plan,
                    need::{Pos, SequentialNeeds},
                    nitori_hetero::List,
                };
                use ::sakuya_connection::{feedback::FrameFeedback, kind::LogicalPath, part::DriverPart};
                type Path = LogicalPath<$choices, $parts>;
                type Owner = DriverPart<$crate::Part, $choices, $parts>;
                type Source = ContributionOf<Owner, FrameFeedback, $q>;
                type Needs = SequentialNeeds<List![PartNeeds<FrameFeedback, $q, Owner>]>;
                type Position = <DatagramFeedbackInputs as BindLoan<$q, Path, Needs>>::Position;
                let returned = <DatagramFeedbackInputs as BindLoan<$q, Path, Needs>>::bind(
                    loan.root.reborrow(), &loan.path, loan.context,
                    |sequence| sequence.next(|fields| {
                        Source::dispatch_run::<<<Position as Pos>::Inner as Pos>::Head>(fields, feedback, arg)
                    }).0,
                );
                expect_live_plan::<Path, DatagramFeedbackInputs, _>(returned, "DATAGRAM feedback");
            }
        }
    };
}

/// Bind the established queues and their follow-up to a composition.
#[doc(hidden)]
#[macro_export]
macro_rules! __datagram_bind_queue_operations {
    ($q:ty, $choices:ty, $parts:ty, $send_intents:ty) => {
        $crate::__datagram_bind_inputs! { $q, $choices, $parts;
            [];
            ReadDatagramPeerFields on Root: [List![
                Ref<PeerTransportParameters<TransportParameterSlots<Protocol>>>,
                Under<HandshakeConfirmation, Mut<DriverDatagramQueues<DatagramQueuesOf<Choices, Protocol>>>>,
            ]];
            DatagramEndInputs on Established: [List![
                Mut<DriverDatagramQueues<DatagramQueuesOf<Choices, Protocol>>>,
                Ref<CloseReasonRecord<v1::CloseCauseOf<Choices, Protocol>>>,
                Mut<SendStrategyPublisher<PublisherOf<Choices, Protocol>>>,
            ]];
            KeepDatagramRemains on Established: [List![
                Mut<DriverDatagramQueues<DatagramQueuesOf<Choices, Protocol>>>,
                Ref<ConnectionHandleStateOf<Choices, Protocol>>,
                Mut<DatagramQueuesRemainsOf<Choices>>,
            ]];
        }

        /// Binding for the established DATAGRAM queues.
        pub struct DatagramQueuesComponent;

        impl ::nitori_driver::call::BindComponent<
            $q, ::sakuya_connection::kind::Established<$choices, $parts>,
            ::sakuya_connection::part::DriverPart<$crate::Part, $choices, $parts>,
            $crate::driver::DriverDatagramQueues<$crate::DatagramQueuesOf<$choices, $parts>>,
        > for DatagramQueuesComponent
        {
            fn bind<R>(
                mut root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    ::sakuya_connection::kind::Established<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(::nitori_driver::component::ComponentView<
                    'a, $crate::driver::DriverDatagramQueues<$crate::DatagramQueuesOf<$choices, $parts>>,
                    $crate::driver::DatagramEndNeeds<$choices, $parts>, ::nitori_driver::need::EmptyPos,
                >) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{
                    call::BindLoan,
                    component::ComponentView,
                    driver::ScopedOperation,
                    nitori_hetero::list_pat,
                    structure::KeyAddress,
                };
                type Root = ::sakuya_connection::kind::Connection<$choices, $parts>;
                type Established = ::sakuya_connection::kind::Established<$choices, $parts>;
                let mut ended = None;
                let result = <DatagramEndInputs as BindLoan<$q, Established, _>>::bind(
                    root.reborrow(), at, context, |list_pat![state, record, publish]| {
                        f(ComponentView {
                            state,
                            needs: $crate::driver::DatagramEndFields {
                                record, publish, ended: &mut ended,
                            },
                        })
                    },
                )?;
                if let Some(changed) = ended {
                    if changed {
                        // The connection root stays live throughout the queue's end callback.
                        <$send_intents as ScopedOperation<$q, Root>>::lend(
                            root.reborrow(), &KeyAddress::here(), context, |mut firing| firing.fire(()),
                        ).flatten().expect("the connection root must lend DATAGRAM's send-intent reaction plan");
                    }
                    // Reactions may enqueue requests, which the driver handles after
                    // the end callback. The same established node remains available here.
                    <KeepDatagramRemains as BindLoan<$q, Established, _>>::bind(
                        root, at, context, |list_pat![queues, handle, remains]| {
                            $crate::driver::keep_datagram_remains::<$choices, $parts>(queues, handle, remains);
                        },
                    ).expect("the established node must lend its DATAGRAM remains fields");
                }
                Some(result)
            }
        }
    };
}

impl RememberedParameterLimits for Part {
    fn limits_kept(remembered: &PartSlots<Self>, configured: &PartSlots<Self>) -> bool {
        super::datagram_limit_kept(remembered, configured)
    }
}

mod number {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct DatagramQueuesConfig;
    #[derive(Numbered)]
    pub struct DatagramQueuesRemains;
}

impl<C> Numbered for DatagramQueuesConfig<C> {
    type Number = <number::DatagramQueuesConfig as Numbered>::Number;
}

impl<X> Numbered for DatagramQueuesRemains<X> {
    type Number = <number::DatagramQueuesRemains as Numbered>::Number;
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for DatagramQueuesConfig<DatagramQueuesConfigOf<T>>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &<Part as ConnectionPart<T, P, L>>::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self(own.queues.clone())
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for DatagramQueuesConfig<DatagramQueuesConfigOf<T>>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
{
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for DatagramQueuesRemainsOf<T>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &<Part as ConnectionPart<T, P, L>>::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::default()
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for DatagramQueuesRemainsOf<T>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
{
}
