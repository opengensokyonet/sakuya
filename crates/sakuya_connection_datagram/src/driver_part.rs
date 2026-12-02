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

/// Declare the projection and share reaction for peer DATAGRAM parameters.
#[doc(hidden)]
#[macro_export]
macro_rules! __datagram_queue_operations {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped [ReadDatagramPeerFields] [$crate::driver::DatagramPeerFields<'a, $choices, $parts>]
                    on [::sakuya_connection::kind::Connection<$choices, $parts>] {
                        |root, _at, _context| {
                            let root = root.into_parts();
                            let ::nitori_driver::nitori_hetero::list_pat![established, _, _] =
                                root.children.into_mut();
                            Some($crate::driver::DatagramPeerFields {
                                parameters: &root.data.peer_transport_parameters,
                                queues: established.as_mut().map(|node| &mut node.data.datagram_queues),
                            })
                        }
                    }
            ]
        }
    };
    (reactions [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::driver::UpdateDatagramPeer<$choices, $parts, ::nitori_driver::call::PartsOf<$q>>]
                    with [ReadDatagramPeerFields]
            ]
        }
    };
}

/// Lend receive and feedback inputs from the current root and its optional established layer.
#[doc(hidden)]
#[macro_export]
macro_rules! __datagram_frame_operations {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped [ReceiveDatagramFrame] [::nitori_driver::nitori_hetero::List![
                    &'a ::sakuya_connection::v1::parameters::LocalTransportParameters<$crate::Part>,
                    Option<&'a mut $crate::driver::DriverDatagramQueues<$crate::DatagramQueuesOf<$choices, $parts>>>,
                ]] on [::sakuya_connection::kind::LogicalPath<$choices, $parts>] {
                    |root, _at, _context| {
                        let root = root.into_parts();
                        let ::nitori_driver::nitori_hetero::list_pat![established, _, _] =
                            root.children.into_mut();
                        Some(::nitori_driver::nitori_hetero::list![
                            &root.data.datagram_local_transport_parameters,
                            established.as_mut().map(|node| &mut node.data.datagram_queues),
                        ])
                    }
                }
                scoped [ReturnDatagramFeedback] [::nitori_driver::need::View<'a,
                    $crate::driver::OptionalDatagramQueues<$crate::DatagramQueuesOf<$choices, $parts>>,
                    ::nitori_driver::need::EmptyPos,
                >] on [::sakuya_connection::kind::LogicalPath<$choices, $parts>] {
                    |root, _at, _context| {
                        let root = root.into_parts();
                        let ::nitori_driver::nitori_hetero::list_pat![established, _, _] =
                            root.children.into_mut();
                        Some(established.as_mut().map(|node| &mut node.data.datagram_queues))
                    }
                }
            ]
        }
    };
}

/// Bind the established queues and their follow-up to a composition.
#[doc(hidden)]
#[macro_export]
macro_rules! __datagram_bind_queue_operations {
    ($q:ty, $choices:ty, $parts:ty, $send_intents:ty) => {
        ::sakuya_connection::__v1_bind_reaction_plan!(
            $q, ::sakuya_connection::kind::Connection<$choices, $parts>, ReadDatagramPeerFields,
            $crate::driver::DatagramPeerNeeds<$choices, $parts>
        );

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
                    component::ComponentView,
                    driver::{OperationView, ScopedOperation},
                    structure::KeyAddress,
                };
                type Root = ::sakuya_connection::kind::Connection<$choices, $parts>;
                type Established = ::sakuya_connection::kind::Established<$choices, $parts>;
                let mut ended = None;
                let result = {
                    let view = <$q as OperationView<Established>>::view(root.reborrow(), at, context)?;
                    f(ComponentView {
                        state: view.datagram_queues,
                        needs: $crate::driver::DatagramEndFields {
                            record: view.parent.close_reason,
                            publish: view.parent.send_strategy_publisher,
                            ended: &mut ended,
                        },
                    })
                };
                if let Some(changed) = ended {
                    if changed {
                        // The connection root stays live throughout the queue's end callback.
                        <$send_intents as ScopedOperation<$q, Root>>::lend(
                            root.reborrow(), &KeyAddress::here(), context, |mut firing| firing.fire(()),
                        ).flatten().expect("the connection root must lend DATAGRAM's send-intent reaction plan");
                    }
                    // Reactions may enqueue requests, which the driver handles after
                    // the end callback. The same established node remains available here.
                    let view = <$q as OperationView<Established>>::view(root, at, context)
                        .expect("the established node must lend its DATAGRAM remains fields");
                    $crate::driver::keep_datagram_remains::<$choices, $parts>(
                        view.datagram_queues, view.parent.handle_state, view.parent.datagram_queues_remains,
                    );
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
