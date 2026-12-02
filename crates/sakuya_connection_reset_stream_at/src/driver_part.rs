//! Reliable stream reset's shares in the connection's driver.

use core::marker::PhantomData;

use nitori_driver::nitori_hetero::{List, list::List0};
use nitori_driver::{
    capability::{Contribute, Contribution, DispatchBranch, EachRun},
    driver::ShortContribution,
    need::{Pos, View},
    structure::Share,
};
use sakuya_connection::{
    dispatch::FrameReceivers,
    kind,
    part::{ConnectionPart, DriverComposition, FirstParameterPosition},
    share::LogicalPathKeys,
    start::PartStart,
    v1::{
        Choices,
        parameters::{
            LocalParameterResumers, LocalParameterWriters, LocalTransportParameters,
            LocalTransportParametersArgs, PartResumedParametersPolicy, PartSlots,
            RememberedParameterLimits, ResumePartParameters, WritePartParameters,
        },
        streams::native_set::peer_reset_support::{
            PeerResetReaderLoan, PeerResetSupportReaders, ReadingPeerResetSupport,
        },
    },
};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

mod receiving;

pub use receiving::{
    ReceiveResetStreamAt, ResetStreamAtFields, ResetStreamAtInputs, ResetStreamAtPlan,
};

impl<T, P> PartStart<T, P> for Part {}

impl<R: Clone + 'static> LocalTransportParametersArgs<Part> for ResetStreamAtConnectionArgs<R> {
    type ResumedParametersPolicy = R;

    fn configured(&self) -> PartSlots<Part> {
        self.transport_parameters
    }

    fn resumed_parameters_policy(&self) -> R {
        self.resumed_parameters_policy.clone()
    }
}

use super::{
    Part, PeerResetStreamAtSupport, ResetStreamAt, ResetStreamAtChoices,
    ResetStreamAtConnectionArgs, ResetStreamAtResumedParametersPolicyOf,
};

impl<T, P, L> ConnectionPart<T, P, L> for Part
where
    T: Choices<Host: ResetStreamAtChoices>,
    P: LogicalPathKeys + ParametersOf<TransportParameterSpace> + 'static,
    L: DriverComposition,
{
    type Args = ResetStreamAtConnectionArgs<ResetStreamAtResumedParametersPolicyOf<T>>;
    type Contributions = List![
        Contribution<FrameReceivers, ReceiveResetStreamAt<T, P, L::Composition>>,
        Contribution<LocalParameterWriters, WritePartParameters<Part>>,
        Contribution<LocalParameterResumers, ResumePartParameters<Part, ResetStreamAtResumedParametersPolicyOf<T>>>,
        Contribution<
            PeerResetSupportReaders<TransportParameterSlots<P>, Option<PeerResetStreamAtSupport>>,
            ReadPeerResetStreamAt<P>,
        >,
    ];
    type Shares = List![
        Share<
            kind::Connection<T, P>,
            List![
                LocalTransportParameters<Part>,
                PartResumedParametersPolicy<Part, ResetStreamAtResumedParametersPolicyOf<T>>,
            ],
        >
    ];
}

/// Reliable stream reset's reader of the peer's parameters: the peer allows
/// RESET_STREAM_AT when they hold `reset_stream_at`, as
/// [`PeerResetSupportFrom`](sakuya_stream_sets::resets::PeerResetSupportFrom)
/// reads it for the other driver. `P` is the protocol's list of parts, which
/// places this part's slot among the parameters.
pub struct ReadPeerResetStreamAt<P>(PhantomData<fn() -> P>);

impl<P, S> Contribute<PeerResetSupportReaders<S, Option<PeerResetStreamAtSupport>>>
    for ReadPeerResetStreamAt<P>
where
    P: FirstParameterPosition<Part>,
    S: Lookup<Option<ResetStreamAt>, P::Index>,
{
    type Needs = List0;
}

impl<P, S>
    EachRun<
        PeerResetSupportReaders<S, Option<PeerResetStreamAtSupport>>,
        ReadingPeerResetSupport<'_, S, Option<PeerResetStreamAtSupport>>,
    > for ReadPeerResetStreamAt<P>
where
    P: FirstParameterPosition<Part>,
    S: Lookup<Option<ResetStreamAt>, P::Index>,
{
    fn each_run<I: Pos>(
        _: View<'_, Self::Needs, I>,
        reading: &mut ReadingPeerResetSupport<'_, S, Option<PeerResetStreamAtSupport>>,
    ) {
        reading.read(|slots, support| {
            *support = Lookup::<Option<ResetStreamAt>, P::Index>::get(slots)
                .map(PeerResetStreamAtSupport::from_peer_parameter);
        });
    }
}

impl<P, S>
    DispatchBranch<
        PeerResetReaderLoan,
        (),
        &mut ReadingPeerResetSupport<'_, S, Option<PeerResetStreamAtSupport>>,
        (),
    > for ReadPeerResetStreamAt<P>
where
    P: FirstParameterPosition<Part>,
    S: Lookup<Option<ResetStreamAt>, P::Index>,
{
    fn run(
        _: &mut PeerResetReaderLoan,
        _: (),
        reading: &mut ReadingPeerResetSupport<'_, S, Option<PeerResetStreamAtSupport>>,
    ) {
        ShortContribution::<PeerResetSupportReaders<S, Option<PeerResetStreamAtSupport>>, Self>::HANDLE
            .each(List0, reading);
    }
}

/// Named fields of the RESET_STREAM_AT part's connection share.
#[doc(hidden)]
#[macro_export]
macro_rules! __reset_stream_at_connection_root_view {
    ([$($callback:tt)+] ($($state:tt)*) ($choices:ty)) => {
        $($callback)+! {
            $($state)* => [
                reset_stream_at_local_transport_parameters: ::sakuya_connection::v1::parameters::LocalTransportParameters<$crate::Part>,
                reset_stream_at_resumed_parameters_policy: ::sakuya_connection::v1::parameters::PartResumedParametersPolicy<
                    $crate::Part, $crate::ResetStreamAtResumedParametersPolicyOf<$choices>
                >,
            ]
        }
    };
}

/// Named fields of the RESET_STREAM_AT part's child shares.
#[doc(hidden)]
#[macro_export]
macro_rules! __reset_stream_at_connection_node_view {
    ([$($callback:tt)+] ($($state:tt)*) (empty)) => {
        $($callback)+! { $($state)* => [] }
    };
}

impl RememberedParameterLimits for Part {
    fn limits_kept(remembered: &PartSlots<Self>, configured: &PartSlots<Self>) -> bool {
        super::reset_stream_at_kept(remembered, configured)
    }
}
