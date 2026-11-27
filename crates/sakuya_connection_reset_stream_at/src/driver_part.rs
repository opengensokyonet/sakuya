//! Reliable stream reset's shares in the connection's driver.

use core::marker::PhantomData;

use frunk_core::{
    HList,
    hlist::{HNil, Selector},
};
use nitori_driver::{
    capability::{Contribute, Contribution, EachRun},
    need::{Pos, View},
    structure::Share,
};
use sakuya_connection::{
    dispatch::FrameReceivers,
    kind,
    part::{ConnectionPart, FirstParameterPosition},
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
            PeerResetSupportReaders, ReadingPeerResetSupport,
        },
    },
};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

mod receiving;

use receiving::ReceiveResetStreamAt;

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
{
    type Args = ResetStreamAtConnectionArgs<ResetStreamAtResumedParametersPolicyOf<T>>;
    type Contributions = HList![
        Contribution<FrameReceivers, ReceiveResetStreamAt<T, P>>,
        Contribution<LocalParameterWriters, WritePartParameters<Part>>,
        Contribution<LocalParameterResumers, ResumePartParameters<Part, ResetStreamAtResumedParametersPolicyOf<T>>>,
        Contribution<
            PeerResetSupportReaders<TransportParameterSlots<P>, Option<PeerResetStreamAtSupport>>,
            ReadPeerResetStreamAt<P>,
        >,
    ];
    type Shares = HList![
        Share<
            kind::Connection<T, P>,
            HList![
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
    S: Selector<Option<ResetStreamAt>, P::Index>,
{
    type Needs = HNil;
}

impl<P, S>
    EachRun<
        PeerResetSupportReaders<S, Option<PeerResetStreamAtSupport>>,
        ReadingPeerResetSupport<'_, S, Option<PeerResetStreamAtSupport>>,
    > for ReadPeerResetStreamAt<P>
where
    P: FirstParameterPosition<Part>,
    S: Selector<Option<ResetStreamAt>, P::Index>,
{
    fn each_run<I: Pos>(
        _: View<'_, Self::Needs, I>,
        reading: &mut ReadingPeerResetSupport<'_, S, Option<PeerResetStreamAtSupport>>,
    ) {
        reading.read(|slots, support| {
            *support = Selector::<Option<ResetStreamAt>, P::Index>::get(slots)
                .map(PeerResetStreamAtSupport::from_peer_parameter);
        });
    }
}

impl RememberedParameterLimits for Part {
    fn limits_kept(remembered: &PartSlots<Self>, configured: &PartSlots<Self>) -> bool {
        super::reset_stream_at_kept(remembered, configured)
    }
}
