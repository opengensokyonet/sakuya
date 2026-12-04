//! Reliable stream reset's shares in the connection's driver.

use core::marker::PhantomData;

use nitori_driver::nitori_hetero::{List, list::List0};
use nitori_driver::{
    call::Composition,
    capability::{Contribute, Contribution, DispatchBranch, EachRun},
    component::Part as DriverPart,
    driver::Driver,
    id::Numbered,
    need::{EmptyPos, Pos, View},
};
use sakuya_connection::{
    connection_driver::{PartKeeps, RetainPart},
    dispatch::FrameReceivers,
    kind,
    part::FirstParameterPosition,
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

pub use receiving::{__nitori_Contribute_ReceiveResetStreamAt, ReceiveResetStreamAt};

impl<T, P> PartStart<T, P> for Part {}

/// The extension keeps nothing outside the connection's tree.
impl<T, P> PartKeeps<T, P> for Part {
    type Kept = ();
}

impl<T, P, Q: Composition> RetainPart<T, P, Q> for Part {
    fn retain(_: &mut Driver<Q>) {}
}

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

/// The reliable reset part in a driver composition.
#[doc(hidden)]
pub struct ResetStreamAtDriverPart<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Numbered for ResetStreamAtDriverPart<T, P> {
    type Number = <Part as Numbered>::Number;
}

nitori_driver::part! {
    pub impl<T, P, L> DriverPart<L> for ResetStreamAtDriverPart<T, P>
    where
        T: Choices<Host: ResetStreamAtChoices>,
        P: LogicalPathKeys + ParametersOf<TransportParameterSpace> + 'static,
    {
        type Args = ResetStreamAtConnectionArgs<ResetStreamAtResumedParametersPolicyOf<T>>;
        type Contributions = List![
            Contribution<FrameReceivers, ReceiveResetStreamAt<T, P>>,
            Contribution<
                LocalParameterWriters,
                WritePartParameters<sakuya_connection_reset_stream_at::Part>,
            >,
            Contribution<
                LocalParameterResumers,
                ResumePartParameters<
                    sakuya_connection_reset_stream_at::Part,
                    ResetStreamAtResumedParametersPolicyOf<T>,
                >,
            >,
            Contribution<
                PeerResetSupportReaders<
                    TransportParameterSlots<P>,
                    Option<PeerResetStreamAtSupport>,
                >,
                ReadPeerResetStreamAt<P>,
            >,
        ];
        constructors [
            kind::Connection<T, P>: [
                One<LocalTransportParameters<sakuya_connection_reset_stream_at::Part>>,
                One<PartResumedParametersPolicy<
                    sakuya_connection_reset_stream_at::Part,
                    ResetStreamAtResumedParametersPolicyOf<T>
                >>,
            ],
        ];
    }
}

/// Reliable stream reset's reader of the peer's parameters: the peer allows
/// RESET_STREAM_AT when they hold `reset_stream_at`, as
/// [`PeerResetSupportFrom`](sakuya_stream_sets::resets::PeerResetSupportFrom)
/// reads it for the other driver. `P` is the protocol's list of parts, which
/// places this part's slot among the parameters.
pub struct ReadPeerResetStreamAt<P>(PhantomData<fn() -> P>);

#[nitori_driver::export_needs(export)]
impl<P, S> Contribute<PeerResetSupportReaders<S, Option<PeerResetStreamAtSupport>>>
    for ReadPeerResetStreamAt<P>
where
    P: FirstParameterPosition<Part>,
    S: Lookup<Option<ResetStreamAt>, P::Index>,
{
    type Needs = List![];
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
        Self::each_run::<EmptyPos>(List0, reading);
    }
}

impl RememberedParameterLimits for Part {
    fn limits_kept(remembered: &PartSlots<Self>, configured: &PartSlots<Self>) -> bool {
        super::reset_stream_at_kept(remembered, configured)
    }
}

/// What `sakuya_connection::composition!` writes for the reliable stream
/// reset extension: its driver part, which writes no frames from a queue
/// and keeps no summaries. The hidden macro of [`Part`].
#[doc(hidden)]
#[macro_export]
macro_rules! __reset_stream_at_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::{ResetStreamAtResumedParametersPolicyOf, driver_declarations::*};
        } [ResetStreamAtDriverPart<Choices, Protocol>] [empty] []] }
    };
}
