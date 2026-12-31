//! The extension's shares in the connection's driver.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Contribution,
    component::Part as DriverPart,
    id::Numbered,
    nitori_hetero::List,
    react::{NodeEnding, NodeStarted},
};
use sakuya_connection::{
    dispatch::FrameReceivers,
    error::{ConnectionErrorPosition, ConnectionErrorsOf},
    feedback::FrameFeedback,
    frame_source::driver::FrameWriters,
    kind,
    part::FirstParameterPosition,
    role::ActiveLinkPathChanged,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        component_events::{
            CloseReasonWritten, PathChallengePendingChanged, PeerTransportParametersKnown,
        },
        connection_ids::PeerOf,
        driver_declarations::WakeLinkPlanners,
        parameters::{
            LocalParameterResumers, LocalParameterWriters, LocalTransportParameters,
            PartResumedParametersPolicy, ResumePartParameters, UseConfiguredParameters,
            WritePartParameters,
        },
        send::pending_driver::DriverContents,
    },
};
use sakuya_wire::parts::{Alternative, Lookup};
use sakuya_wire_address_discovery::AddressDiscovery;
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    AddressDiscoveryConnectionArgs, ConnectionError, Part, PeerSocketAddress,
    driver_state::AddressDiscoveryStateOf,
    feedback::ReturnReports,
    reactions::{
        AttachReleaseQueues, FollowActiveLinkPath, ForgetLink, ForgetLinkPath,
        LearnPeerParticipation, NoteLinkPath, RepeatWithChallenge, ReportsPending,
        WakeWatchesOnClose,
    },
    receiving::ReceiveObservedAddress,
    sending::{GatherReports, WriteReports},
};

/// Address discovery in a driver composition.
#[doc(hidden)]
pub struct AddressDiscoveryDriverPart<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Numbered for AddressDiscoveryDriverPart<T, P> {
    type Number = <Part as Numbered>::Number;
}

nitori_driver::part! {
    pub impl<T, P, L> DriverPart<L> for AddressDiscoveryDriverPart<T, P>
    where
        T: Choices<Clock: 'static>,
        PeerOf<T>: PeerSocketAddress,
        P: LogicalPathKeys
            + PartStarts<T, P>
            + ConnectionErrorsOf
            + ConnectionErrorPosition<Part>
            + FirstParameterPosition<Part>
            + ParametersOf<TransportParameterSpace>
            + 'static,
        TransportParameterSlots<P>:
            Lookup<Option<AddressDiscovery>, <P as FirstParameterPosition<Part>>::Index>
            + 'static,
        P::ConnectionErrors: Alternative<ConnectionError, <P as ConnectionErrorPosition<Part>>::Index>,
    {
        type Args = AddressDiscoveryConnectionArgs;
        type Contributions = List![
            Contribution<FrameReceivers, ReceiveObservedAddress<T, P>>,
            Contribution<DriverContents, GatherReports<T, P>>,
            Contribution<FrameWriters, WriteReports<T, P>>,
            Contribution<FrameFeedback, ReturnReports<T, P>>,
            Contribution<
                LocalParameterWriters,
                WritePartParameters<sakuya_connection_address_discovery::Part>,
            >,
            Contribution<
                LocalParameterResumers,
                ResumePartParameters<
                    sakuya_connection_address_discovery::Part,
                    UseConfiguredParameters,
                >,
            >,
        ];
        components [];
        constructors [
            kind::Connection<T, P>: [
                One<AddressDiscoveryStateOf<T, P>>,
            ],
            kind::Open<T, P>: [
                One<LocalTransportParameters<sakuya_connection_address_discovery::Part>>,
            ],
            kind::Handshake<T, P>: [
                One<PartResumedParametersPolicy<
                    sakuya_connection_address_discovery::Part,
                    UseConfiguredParameters
                >>,
            ],
        ];
        reactions [
            kind::Connection<T, P>: [
                NodeStarted<kind::Connection<T, P>> => AttachReleaseQueues<T, P>,
                PeerTransportParametersKnown => LearnPeerParticipation<T, P>,
                ReportsPending => WakeLinkPlanners<T, P, ReportsPending, DatagramAcceptance>,
                CloseReasonWritten => WakeWatchesOnClose<T, P>,
            ],
            kind::LinkEntry<T, P>: [
                NodeEnding<kind::LinkEntry<T, P>> => ForgetLink<T, P>,
            ],
            kind::LinkPath<T, P>: [
                NodeStarted<kind::LinkPath<T, P>> => NoteLinkPath<T, P>,
                ActiveLinkPathChanged => FollowActiveLinkPath<T, P>,
                PathChallengePendingChanged => RepeatWithChallenge<T, P>,
                NodeEnding<kind::LinkPath<T, P>> => ForgetLinkPath<T, P>,
            ],
        ];
    }
}

/// What `sakuya_connection::composition!` writes for address discovery: its
/// driver part, the state its frames are written from, and the feedback of
/// the packets kept. The hidden macro of [`Part`].
#[doc(hidden)]
#[macro_export]
macro_rules! __address_discovery_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::driver_declarations::*;
        } [AddressDiscoveryDriverPart<Choices, Protocol>]
          [write List![
              Mut<AddressDiscoveryStateOf<Choices, Protocol>>,
          ]]
          [[RetainedReports<Choices, Protocol>]]] }
    };
}
