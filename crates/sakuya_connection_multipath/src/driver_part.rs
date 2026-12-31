//! The multipath part's open node's path table and handshake reactions.

use crate::{
    MultipathChoices, Part,
    abandonment::{
        AbandonPathFailingValidation, LocalAbandonRecord, PathAbandonWritten, SettleWrittenAbandon,
        WakeAbandonWriters,
        unanswered::{
            AskUnansweredAbandon, ConnectionUnansweredPathAbandonPolicy, PathAbandonAnswerState,
            SettleAnsweredAbandon, UnansweredPathAbandonPolicyOf,
        },
    },
    application::states::{
        AbandonUnvalidatedPath, ConfirmInitialPath, DropPathRecord, NotePreparedPath,
        NoteSendingStopped, NoteValidationOutcome, PathHandleStates, RefreshPathIds,
        WakePathOpeners, WakePathTasks,
    },
    dispatch::ReceiveMultipath,
    feedback::{ReturnPathControl, SettleTargetFeedback, TargetFeedbackOf, TargetFeedbackPending},
    negotiation::{ConfigurePathOffer, NegotiatePaths},
    paths::{
        PathAdmissions, budget::PathBudget, handshake_address::HandshakeAddressOf,
        preferred_address::PreferredAddressesOf,
    },
    preparation::{
        ActivatePreparedPath, ConfirmedPathPending, NoteFirstLinkPath, PathSlot, PathTableOf,
        PrepareConfirmedPaths, PrepareNextPath, QueueConfirmedPath,
    },
    sending::{
        GatherPathControl, PathControlPending, PathLimitSent, WakeCarriers, WritePathControl,
    },
};
use core::marker::PhantomData;
use nitori_driver::{
    call::Composition,
    capability::Contribution,
    component::Part as DriverPart,
    driver::Driver,
    id::Numbered,
    nitori_hetero::{List, list},
    react::{NodeEnding, NodeStarted},
};
use sakuya_connection::{
    clock::InstantOf,
    connection_driver::{PartKeeps, RetainPart, Retained},
    dispatch::FrameReceivers,
    feedback::FrameFeedback,
    frame_source::driver::FrameWriters,
    kind,
    role::ActiveLinkPathChanged,
    share::LogicalPathKeys,
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        component_events::{
            AckPendingChanged, CloseReasonWritten, DestinationConnectionIdsChanged,
            HandshakeConfirmed, LocalConnectionIdsChanged, LocalTransportParametersSent,
            PeerTransportParametersKnown,
        },
        driver_declarations::{PacketNumbers, PathEntryKey, WakeLinkPlanners},
        parameters::{
            LocalParameterResumers, LocalParameterWriters, LocalTransportParameters,
            LocalTransportParametersArgs, PartResumedParametersPolicy, PartSlots,
            RememberedParameterLimits, ResumePartParameters, UseConfiguredParameters,
            WritePartParameters,
        },
        path_validation::{AdditionalPathValidationFailed, ValidationOutcomeReached},
        send::pending_driver::DriverContents,
    },
};
use sakuya_wire_multipath::path_id::PathId;

impl<T, P> PartKeeps<T, P> for Part {
    type Remains = ();
}

impl<T, P, Q: Composition> RetainPart<T, P, Q> for Part {
    fn retain(_: &mut Driver<Q>) -> Retained<()> {
        Retained::new()
    }
}

impl LocalTransportParametersArgs<Part> for Option<PathBudget> {
    type ResumedParametersPolicy = UseConfiguredParameters;

    fn configured(&self) -> PartSlots<Part> {
        list![self.map(PathBudget::initial)]
    }

    fn resumed_parameters_policy(&self) -> UseConfiguredParameters {
        UseConfiguredParameters
    }
}

// RFC 10069 §2.1: no previous path limit can constrain this handshake.
impl RememberedParameterLimits for Part {
    fn limits_kept(_: &PartSlots<Self>, _: &PartSlots<Self>) -> bool {
        true
    }
}

/// The multipath driver part in a connection composition.
pub struct MultipathDriverPart<T, P, A>(PhantomData<PartTypes<T, P, A>>);
type PartTypes<T, P, A> = fn() -> (T, P, A);

impl<T, P, A> Numbered for MultipathDriverPart<T, P, A> {
    type Number = <Part as Numbered>::Number;
}

nitori_driver::part! {
    pub impl<T, P, A: 'static, L> DriverPart<L> for MultipathDriverPart<T, P, A>
    where
        T: Choices<Host: MultipathChoices>,
        P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions> + 'static,
    {
        type Args = Option<PathBudget>;
        type Contributions = List![
            Contribution<FrameReceivers, ReceiveMultipath<T, P, A>>,
            Contribution<DriverContents, GatherPathControl<T, P>>,
            Contribution<FrameWriters, WritePathControl<T, P>>,
            Contribution<FrameFeedback, ReturnPathControl<T, P>>,
            Contribution<LocalParameterWriters, WritePartParameters<sakuya_connection_multipath::Part>>,
            Contribution<LocalParameterResumers, ResumePartParameters<sakuya_connection_multipath::Part, UseConfiguredParameters>>,
        ];
        components [
            kind::PathEntry<T, P>: [PathSlot, PathAbandonAnswerState<InstantOf<T>>],
            kind::LocalAbandon<T, P>: [LocalAbandonRecord],
        ];
        constructors [
            kind::Connection<T, P>: [
                One<TargetFeedbackOf<T>>,
                One<ConnectionUnansweredPathAbandonPolicy<UnansweredPathAbandonPolicyOf<T>>>,
                One<PathHandleStates>,
            ],
            kind::Open<T, P>: [
                One<LocalTransportParameters<sakuya_connection_multipath::Part>>,
                One<PathTableOf<T>>,
                One<HandshakeAddressOf<T>>,
                One<PreferredAddressesOf<T>>,
            ],
            kind::Handshake<T, P>: [
                One<PartResumedParametersPolicy<sakuya_connection_multipath::Part, UseConfiguredParameters>>,
            ],
        ];
        reactions [
            kind::Handshake<T, P>: [
                NodeStarted<kind::Handshake<T, P>> => ConfigurePathOffer<T, P>,
            ],
            kind::Connection<T, P>: [
                LocalTransportParametersSent => NegotiatePaths<T, P, LocalTransportParametersSent>,
                PeerTransportParametersKnown => NegotiatePaths<T, P, PeerTransportParametersKnown>,
                PeerTransportParametersKnown => WakePathOpeners<PeerTransportParametersKnown>,
                HandshakeConfirmed => PrepareConfirmedPaths<T, P, HandshakeConfirmed>,
                HandshakeConfirmed => ConfirmInitialPath,
                ConfirmedPathPending => QueueConfirmedPath<T, P>,
                CloseReasonWritten => WakePathTasks<CloseReasonWritten>,
                PathLimitSent => PrepareConfirmedPaths<T, P, PathLimitSent>,
                PathControlPending => WakeLinkPlanners<T, P, PathControlPending, DatagramAcceptance>,
                PathAbandonWritten => SettleWrittenAbandon<T, P>,
                TargetFeedbackPending => SettleTargetFeedback<T, P>,
            ],
            kind::PathEntry<T, P>: [
                DestinationConnectionIdsChanged => WakeCarriers<T, P, PathEntryKey<P>>,
                NodeEnding<kind::PathEntry<T, P>> => DropPathRecord<T, P>,
            ],
            kind::SendSide<T, P>: [
                NodeEnding<kind::SendSide<T, P>> => NoteSendingStopped<T, P>,
            ],
            kind::LocalAbandon<T, P>: [
                NodeStarted<kind::LocalAbandon<T, P>> => WakeAbandonWriters<T, P>,
                NodeStarted<kind::LocalAbandon<T, P>> => WakePathOpeners<NodeStarted<kind::LocalAbandon<T, P>>>,
                NodeEnding<kind::LocalAbandon<T, P>> => AskUnansweredAbandon<T, P>,
            ],
            kind::Retention<T, P>: [
                NodeStarted<kind::Retention<T, P>> => SettleAnsweredAbandon<T, P>,
            ],
            kind::LogicalPath<T, P>: [
                NodeStarted<kind::LogicalPath<T, P>> => PrepareNextPath<T, P>,
                NodeStarted<kind::LogicalPath<T, P>> => NotePreparedPath<T, P>,
                LocalConnectionIdsChanged => RefreshPathIds<T, P>,
                LocalConnectionIdsChanged => WakeCarriers<T, P, PacketNumbers>,
                AckPendingChanged => WakeCarriers<T, P, PacketNumbers>,
            ],
            kind::LinkPath<T, P>: [
                NodeStarted<kind::LinkPath<T, P>> => NoteFirstLinkPath<T, P>,
                ActiveLinkPathChanged => ActivatePreparedPath<T, P>,
                ValidationOutcomeReached => NoteValidationOutcome<T, P>,
                AdditionalPathValidationFailed => AbandonPathFailingValidation<T, P>,
                NodeEnding<kind::LinkPath<T, P>> => AbandonUnvalidatedPath<T, P>,
            ],
        ];
    }
}

/// Include the multipath receiver and its connection state.
#[doc(hidden)]
#[macro_export]
macro_rules! __multipath_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::driver_declarations::*;
        } [MultipathDriverPart<Choices, Protocol, AckCapability>]
          [write List![
              Under<DatagramAcceptance, Mut<PathTableOf<Choices>>>,
              Under<DatagramAcceptance, Mut<LogicalPathAdmissions<Protocol>>>,
              At<DatagramAcceptance, List![
                  Defer<PathLimitSent>,
                  Defer<PathAbandonWritten>,
              ]>,
              Under<DatagramAcceptance, List![Mut<LocalAbandonRecord>]>,
          ]]
          [[RetainedPathControl<Choices, Protocol>]]] }
    };
}
