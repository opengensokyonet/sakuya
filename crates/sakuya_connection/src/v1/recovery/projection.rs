//! Composition-selected loans for recovery operations.

use core::marker::PhantomData;
use nitori_driver::{
    call::Composition,
    driver::{ScopedNeed, ScopedOperation},
    need::{Need, Pos},
    structure::NodeKind,
};

/// The projection used by one recovery operation on its selected node.
pub trait RecoveryProjection<K: NodeKind, O>: Composition {
    type Plan: ScopedOperation<Self, K> + 'static;
}

pub type RecoveryNeeds<Q, K, O> = ScopedNeed<Q, K, <Q as RecoveryProjection<K, O>>::Plan>;
pub type RecoveryView<'a, Q, K, O> =
    <<Q as RecoveryProjection<K, O>>::Plan as ScopedOperation<Q, K>>::View<'a>;

/// Fields a component may reborrow while its own state is held.
pub trait ComponentProjection<C>: 'static {
    type Loan<'a>;
}

pub struct ComponentInputs<R, C>(PhantomData<fn() -> (R, C)>);

impl<R: ComponentProjection<C>, C: 'static> Need for ComponentInputs<R, C> {
    type View<'a, I: Pos> = R::Loan<'a>;
}

pub use super::{
    congestion_driver::{CongestionNeeds, CongestionPeer, SelectedCongestion},
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
    feedback_driver::{
        __nitori_Capability_ReturnLostFramesInPlace, __nitori_Reaction_FillProbeDatagrams,
        __nitori_Reaction_ReturnEndingLinkPackets, __nitori_Reaction_ReturnTimedPacketLosses,
        EndingLinkPhases, EndingRecords, FillProbeDatagrams, PacketLossLoans, PacketLossReport,
        PrepareProbeDatagrams, ProbeDatagramPhases, ReturnEndingLink, ReturnEndingLinkPackets,
        ReturnLostFramesInPlace, ReturnTimedLosses, ReturnTimedPacketLosses, TimedLossPhases,
    },
    pacing_driver::{
        __nitori_Reaction_RefreshCongestionTimer, CongestionDeadlineChanged, CongestionTimer,
        RefreshCongestionTimer, Update,
    },
    pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu, StartPmtuTimer},
    retirement_driver::{
        __nitori_Reaction_RemoveRejectedRecoveryPackets,
        __nitori_Reaction_RemoveRetiredRecoverySpace, RemoveRejectedEarlyData,
        RemoveRejectedRecoveryPackets, RemoveRetiredRecoverySpace, RetireRecoverySpace,
    },
    timeout_driver::{
        __nitori_Reaction_HandleLossExpiry, __nitori_Reaction_HandleProbeExpiry,
        __nitori_Reaction_RefreshTimersFromPeer, Apply, HandleLossExpiry, HandleProbeExpiry,
        LossExpiry, LossTimeExpired, ProbeExpiry, ProbePlan, ProbeRequested,
        RecoverAfterLossExpiry, RecoverAfterProbeExpiry, RecoveryPeerLimits, RefreshTimersFromPeer,
        TimedLosses, TimedPacketsLost, TimeoutPhases,
    },
};
pub use crate::v1::pto::driver::{
    __nitori_Reaction_RefreshProbeTimeout, DeadlineReads, ProbeTimeoutExpired,
    ProbeTimeoutInputsChanged, ProbeTimerWakePlan, ProbeWakePhases,
    RefreshNeeds as ProbeRefreshNeeds, RefreshProbeTimeout, StartProbeTimeout,
    TimerNeeds as ProbeTimerNeeds,
};

pub type FeedbackJournals<T, P> = crate::v1::spaces::send_journals_driver::PathSendJournalsOf<T, P>;
pub use crate::v1::loss_detection::{
    driver::RecoveryLossDetection,
    timer::{LossTimerWakePlan, LossWakeFields, LossWakePhases},
};
pub type EcnOwners<'a, T, P> = Vec<(
    &'a RecoveryLossDetection<T, P>,
    &'a mut crate::v1::ecn::LinkPathEcnState<crate::clock::InstantOf<T>>,
)>;
