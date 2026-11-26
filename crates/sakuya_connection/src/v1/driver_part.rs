//! Version 1's shares in the connection's driver.

use frunk_core::{HList, hlist::HNil};
use nitori_driver::{
    component::{ArgsOf, Component, Constructors, Group, One, PartList},
    need::{Pos, View},
    react::{NodeEnding, NodeStarted, ReactsTo},
    structure::Share,
};

use sakuya_recovery_v1::factory::LendCongestion;
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    kind,
    part::{ConnectionPart, DriverPart},
    role::{
        LinkPathRole, LinkPathRoleChanged,
        driver::{LinkPathExpiry, UpdateLinkPathExpiry},
    },
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
};

use super::{
    Choices, CloseCauseOf, DriverConnectionArgs, Part,
    aead_usage::AeadUsage,
    amplification::{AntiAmplification, AntiAmplificationFactor},
    close::CloseReasonRecord,
    common_choices::ResumedParametersPolicyOf,
    confirmation::HandshakeConfirmation,
    connection_ids::{
        ConnectionIdsOf, DestinationConnectionIdConfig, DestinationConnectionIdConfigOf,
        FirstLocalConnectionId, InitialDestinationConnectionIds, LocalConnectionIdIssuer,
        PeerHandshakeConnectionId,
        driver::ConfigurePreferredAddress,
        timer::{ConnectionIdDeadlinesChanged, ConnectionIdTimer, RefreshConnectionIdTimer},
    },
    crypto::CryptoReceiver,
    ecn::LinkPathEcnState,
    first_flight::FirstFlightStart,
    idle::{
        IdleTimeout,
        driver::{IdleDeadlineChanged, RefreshIdleTimeout},
    },
    input::{InitialPathReceiver, LogicalPathInput, LogicalPathReceivingLimits},
    key_phase::KeyPhaseNumbers,
    keys::{HandshakeKeys, InitialKeys, OneRttKeys, PacketProtectionBackend},
    link::{FirstLinkStart, LinkClone, LinkFacts},
    loss_detection::driver::RecoveryLossDetection,
    parameters::{
        LocalTransportParameters, LocalTransportParametersArgs, PartResumedParametersPolicy,
        PartSlots, PeerTransportParameters,
    },
    pto::{
        ProbeTimeout,
        driver::{ProbeTimeoutInputsChanged, RecoveryThresholds, RefreshProbeTimeout},
    },
    recovery::{
        CongestionPartOf, LinkPathCongestionState, OthersOf, RecoveryFactoryOf,
        driver::{BuildRecovery, ConnectionRecoveryFactory},
        pacing_driver::{CongestionDeadlineChanged, CongestionTimer, RefreshCongestionTimer},
        pmtu_driver::StartPmtuTimer,
    },
    spaces::{
        ack_driver::{PathAckObligationsOf, StartAckTimer},
        driver::PacketNumbers,
    },
    state_choices::CryptoReceiveBufferOf,
};

impl<T, P, L> ConnectionPart<T, P, L> for Part
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + ConnectionErrorsOf + ParametersOf<TransportParameterSpace> + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Args = DriverConnectionArgs<T, P>;
    type Shares = HList![
        Share<
            kind::Connection<T, P>,
            HList![
                HandshakeConfirmation,
                AntiAmplificationFactor,
                LocalTransportParameters<Part>,
                PeerTransportParameters<TransportParameterSlots<P>>,
                PartResumedParametersPolicy<Part, ResumedParametersPolicyOf<T>>,
                InitialKeys<T::Crypto>,
                HandshakeKeys<T::Crypto>,
                OneRttKeys<T::Crypto, InstantOf<T>>,
                PacketProtectionBackend<T::Crypto>,
                AeadUsage,
                CryptoReceiver<CryptoReceiveBufferOf<T>>,
                InitialPathReceiver<T::Receiver>,
                FirstFlightStart<T>,
                LogicalPathReceivingLimits,
                FirstLinkStart,
                FirstLocalConnectionId,
                LocalConnectionIdIssuer<T::ConnectionIdIssuer>,
                DestinationConnectionIdConfig<DestinationConnectionIdConfigOf<T>>,
                InitialDestinationConnectionIds,
                PeerHandshakeConnectionId,
                ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>,
                RecoveryThresholds,
                CloseReasonRecord<CloseCauseOf<T, P>>,
                IdleTimeout<InstantOf<T>>,
            ],
            HNil,
            HList![
                ReactsTo<NodeStarted<kind::Connection<T, P>>, ConfigurePreferredAddress<T, P>>,
                ReactsTo<NodeEnding<kind::LinkPath<T, P>>, kind::ReleaseLinkEntry<T, P>>,
                ReactsTo<IdleDeadlineChanged, RefreshIdleTimeout<T>>,
            ],
        >,
        Share<kind::LinkEntry<T, P>, HList![LinkClone<T::Link>, LinkFacts, AntiAmplification]>,
        Share<
            kind::LogicalPath<T, P>,
            HList![
                LogicalPathInput<T::Link, T::Receiver>,
                ConnectionIdsOf<T>,
                KeyPhaseNumbers,
                PacketNumbers,
                PathAckObligationsOf<T>,
                ConnectionIdTimer<InstantOf<T>>,
            ],
            HNil,
            HList![
                ReactsTo<NodeStarted<kind::LogicalPath<T, P>>, StartAckTimer<T>>,
                ReactsTo<NodeStarted<kind::LogicalPath<T, P>>, RefreshConnectionIdTimer<T>>,
                ReactsTo<ConnectionIdDeadlinesChanged, RefreshConnectionIdTimer<T>>,
            ],
        >,
        Share<
            kind::LinkPath<T, P>,
            HList![
                LinkPathRole<InstantOf<T>>,
                LinkPathExpiry<InstantOf<T>, PacketNumbers>
            ],
            HNil,
            HList![
                ReactsTo<NodeStarted<kind::LinkPath<T, P>>, UpdateLinkPathExpiry<T, PacketNumbers>>,
                ReactsTo<LinkPathRoleChanged, UpdateLinkPathExpiry<T, PacketNumbers>>,
            ],
        >,
        Share<
            kind::Recovery<T, P>,
            Constructors<
                HList![
                    Group<BuildRecovery<T, P>>,
                    One<LinkPathCongestionState<InstantOf<T>>>,
                    One<LinkPathEcnState<InstantOf<T>>>,
                    One<RecoveryLossDetection<T, P>>,
                    One<ProbeTimeout<InstantOf<T>>>,
                    One<CongestionTimer<InstantOf<T>>>,
                ],
            >,
            HNil,
            HList![
                ReactsTo<NodeStarted<kind::Recovery<T, P>>, RefreshProbeTimeout<T, P>>,
                ReactsTo<NodeStarted<kind::Recovery<T, P>>, StartPmtuTimer<T, P>>,
                ReactsTo<NodeStarted<kind::Recovery<T, P>>, RefreshCongestionTimer<T, P>>,
                ReactsTo<CongestionDeadlineChanged, RefreshCongestionTimer<T, P>>,
                ReactsTo<ProbeTimeoutInputsChanged, RefreshProbeTimeout<T, P>>,
            ],
        >,
    ];
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for AntiAmplificationFactor
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        own.common.anti_amplification
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for AntiAmplificationFactor
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T: Choices, P: LogicalPathKeys> LocalTransportParametersArgs<Part>
    for DriverConnectionArgs<T, P>
{
    type ResumedParametersPolicy = ResumedParametersPolicyOf<T>;

    fn configured(&self) -> PartSlots<Part> {
        self.common.transport_parameters
    }

    fn resumed_parameters_policy(&self) -> Self::ResumedParametersPolicy {
        self.common.resumed_parameters_policy.clone()
    }
}
