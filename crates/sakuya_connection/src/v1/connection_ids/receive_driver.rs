//! Dispatch peer connection ID changes and refresh the strategy deadlines.

use frunk_core::{HList, hlist_pat};
use nitori_driver::need::{Cap, Members, Mut, Plus, PlusView, Pos, Ref, Under};
use sakuya_recovery_v1::rtt::RttEstimator;
#[cfg(feature = "test-util")]
use sakuya_wire_v1::connection_id::ConnectionId;

use crate::{
    clock::{InstantOf, LinkIdOf},
    dispatch::DispatchFacts,
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices,
        component_events::{DestinationConnectionIdsChanged, LocalConnectionIdsChanged},
        confirmation::HandshakeConfirmation,
        idle::IdleTimeout,
        keys::timer::longest_pto,
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
        state_choices::StateMakerChoices,
    },
};

use super::{
    ConnectionIdsOf, DestinationConnectionIdStrategy, LocalConnectionIdIssuer,
    LocalConnectionIdRegistrationOf, LocalConnectionIdStrategy, NewConnectionId,
    NewConnectionIdViolationError, ResetTokenRegistrarOf, RetiredByPeerViolationError,
    timer::ConnectionIdDeadlinesChanged,
};

type Ids<T> = Mut<ConnectionIdsOf<T>>;
type NewId<T> = HList![
    Ids<T>,
    Cap<ConnectionIdDeadlinesChanged>,
    Cap<DestinationConnectionIdsChanged>
];

/// The destination ID strategy whose peer issued a new connection ID.
pub type ReceiveNewId<T> = Plus<NewId<T>>;

/// Add the peer's connection ID and publish any changed destination queries.
pub fn receive_new_id<T: Choices, I: Pos>(
    mut needs: PlusView<'_, NewId<T>, I>,
    issued: NewConnectionId,
) -> Result<(), NewConnectionIdViolationError> {
    let changed = DestinationConnectionIdStrategy::<
        LinkIdOf<T>,
        InstantOf<T>,
        ResetTokenRegistrarOf<T>,
    >::on_new_connection_id(needs.take::<Ids<T>, _>().destination_mut(), issued)?;
    needs
        .take::<Cap<ConnectionIdDeadlinesChanged>, _>()
        .fire(());
    if changed {
        needs
            .take::<Cap<DestinationConnectionIdsChanged>, _>()
            .fire(());
    }
    Ok(())
}

type Issuer<T> = Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>;
type LocalIds<T> = HList![Ids<T>, Issuer<T>];
#[cfg(feature = "test-util")]
type PeerUse<T> = HList![
    LocalIds<T>,
    Cap<ConnectionIdDeadlinesChanged>,
    Cap<LocalConnectionIdsChanged>
];

#[cfg(feature = "test-util")]
pub(in crate::v1) type RecordUsedId<T> = Plus<PeerUse<T>>;

#[cfg(feature = "test-util")]
pub(in crate::v1) fn record_used_id<T: Choices, I: Pos>(
    mut needs: PlusView<'_, PeerUse<T>, I>,
    id: &ConnectionId,
    over: &LinkIdOf<T>,
) {
    let hlist_pat![ids, issuer] = needs.take::<LocalIds<T>, _>();
    let changed = LocalConnectionIdStrategy::<
        LinkIdOf<T>,
        InstantOf<T>,
        LocalConnectionIdRegistrationOf<T>,
    >::on_used_by_peer(ids.local_strategy_mut(), issuer.issuer_mut(), id, over);
    needs
        .take::<Cap<ConnectionIdDeadlinesChanged>, _>()
        .fire(());
    if changed {
        needs.take::<Cap<LocalConnectionIdsChanged>, _>().fire(());
    }
}

type Timing<T, P> = HList![
    Ref<RecoveryThresholds>, Ref<RecoveryPeerLimits>, Ref<IdleTimeout<InstantOf<T>>>,
    Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
];
type RetireId<T, P> = HList![Timing<T, P>, LocalIds<T>, Cap<ConnectionIdDeadlinesChanged>, Cap<LocalConnectionIdsChanged>];

/// The local ID strategy and the timing used to apply a peer retirement.
pub type ReceiveRetireId<T, P> = Plus<RetireId<T, P>>;

/// Retire a local ID using the longest current PTO of the connection.
pub fn receive_retire_id<T, P, I: Pos>(
    mut needs: PlusView<'_, RetireId<T, P>, I>,
    sequence: u64,
    packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
) -> Result<(), RetiredByPeerViolationError>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    let pto = {
        let hlist_pat![thresholds, peer, idle, rtts] = needs.take::<Timing<T, P>, _>();
        longest_pto(
            rtts.iter().map(|(_, rtt)| rtt.0.estimate()),
            thresholds.0.granularity(),
            peer.max_ack_delay,
            idle.probe_timeout(),
        )
    };
    let hlist_pat![ids, issuer] = needs.take::<LocalIds<T>, _>();
    let changed = LocalConnectionIdStrategy::<
        LinkIdOf<T>,
        InstantOf<T>,
        LocalConnectionIdRegistrationOf<T>,
    >::on_retired_by_peer(
        ids.local_strategy_mut(),
        issuer.issuer_mut(),
        sequence,
        packet.destination(),
        packet.at(),
        pto,
    )?;
    needs
        .take::<Cap<ConnectionIdDeadlinesChanged>, _>()
        .fire(());
    if changed {
        needs.take::<Cap<LocalConnectionIdsChanged>, _>().fire(());
    }
    Ok(())
}
