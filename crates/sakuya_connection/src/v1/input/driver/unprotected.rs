//! Handle the unprotected packets that can affect a client attempt.

use core::{ops::ControlFlow, time::Duration};

#[cfg(feature = "test-util")]
use nitori_driver::need::{Mut, OwnKey, Pos};
use nitori_driver::{
    id::Numbered,
    need::{Ref, View},
    react::ReactionPoint,
};
#[cfg(feature = "test-util")]
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    send_journals::{SendJournals, SentPacketRecord},
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::{protected_packet::Packet, role::Role};

use crate::{
    clock::{InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, Side,
        common_choices::{CommonSide, V1Choices},
        component_events::RetryReceived,
        connection_ids::{InitialDestinationConnectionIds, PeerHandshakeConnectionId},
        keys::PacketProtectionBackend,
        retry::{RetryDecision, check_retry},
        state_choices::StateMakerChoices,
        version_negotiation::check_version_negotiation,
    },
};

#[cfg(feature = "test-util")]
use crate::{
    connection_id::DestinationConnectionIdStrategy,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    share::{LinkPathIdentifierOf, PathKey},
    v1::{
        connection_ids::{ConnectionIdsOf, ResetTokenRegistrarOf},
        keys::InitialKeys,
        retry::retry_initial_keys,
        spaces::send_journals_driver::PathSendJournalsOf,
    },
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct RetryReceived;
}

impl Numbered for RetryReceived {
    type Number = <number::RetryReceived as Numbered>::Number;
}

impl ReactionPoint for RetryReceived {
    type Payload<'a> = ();
}

type Backend<T> = Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>;
/// The fields for validating a Retry or Version Negotiation packet.
#[doc(hidden)]
pub type ValidateUnprotected<T> = ::nitori_driver::nitori_hetero::List![
    Ref<InitialDestinationConnectionIds>,
    Ref<PeerHandshakeConnectionId>,
    Backend<T>
];
/// The path journals from which a Retry removes old packet records.
#[doc(hidden)]
#[cfg(feature = "test-util")]
pub type RetryJournals<T, P> =
    ::nitori_driver::nitori_hetero::List![OwnKey<PathKey<P>>, Mut<PathSendJournalsOf<T, P>>,];

/// An owned old record, after it has left the send journal.
#[doc(hidden)]
#[cfg(feature = "test-util")]
pub type RetryRecord<T, P> =
    SentPacketRecord<InstantOf<T>, FeedbackSummaryOf<T, P>, LinkPathIdentifierOf<T, P>>;
/// The fields updated when the connection accepts a Retry packet.
#[doc(hidden)]
#[cfg(feature = "test-util")]
pub type InstallRetry<T> = ::nitori_driver::nitori_hetero::List![
    Backend<T>,
    Mut<InitialKeys<<T as StateMakerChoices>::Crypto>>,
    Mut<InitialDestinationConnectionIds>,
    Mut<ConnectionIdsOf<T>>
];
use super::ReceiveOutcomePhases;

/// The role-specific state whose retry policy makes the decision.
#[doc(hidden)]
pub type RetrySideState<T> = <<T as V1Choices>::Side as Side>::Own;

/// The independent receive stages used while handling Retry or Version Negotiation.
#[doc(hidden)]
pub trait ReceiveRetryPhases<T, P>: ReceiveOutcomePhases<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf,
{
    fn validate_unprotected<R>(
        &mut self,
        read: impl FnOnce(View<'_, ValidateUnprotected<T>, nitori_driver::need::EmptyPos>) -> R,
    ) -> R;
    fn return_retry_frames(&mut self, over: &LinkIdOf<T>, at: InstantOf<T>) -> Option<Duration>;
    fn retry_state<R>(&mut self, decide: impl FnOnce(&mut RetrySideState<T>) -> R) -> R;
    fn install_retry(&mut self, source: sakuya_wire_v1::connection_id::ConnectionId);
    fn restart_link_recovery(&mut self, over: &LinkIdOf<T>, initial_rtt: Option<Duration>);
    fn retry_initial_keys_installed(&mut self);
    fn retry_destination_ids_changed(&mut self);
    fn retry_received(&mut self);
    fn retry_send_keys_changed(&mut self);
}

/// Await the next packet after an invalid or accepted Retry. A valid Version
/// Negotiation or abandoned Retry ends the connection without a close packet.
pub fn receive_unprotected<T, P, Payload>(
    phases: &mut impl ReceiveRetryPhases<T, P>,
    packet: Packet<Payload>,
    over: &LinkIdOf<T>,
    at: InstantOf<T>,
) -> ControlFlow<()>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    Payload: AsRef<[u8]>,
{
    if <T::Side as CommonSide>::ROLE != Role::Client {
        return ControlFlow::Continue(());
    }
    let Some(reason) = phases.validate_unprotected(
        |::nitori_driver::nitori_hetero::list_pat![ids, peer, backend]| {
            let answered = peer.get().is_some() || ids.retry_source().is_some();
            match packet {
                Packet::VersionNegotiation(header, bytes) => {
                    check_version_negotiation(&header, bytes.as_ref(), &ids.made_with(), answered)
                        .ok()
                        .map(|versions| Ok(CloseReason::VersionNegotiation { versions }))
                }
                Packet::Retry(header, bytes) => check_retry(
                    &backend.0,
                    &header,
                    bytes.as_ref(),
                    &ids.made_with(),
                    answered,
                )
                .ok()
                .map(Err),
                Packet::Protected(_) => {
                    unreachable!("an unprotected packet is Retry or Version Negotiation")
                }
            }
        },
    ) else {
        return ControlFlow::Continue(());
    };
    let reason = match reason {
        Ok(reason) => reason,
        Err(retry) => {
            let initial_rtt = phases.return_retry_frames(over, at);
            if phases.retry_state(|own| {
                <T::Side as Side>::on_retry(
                    own,
                    &retry.received(initial_rtt),
                    retry.token().clone(),
                )
            }) == RetryDecision::Continue
            {
                phases.install_retry(retry.source());
                phases.restart_link_recovery(over, initial_rtt);
                phases.retry_initial_keys_installed();
                phases.retry_destination_ids_changed();
                phases.retry_received();
                phases.retry_send_keys_changed();
                return ControlFlow::Continue(());
            }
            CloseReason::RetryAbandoned
        }
    };
    if phases.write_receive_close(reason) {
        phases.notify_receive_close();
    }
    phases.begin_receive_close();
    ControlFlow::Break(())
}

/// Remove the records of one space, releasing the journal before any feedback runs.
#[doc(hidden)]
#[cfg(feature = "test-util")]
pub fn take_retry_records<T, P, I: Pos>(
    ::nitori_driver::nitori_hetero::list_pat![path, journals]: View<'_, RetryJournals<T, P>, I>,
    over: &LinkIdOf<T>,
    space: PacketNumberSpaceKind,
) -> Vec<RetryRecord<T, P>>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
{
    let identifier = P::link_path_identifier(&path, over);
    let Some(journal) = journals.0.get_mut(space) else {
        return Vec::new();
    };
    journal.take_link_path(&identifier).collect()
}

/// Install the Initial keys and destination CID from the accepted Retry.
#[doc(hidden)]
#[cfg(feature = "test-util")]
pub fn install_retry<T: Choices, I: Pos>(
    ::nitori_driver::nitori_hetero::list_pat![backend, keys, ids, path_ids]: View<
        '_,
        InstallRetry<T>,
        I,
    >,
    source: sakuya_wire_v1::connection_id::ConnectionId,
) {
    let _ = keys.replace(retry_initial_keys(&backend.0, &source));
    DestinationConnectionIdStrategy::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>
        ::on_handshake_connection_id(path_ids.destination_mut(), source);
    ids.retried(source);
}
