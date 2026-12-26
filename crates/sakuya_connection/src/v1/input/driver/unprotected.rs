//! Handle the unprotected packets that can affect a client attempt.

use crate::kind::PathEntryKey;
use core::{ops::ControlFlow, time::Duration};

use nitori_driver::{
    id::Numbered,
    need::{Mut, OwnKey, Pos, Ref, View},
    react::ReactionPoint,
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    send_journals::{SendJournals, SentPacketRecord},
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::{header::LongHeaderVersion as _, protected_packet::Packet, role::Role};

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::DestinationConnectionIdStrategy,
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    protocol::{InitialKeysOf, ProtocolList, VersionOf},
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, EventsOf, Part, Side,
        common_choices::{CommonSide, V1Choices},
        component_events::RetryReceived,
        connection_ids::{
            InitialDestinationConnectionIds, PathDestinationConnectionIdsOf,
            PeerHandshakeConnectionId, ResetTokenRegistrarOf,
        },
        events::{ConnectionEventSink, ConnectionEvents},
        keys::{InitialKeySlot, PacketProtectionBackend},
        retry::{RetryDecision, check_retry_for},
        spaces::send_journals_driver::PathSendJournalsOf,
        state_choices::StateMakerChoices,
        version_negotiation::check_version_negotiation_for,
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
pub type ValidateUnprotected<T, P = ::nitori_driver::nitori_hetero::List![Part]> = ::nitori_driver::nitori_hetero::List![
    Ref<InitialDestinationConnectionIds>,
    Ref<PeerHandshakeConnectionId>,
    Backend<T>,
    Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>
];
/// The path journals from which a Retry removes old packet records.
#[doc(hidden)]
pub type RetryJournals<T, P> = ::nitori_driver::nitori_hetero::List![
    nitori_driver::need::At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
    Mut<PathSendJournalsOf<T, P>>,
];

/// An owned old record, after it has left the send journal.
#[doc(hidden)]
pub type RetryRecord<T, P> =
    SentPacketRecord<InstantOf<T>, FeedbackSummaryOf<T, P>, LinkPathIdentifierOf<T, P>>;
/// The fields updated when the connection accepts a Retry packet, beside
/// the destination strategy of the path's send side.
#[doc(hidden)]
pub type InstallRetry<T, P = ::nitori_driver::nitori_hetero::List![Part]> = ::nitori_driver::nitori_hetero::List![
    Backend<T>,
    Mut<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
    Mut<InitialDestinationConnectionIds>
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
    P: ProtocolList + ConnectionErrorsOf,
{
    /// Validate only while the state for processing unprotected packets is live.
    fn validate_unprotected<R>(
        &mut self,
        read: impl FnOnce(View<'_, ValidateUnprotected<T, P>, nitori_driver::need::EmptyPos>) -> R,
    ) -> Option<R>;
    fn return_retry_frames(&mut self, over: &LinkIdOf<T>, at: InstantOf<T>) -> Option<Duration>;
    fn retry_state<R>(&mut self, decide: impl FnOnce(&mut RetrySideState<T>) -> R) -> R;
    /// Record the accepted Retry as receive activity and give it to the
    /// connection's events.
    fn report_retry(&mut self, at: InstantOf<T>, packet: &[u8]);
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
    packet: Packet<Payload, VersionOf<P>>,
    over: &LinkIdOf<T>,
    at: InstantOf<T>,
) -> ControlFlow<()>
where
    T: Choices<Clock: 'static>,
    P: ProtocolList + LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    Payload: AsRef<[u8]>,
{
    if <T::Side as CommonSide>::ROLE != Role::Client {
        return ControlFlow::Continue(());
    }
    let Some(Some(reason)) = phases.validate_unprotected(
        |::nitori_driver::nitori_hetero::list_pat![ids, peer, backend, initial]| {
            let answered = peer.get().is_some() || ids.retry_source().is_some();
            match packet {
                Packet::VersionNegotiation(header, bytes) => {
                    if !initial.accepts_version_negotiation() {
                        None
                    } else {
                        check_version_negotiation_for(
                            initial.original_version().version(),
                            &header,
                            bytes.as_ref(),
                            &ids.made_with(),
                            answered,
                        )
                        .ok()
                        .map(|versions| Ok(CloseReason::VersionNegotiation { versions }))
                    }
                }
                Packet::Retry(header, bytes) => check_retry_for(
                    initial.original_version(),
                    &backend.0,
                    &header,
                    bytes.as_ref(),
                    &ids.made_with(),
                    answered,
                )
                .ok()
                .map(|retry| Err((retry, bytes))),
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
        Err((retry, packet)) => {
            let initial_rtt = phases.return_retry_frames(over, at);
            if phases.retry_state(|own| {
                <T::Side as Side>::on_retry(
                    own,
                    &retry.received(initial_rtt),
                    retry.token().clone(),
                )
            }) == RetryDecision::Continue
            {
                phases.report_retry(at, packet.as_ref());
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

/// Give an accepted Retry packet to the connection's event sink, if it
/// records.
#[doc(hidden)]
pub fn report_retry<T: Choices, P>(
    sink: &mut ConnectionEventSink<EventsOf<T, P>>,
    at: InstantOf<T>,
    packet: &[u8],
) {
    if <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED
        && let Some(events) = sink.active::<InstantOf<T>>()
    {
        events.retry_received(at, packet);
    }
}

/// Remove the records of one space, releasing the journal before any feedback runs.
#[doc(hidden)]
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
    // All spaces are cleared in one receive batch, before any pending
    // link receipt can be settled against the new records.
    journals.mark_retried();
    let identifier = P::link_path_identifier(&path, over);
    let Some(journal) = journals.spaces.get_mut(space) else {
        return Vec::new();
    };
    journal.take_link_path(&identifier).collect()
}

/// Install the Initial keys and destination CID from the accepted Retry.
/// A Retry precedes any abandonment, so the path has its send side.
#[doc(hidden)]
pub fn install_retry<T: Choices, P: ProtocolList, I: Pos>(
    ::nitori_driver::nitori_hetero::list_pat![backend, keys, ids]: View<'_, InstallRetry<T, P>, I>,
    path_ids: Option<&mut PathDestinationConnectionIdsOf<T>>,
    source: sakuya_wire_v1::connection_id::ConnectionId,
) where
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    keys.on_retry(&backend.0, &source, Role::Client);
    if let Some(path_ids) = path_ids {
        DestinationConnectionIdStrategy::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>
            ::on_handshake_connection_id(path_ids.destination_mut(), source);
    }
    ids.retried(source);
}
