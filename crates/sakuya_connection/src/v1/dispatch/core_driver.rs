//! Receive the frames that advance the handshake through the driver.

use bytes::Bytes;
use frunk_core::{HList, hlist_pat};
use kasen_handshake::engine::CryptoLevel;
use nitori_driver::need::{At, Cap, Mut, OneAtATime, Plus, PlusView, Pos, Under};
use sakuya_recovery_v1::{factory::LendCongestion, pto::PtoPolicy};
use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::frame::{
    connection_close::ConnectionCloseFrame, crypto::CryptoFrame, new_token::NewTokenFrame,
};

use crate::{
    clock::InstantOf,
    dispatch::DispatchFacts,
    error::ConnectionErrorsOf,
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, CryptoReceiveBufferOf, CryptoSendBufferOf, EventsOf, Side,
        close::{
            CloseReasonRecord,
            roles_driver::{BeginClosing, begin_draining},
        },
        common_choices::{CommonSide, V1Choices},
        component_events::{CloseReasonWritten, CryptoOutputChanged, HandshakeConfirmed},
        confirmation::HandshakeConfirmation,
        crypto::{CryptoReceiver, send::CryptoSender},
        error::V1ConnectionErrorOf,
        events::{ConnectionEventSink, ConnectionEvents, ConnectionState},
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf, RttOf,
            congestion_driver::{CongestionNeeds, lend_congestion},
            driver::RecoveryRtt,
        },
        spaces::driver::PacketNumbers,
    },
};

use super::{immediate_close, receive_crypto_bytes};

type CryptoInput<T> = Mut<CryptoReceiver<CryptoReceiveBufferOf<T>>>;
type CryptoOutput<T> = Mut<CryptoSender<CryptoSendBufferOf<T>>>;
type RecoveryPaths<T, P> =
    Under<PacketNumbers, OneAtATime<At<RecoveryRtt<RttOf<T, P>>, CongestionNeeds<T, P>>>>;
type CryptoSteps<T, P> =
    HList![CryptoInput<T>, RecoveryPaths<T, P>, CryptoOutput<T>, Cap<CryptoOutputChanged>];

/// The CRYPTO streams and recovery policy for receiving one CRYPTO frame.
pub type ReceiveCrypto<T, P> = Plus<CryptoSteps<T, P>>;

/// Receive the frame's data at its level. On duplicate Initial CRYPTO,
/// the server can resupply its unacknowledged bytes under the current PTO policy.
pub fn receive_crypto<T, P, I: Pos>(
    mut needs: PlusView<'_, CryptoSteps<T, P>, I>,
    frame: CryptoFrame<Bytes>,
    packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
) -> Result<(), V1ConnectionErrorOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + StreamResetsOf + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    let duplicate_initial = receive_crypto_bytes(
        needs.take::<CryptoInput<T>, _>(),
        <T::Side as CommonSide>::ROLE,
        packet.level(),
        frame,
    )?;
    if duplicate_initial {
        let mut answer = false;
        needs.take::<RecoveryPaths<T, P>, _>().for_each_mut(
            |_, hlist_pat![factory, path, link, mut others]| {
                if P::link_path_identifier(&path, &link) == *packet.link_path() {
                    answer = lend_congestion::<T, P, _>(
                        factory,
                        &path,
                        &link,
                        &mut others,
                        |mut access| access.on_duplicate_initial_crypto(),
                    );
                }
            },
        );
        if answer {
            needs
                .take::<CryptoOutput<T>, _>()
                .lost(CryptoLevel::Initial, VarInt::ZERO, usize::MAX);
            needs.take::<Cap<CryptoOutputChanged>, _>().fire(());
        }
    }
    Ok(())
}

type Confirm = Mut<HandshakeConfirmation>;
type Events<T, P> = Mut<ConnectionEventSink<EventsOf<T, P>>>;
type Done<T, P> = HList![Confirm, Cap<HandshakeConfirmed>, Events<T, P>];

/// Confirmation and its reactions, taken before reporting the new state.
pub type ReceiveHandshakeDone<T, P> = Plus<Done<T, P>>;

/// Confirm a client's handshake once from HANDSHAKE_DONE.
pub fn receive_handshake_done<T, P, I: Pos>(
    mut needs: PlusView<'_, Done<T, P>, I>,
    at: InstantOf<T>,
) where
    T: Choices,
    P: 'static,
    EventsOf<T, P>: 'static,
{
    if needs.take::<Confirm, _>().confirm().is_some() {
        needs.take::<Cap<HandshakeConfirmed>, _>().fire(());
        if let Some(events) = needs.take::<Events<T, P>, _>().active() {
            events.connection_state(at, ConnectionState::HandshakeConfirmed);
        }
    }
}

type Record<T, P> = Mut<CloseReasonRecord<CloseCauseOf<T, P>>>;
type PeerClose<T, P> = HList![Record<T, P>, Cap<CloseReasonWritten>, BeginClosing<T, P>];

/// The first close reason and the roles a peer close affects.
pub type ReceivePeerClose<T, P> = Plus<PeerClose<T, P>>;

/// Take the peer's CONNECTION_CLOSE and begin draining, even after a local close.
pub fn receive_peer_close<T, P, I: Pos>(
    needs: PlusView<'_, PeerClose<T, P>, I>,
    frame: ConnectionCloseFrame<Bytes>,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    close_from_peer::<T, P, I>(needs, CloseReason::Peer(immediate_close(frame)));
}

pub(in crate::v1) fn close_from_peer<T, P, I: Pos>(
    mut needs: PlusView<'_, PeerClose<T, P>, I>,
    reason: CloseReason<CloseCauseOf<T, P>>,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    let written = needs.take::<Record<T, P>, _>().record(reason);
    if written.is_some() {
        needs.take::<Cap<CloseReasonWritten>, _>().fire(());
    }
    begin_draining::<T, P, _>(needs.take::<BeginClosing<T, P>, _>());
}

/// Store a received NEW_TOKEN with the local client's supplied token sink.
pub fn receive_new_token<T: Choices>(
    own: &mut <<T as V1Choices>::Side as Side>::Own,
    frame: NewTokenFrame<Bytes>,
) {
    <T::Side as Side>::on_new_token(own, frame.into_token());
}
