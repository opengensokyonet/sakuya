//! Receive the frames that advance the handshake through the driver.

use crate::protocol::StreamResetsOf;
use bytes::Bytes;
use kasen_handshake::crypto_stream::CryptoLevel;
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
        Choices, CloseCauseOf, CryptoReceiveBufferOf, CryptoSendBufferOf, Side,
        close::roles_driver::CloseDisposition,
        common_choices::{CommonSide, V1Choices},
        error::V1ConnectionErrorOf,
    },
};

use super::{immediate_close, receive_crypto_bytes};

/// The CRYPTO fields and the recovery policy reached by an arriving frame.
#[doc(hidden)]
pub trait ReceiveCryptoPhases<T: Choices, P: LogicalPathKeys> {
    fn with_input<R>(
        &mut self,
        f: impl FnOnce(&mut crate::v1::crypto::CryptoReceiver<CryptoReceiveBufferOf<T>>) -> R,
    ) -> R;
    fn answer_duplicate_initial(&mut self, path: &LinkPathIdentifierOf<T, P>) -> bool;
    fn with_output<R>(
        &mut self,
        f: impl FnOnce(&mut crate::v1::crypto::send::CryptoSender<CryptoSendBufferOf<T>>) -> R,
    ) -> R;
    fn output_changed(&mut self);
}

/// Receive a frame's data at its level. A duplicate Initial can make the
/// server resupply its unacknowledged bytes under the arriving link's PTO policy.
pub fn receive_crypto<T, P>(
    needs: &mut impl ReceiveCryptoPhases<T, P>,
    frame: CryptoFrame<&[u8]>,
    packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
) -> Result<(), V1ConnectionErrorOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + StreamResetsOf + 'static,
{
    let duplicate_initial = needs.with_input(|input| {
        receive_crypto_bytes(input, <T::Side as CommonSide>::ROLE, packet.level(), frame)
    })?;
    if duplicate_initial && needs.answer_duplicate_initial(packet.link_path()) {
        needs.with_output(|output| output.lost(CryptoLevel::Initial, VarInt::ZERO, usize::MAX));
        needs.output_changed();
    }
    Ok(())
}

/// Receive a peer close and begin draining, even after a local close.
pub fn receive_peer_close<T, P>(
    needs: &mut impl CloseDisposition<T, P>,
    frame: ConnectionCloseFrame<&[u8]>,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    close_from_peer::<T, P>(needs, CloseReason::Peer(immediate_close(frame)));
}

/// Record a peer or stateless close and drain all paths.
pub fn close_from_peer<T, P>(
    needs: &mut impl CloseDisposition<T, P>,
    reason: CloseReason<CloseCauseOf<T, P>>,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    if needs.write_reason(reason) {
        needs.notify_close();
    }
    needs.begin_draining();
}

/// Store a received NEW_TOKEN with the local client's supplied token sink.
pub fn receive_new_token<T: Choices>(
    own: &mut <<T as V1Choices>::Side as Side>::Own,
    frame: NewTokenFrame<&[u8]>,
    version: sakuya_wire::version::Version,
) {
    // the token outlives the packet: copied
    <T::Side as Side>::on_new_token(own, Bytes::copy_from_slice(frame.into_token()), version);
}
