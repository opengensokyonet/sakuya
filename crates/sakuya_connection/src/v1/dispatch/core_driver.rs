//! Receive the frames that advance the handshake through the driver.

use bytes::Bytes;
use kasen_handshake::engine::CryptoLevel;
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
    fn input(&mut self) -> &mut crate::v1::crypto::CryptoReceiver<CryptoReceiveBufferOf<T>>;
    fn answer_duplicate_initial(&mut self, path: &LinkPathIdentifierOf<T, P>) -> bool;
    fn output(&mut self) -> &mut crate::v1::crypto::send::CryptoSender<CryptoSendBufferOf<T>>;
    fn output_changed(&mut self);
}

/// Receive a frame's data at its level. A duplicate Initial can make the
/// server resupply its unacknowledged bytes under the arriving link's PTO policy.
pub fn receive_crypto<T, P>(
    needs: &mut impl ReceiveCryptoPhases<T, P>,
    frame: CryptoFrame<Bytes>,
    packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
) -> Result<(), V1ConnectionErrorOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + StreamResetsOf + 'static,
{
    let duplicate_initial = receive_crypto_bytes(
        needs.input(),
        <T::Side as CommonSide>::ROLE,
        packet.level(),
        frame,
    )?;
    if duplicate_initial && needs.answer_duplicate_initial(packet.link_path()) {
        needs
            .output()
            .lost(CryptoLevel::Initial, VarInt::ZERO, usize::MAX);
        needs.output_changed();
    }
    Ok(())
}

/// Receive a peer close and begin draining, even after a local close.
pub fn receive_peer_close<T, P>(
    needs: &mut impl CloseDisposition<T, P>,
    frame: ConnectionCloseFrame<Bytes>,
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
    frame: NewTokenFrame<Bytes>,
) {
    <T::Side as Side>::on_new_token(own, frame.into_token());
}

/// Runs the matching recovery's duplicate-Initial policy in tree order.
#[doc(hidden)]
pub fn answer_duplicate_initial<T, P>(
    factory: &mut crate::v1::recovery::projection::ConnectionRecoveryFactory<
        crate::v1::recovery::RecoveryFactoryOf<T, P>,
    >,
    path: &LinkPathIdentifierOf<T, P>,
    members: &mut [crate::v1::recovery::projection::RecoveryMember<'_, T, P>],
) -> bool
where
    T: Choices,
    P: LogicalPathKeys,
    crate::v1::recovery::RecoveryFactoryOf<T, P>:
        for<'a> sakuya_recovery_v1::factory::LendCongestion<
                InstantOf<T>,
                crate::v1::recovery::OthersOf<'a, T, P>,
                Part = crate::v1::recovery::CongestionPartOf<T, P>,
            >,
{
    use crate::v1::recovery::congestion_driver::lend_congestion;
    use sakuya_recovery_v1::pto::PtoPolicy;

    let mut answer = false;
    for index in 0..members.len() {
        let nitori_driver::nitori_hetero::list_pat![key, link, _, _] = &members[index];
        if P::link_path_identifier(key, link) == *path {
            let (key, link) = (key.clone(), link.clone());
            answer = lend_congestion::<T, P, _>(factory, &key, &link, members, |mut access| {
                access.on_duplicate_initial_crypto()
            });
        }
    }
    answer
}

/// Declares the receive-side CRYPTO projection at a logical path.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_frame_crypto_operations {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [ReceiveV1Crypto] [ReceiveV1CryptoLoan<'a>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                        phases { changed => [NotifyReceiveCryptoOutput], }
                    }
            ]
        }
    };
}

/// Binds CRYPTO and the named recovery policy to the frame receive plan.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_frame_crypto_operations {
    ($choices:ty, $parts:ty) => {
        impl $crate::v1::dispatch::core_driver::ReceiveCryptoPhases<$choices, $parts>
            for ReceiveV1CryptoLoan<'_> {
            fn input(&mut self) -> &mut $crate::v1::crypto::CryptoReceiver<
                $crate::v1::CryptoReceiveBufferOf<$choices>,
            > {
                &mut self.root.data_mut().crypto_receiver
            }

            fn answer_duplicate_initial(&mut self, id: &$crate::share::LinkPathIdentifierOf<$choices, $parts>) -> bool {
                use ::nitori_driver::{nitori_hetero::{list, list_pat}};
                let root = self.root.reborrow().into_parts();
                let list_pat![_, _, paths] = root.children.into_mut();
                let mut members = Vec::new();
                for (key, path) in paths.iter_mut() {
                    let list_pat![links] = path.children.into_mut();
                    for (over, link) in links.iter_mut() {
                        let list_pat![recovery] = link.children.into_mut();
                        if let Some(recovery) = recovery.as_mut() {
                            members.push(list![key.clone(), over.clone(), &mut recovery.data.congestion, &recovery.data.rtt]);
                        }
                    }
                }
                $crate::v1::dispatch::core_driver::answer_duplicate_initial::<$choices, $parts>(
                    &mut root.data.recovery_factory, id, &mut members,
                )
            }

            fn output(&mut self) -> &mut $crate::v1::crypto::send::CryptoSender<
                $crate::v1::CryptoSendBufferOf<$choices>,
            > {
                &mut self.root.data_mut().crypto_sender
            }

            fn output_changed(&mut self) {
                // This notification shares the live connection batch with the CRYPTO write.
                self.changed(|mut firing| firing.fire(()))
                    .flatten().expect("the connection must lend its CRYPTO output reaction");
            }
        }
    };
}
