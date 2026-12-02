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
    frame: CryptoFrame<Bytes>,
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

/// Binds CRYPTO and the named recovery policy to the frame receive plan.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_frame_crypto_operations {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_frame_dispatch!($q, $choices, $parts; ReceiveV1Crypto, ReceiveV1CryptoLoan);
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            ReceiveFrameCryptoInput on Path: [Mut<CryptoReceiver<CryptoReceiveBufferOf<Choices>>>];
            ReceiveFrameCryptoOutput on Path: [Mut<CryptoSender<CryptoSendBufferOf<Choices>>>];
            ReceiveFrameCryptoRecoveries on Path: [Under<HandshakeConfirmation, List![
                OwnAddress<KeyAddress<Root, Recovery>>, Ref<RecoveryRtt<RttOf<Choices, Protocol>>>,
            ]>];
            AnswerDuplicateInitial on Recovery: [List![
                Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<Choices, Protocol>>>,
                Under<HandshakeConfirmation, List![
                    Mut<RecoveryCongestion<CongestionPartOf<Choices, Protocol>>>,
                    Ref<RecoveryRtt<RttOf<Choices, Protocol>>>,
                    OwnAddress<KeyAddress<Root, Recovery>>,
                ]>,
            ]];
        }

        impl ReceiveV1CryptoLoan<'_> {
            fn lend_path<Plan, R>(
                &mut self,
                run: impl for<'a> FnOnce(Plan::View<'a>) -> R,
            ) -> R
            where
                Plan: ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LogicalPath<$choices, $parts>>,
            {
                use ::nitori_driver::driver::expect_live_plan;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let result = Plan::lend(self.root.reborrow(), &self.path, self.context, run);
                expect_live_plan::<Path, Plan, _>(result, "CRYPTO frame")
            }

            fn recovery_keys(
                at: &::nitori_driver::structure::KeyAddress<
                    $crate::kind::Connection<$choices, $parts>,
                    $crate::kind::Recovery<$choices, $parts>,
                >,
            ) -> (
                &$crate::share::PathKey<$parts>,
                &$crate::clock::LinkIdOf<$choices>,
            ) {
                use ::nitori_driver::driver::child_key_step;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let path = child_key_step::<Root, Path, _>(at.route())
                    .expect("a recovery belongs to a path");
                let link = child_key_step::<Path, Link, _>(path.below)
                    .expect("a recovery belongs to a link path");
                (path.key, link.key)
            }
        }

        impl $crate::v1::dispatch::core_driver::ReceiveCryptoPhases<$choices, $parts>
            for ReceiveV1CryptoLoan<'_>
        {
            fn with_input<R>(
                &mut self,
                f: impl FnOnce(
                    &mut $crate::v1::crypto::CryptoReceiver<
                        $crate::v1::CryptoReceiveBufferOf<$choices>,
                    >,
                ) -> R,
            ) -> R {
                self.lend_path::<ReceiveFrameCryptoInput, _>(f)
            }

            fn answer_duplicate_initial(
                &mut self,
                id: &$crate::share::LinkPathIdentifierOf<$choices, $parts>,
            ) -> bool {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::list_pat};
                use ::sakuya_recovery_v1::pto::PtoPolicy;
                use $crate::{
                    share::LogicalPathKeys,
                    v1::recovery::projection::{CongestionPeer, SelectedCongestion},
                };
                type Recovery = $crate::kind::Recovery<$choices, $parts>;

                let address = self.lend_path::<ReceiveFrameCryptoRecoveries, _>(|members| {
                    members.iter().find_map(|(_, list_pat![at, _])| {
                        let (path, link) = Self::recovery_keys(at);
                        (<$parts as LogicalPathKeys>::link_path_identifier(path, link) == *id)
                            .then(|| at.clone())
                    })
                });
                let Some(address) = address else {
                    return false;
                };

                <AnswerDuplicateInitial as ScopedOperation<$q, Recovery>>::lend(
                    self.root.reborrow(),
                    &address,
                    self.context,
                    |list_pat![factory, mut members]| {
                        let (mut own, peers) = members.split_own();
                        let (_, list_pat![current, _, _]) = own
                            .iter_mut()
                            .next()
                            .expect("the selected recovery belongs to the congestion group");
                        let peers = peers
                            .iter()
                            .map(|(_, list_pat![part, rtt, at])| {
                                let (path, link) = Self::recovery_keys(at);
                                CongestionPeer {
                                    path: path.clone(),
                                    link: link.clone(),
                                    part,
                                    rtt,
                                }
                            })
                            .collect();
                        SelectedCongestion::<$choices, $parts> {
                            factory,
                            current,
                            peers,
                        }
                        .lend(|mut access| access.on_duplicate_initial_crypto())
                    },
                )
                .unwrap_or(false)
            }

            fn with_output<R>(
                &mut self,
                f: impl FnOnce(
                    &mut $crate::v1::crypto::send::CryptoSender<
                        $crate::v1::CryptoSendBufferOf<$choices>,
                    >,
                ) -> R,
            ) -> R {
                self.lend_path::<ReceiveFrameCryptoOutput, _>(f)
            }

            fn output_changed(&mut self) {
                // This notification shares the live connection batch with the CRYPTO write.
                self.lend_path::<NotifyReceiveCryptoOutput, _>(|mut firing| firing.fire(()))
                    .expect("the connection must lend its CRYPTO output reaction");
            }
        }
    };
}
