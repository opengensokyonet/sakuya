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

/// Short borrows for deciding a Retry and installing its replacement Initial keys.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_receive_retry_fields {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $root_row:ty)
    ) => {
        $($callback)+! { $($state)* => [
            scoped [ValidateReceiveUnprotected] [::nitori_driver::need::View<'a,
                $crate::v1::input::driver::ValidateUnprotected<$choices>,
                ::nitori_driver::need::EmptyPos,
            >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(::nitori_driver::nitori_hetero::list![
                        &*view.parent.initial_destination_connection_ids,
                        &*view.parent.peer_handshake_connection_id,
                        &*view.parent.packet_protection,
                    ])
                }
            }
            scoped [DecideReceiveRetry] [&'a mut <$root_row as $crate::v1::ConnectionRootSlots>::side_state]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(view.parent.side_state)
                }
            }
            scoped [BorrowRetryJournals] [::nitori_driver::need::View<'a,
                $crate::v1::input::driver::RetryJournals<$choices, $parts>,
                ::nitori_driver::need::EmptyPos,
            >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    use ::nitori_driver::driver::{OperationView, child_key_step};
                    type Root = $crate::kind::Connection<$choices, $parts>;
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let path = child_key_step::<Root, Path, _>(at.route())?.key.clone();
                    let view = <$q as OperationView<Path>>::view(root, at, context)?;
                    Some(::nitori_driver::nitori_hetero::list![path, view.send_journals])
                }
            }
            scoped [InstallReceiveRetry] [::nitori_driver::need::View<'a,
                $crate::v1::input::driver::InstallRetry<$choices>,
                ::nitori_driver::need::EmptyPos,
            >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(::nitori_driver::nitori_hetero::list![
                        &*view.parent.packet_protection,
                        view.parent.initial_keys,
                        view.parent.initial_destination_connection_ids,
                        view.connection_ids,
                    ])
                }
            }
        ] }
    };
}

/// Projects the link and its recovery from a Retry on a logical path, using the
/// composition's recovery runners for subsequent notifications.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_receive_retry_recovery {
    ($q:ty, $choices:ty, $parts:ty, $loan:ident,
        loss_time [$loss:ty], probe_timeout [$pto:ty], pmtu_deadline [$pmtu:ty],
        congestion_deadline [$deadline:ty], pmtu_concluded [$concluded:ty], congestion_changed [$changed:ty]) => {
        /// Short borrow used to restart recovery after Retry in the selected path.
        pub struct $loan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            path: $crate::share::PathKey<$parts>,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }
        impl $loan<'_> {
            fn recovery(&self, over: &$crate::clock::LinkIdOf<$choices>) -> ::nitori_driver::structure::KeyAddress<
                $crate::kind::Connection<$choices,$parts>,$crate::kind::Recovery<$choices,$parts>> {
                use ::nitori_driver::structure::KeyAddress;
                type Root = $crate::kind::Connection<$choices,$parts>;
                type Path = $crate::kind::LogicalPath<$choices,$parts>;
                type Over = $crate::kind::LinkPath<$choices,$parts>;
                type Recovery = $crate::kind::Recovery<$choices,$parts>;
                KeyAddress::<Root,Root>::below::<Path,_,_>(self.path.clone(),
                    KeyAddress::<Path,Path>::below::<Over,_,_>(over.clone(),
                        KeyAddress::<Over,Over>::child::<Recovery,_>(())))
            }
        }
        impl $crate::v1::recovery::retry_driver::RestartLinkRecovery<$choices,$parts> for $loan<'_> {
            fn link(&mut self, over: &$crate::clock::LinkIdOf<$choices>) -> Option<<$choices as $crate::clock::ConnectionChoices>::Link> {

                let ::nitori_driver::nitori_hetero::list_pat![_,entries,_] = self.root.children();
                Some(entries.get(entries.find(over)?)?.data.link_clone.0.clone())
            }
            fn peer(&mut self) -> $crate::v1::recovery::projection::RecoveryPeerLimits {
                self.root.data().recovery_peer_limits
            }
            fn state(&mut self, over: &$crate::clock::LinkIdOf<$choices>) -> Option<::nitori_driver::need::View<'_,
                $crate::v1::recovery::retry_driver::RecoveryState<$choices,$parts>,::nitori_driver::need::EmptyPos>> {
                use ::nitori_driver::driver::OperationView;
                let at = self.recovery(over);
                let v = <$q as OperationView<$crate::kind::Recovery<$choices,$parts>>>::view(self.root.reborrow(),&at,self.context)?;
                Some(::nitori_driver::nitori_hetero::list![
                    v.parent.parent.parent.recovery_factory,v.rtt,v.congestion,v.pmtu,
                    v.link_path_congestion,v.loss_detection,v.probe_timeout,v.ecn
                ])
            }
            $crate::__v1_bind_receive_retry_recovery!(@method $q,$choices,$parts,loss_time,$loss,peer:$crate::v1::recovery::projection::RecoveryPeerLimits);
            $crate::__v1_bind_receive_retry_recovery!(@method $q,$choices,$parts,probe_timeout,$pto,peer:$crate::v1::recovery::projection::RecoveryPeerLimits);
            $crate::__v1_bind_receive_retry_recovery!(@method $q,$choices,$parts,pmtu_deadline,$pmtu);
            $crate::__v1_bind_receive_retry_recovery!(@method $q,$choices,$parts,congestion_deadline,$deadline,limit:Option<usize>);
            $crate::__v1_bind_receive_retry_recovery!(@method $q,$choices,$parts,pmtu_concluded,$concluded);
            $crate::__v1_bind_receive_retry_recovery!(@method $q,$choices,$parts,congestion_changed,$changed);
        }
    };
    (@payload) => { () };
    (@payload $value:ident) => { $value };
    (@method $q:ty,$choices:ty,$parts:ty,$method:ident,$runner:ty $(,$arg:ident:$ty:ty)?) => {
        fn $method(&mut self, over: &$crate::clock::LinkIdOf<$choices> $(,$arg:$ty)?) {
            // The address comes from recoveries captured in this same Retry batch.
            let at = self.recovery(over);
            <$runner as ::nitori_driver::driver::ScopedOperation<$q,$crate::kind::Recovery<$choices,$parts>>>::lend(
                self.root.reborrow(),&at,self.context,|mut run| run.fire($crate::__v1_bind_receive_retry_recovery!(@payload $($arg)?)),
            ).flatten().expect(concat!("the Retry recovery must lend its ", stringify!($method), " reaction"));
        }
    };
}

/// Lend a Retry's recovery restart from its current logical path.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_receive_retry_recovery {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, $loan:ident)
    ) => {
        $($callback)+! { $($state)* => [
            scoped [ReceiveRetryRecovery] [$loan<'a>]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    use ::nitori_driver::driver::child_key_step;
                    type Root = $crate::kind::Connection<$choices, $parts>;
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let path = child_key_step::<Root, Path, _>(at.route())?.key.clone();
                    Some($loan { root, path, context })
                }
            }
        ] }
    };
}

/// Publish Retry at its original point in a composition with no Retry observers.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_receive_retry_reaction {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireRetryReceived] [RetryReceivedFiring]
                    point [$crate::v1::component_events::RetryReceived]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {}
            ]
        }
    };
}

/// Bind Retry steps to the declared receive loan.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_receive_retry {
    ($loan:ty, $q:ty, $choices:ty, $parts:ty) => {
        impl $crate::v1::input::driver::ReceiveRetryPhases<$choices, $parts> for $loan {
            fn validate_unprotected<R>(
                &mut self,
                read: impl FnOnce(
                    ::nitori_driver::need::View<
                        '_,
                        $crate::v1::input::driver::ValidateUnprotected<$choices>,
                        ::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> R {
                self.validate_unprotected_fields(read)
                    .expect("the receive call runs at a live logical path")
            }

            fn return_retry_frames(
                &mut self,
                over: &$crate::clock::LinkIdOf<$choices>,
                at: $crate::clock::InstantOf<$choices>,
            ) -> Option<::core::time::Duration> {
                use ::sakuya_recovery_v1::{
                    packet_number_space::PacketNumberSpaceKind,
                    send_journals::SentPacketState,
                };
                use $crate::{
                    feedback::{FrameFeedback, SummaryFeedback},
                    v1::recovery::FeedbackPlans,
                };
                let mut initial = None;
                for space in PacketNumberSpaceKind::ALL {
                    let records = self.retry_journals(|fields| $crate::v1::input::driver::take_retry_records::<
                        $choices, $parts, ::nitori_driver::need::EmptyPos,
                    >(fields, over, space)).expect("the receive call runs at a live logical path");
                    for record in records {
                        if space == PacketNumberSpaceKind::Initial
                            && let SentPacketState::Sent(sent) = record.state
                        {
                            initial = Some(initial.map_or(sent, |first: $crate::clock::InstantOf<$choices>| first.min(sent)));
                        }
                        if !record.content_handed_back {
                            for summary in &record.summaries {
                                self.retry_feedback(|mut feedback| {
                                    <$q as FeedbackPlans<FrameFeedback, $choices, $parts>>::dispatch::<
                                        ::nitori_driver::need::EmptyPos,
                                    >(&mut feedback, SummaryFeedback::Lost(summary).into_run(), (at, space))
                                });
                            }
                        }
                    }
                }
                initial.filter(|sent| *sent < at).map(|sent| at - sent)
            }

            fn retry_state<R>(
                &mut self,
                decide: impl FnOnce(&mut $crate::v1::input::driver::RetrySideState<$choices>) -> R,
            ) -> R {
                self.retry_decision(decide)
                    .expect("the receive call has a connection")
            }

            fn install_retry(&mut self, source: ::sakuya_wire_v1::connection_id::ConnectionId) {
                self.retry_install(|fields| {
                    $crate::v1::input::driver::install_retry::<
                        $choices,
                        ::nitori_driver::need::EmptyPos,
                    >(fields, source)
                })
                .expect("the receive call runs at a live logical path");
            }

            fn restart_link_recovery(
                &mut self,
                over: &$crate::clock::LinkIdOf<$choices>,
                initial_rtt: Option<::core::time::Duration>,
            ) {
                self.retry_recovery(|mut fields| {
                    $crate::v1::recovery::retry_driver::restart_link_recovery::<$choices, $parts>(
                        &mut fields,
                        over,
                        initial_rtt,
                    )
                });
            }

            fn retry_initial_keys_installed(&mut self) {
                // The receive call holds its live path for the entire Retry batch.
                self.initial_installed(|mut firing| firing.fire(()))
                    .flatten().expect("the Retry batch must lend its initial_installed reaction");
            }

            fn retry_destination_ids_changed(&mut self) {
                // The receive call holds its live path for the entire Retry batch.
                self.destinations_changed(|mut firing| firing.fire(()))
                    .flatten().expect("the Retry batch must lend its destinations_changed reaction");
            }

            fn retry_received(&mut self) {
                // The receive call holds its live path for the entire Retry batch.
                self.announce_retry(|mut firing| firing.fire(()))
                    .flatten().expect("the Retry batch must lend its announce_retry reaction");
            }

            fn retry_send_keys_changed(&mut self) {
                // The receive call holds its live path for the entire Retry batch.
                self.send_keys_changed(|mut firing| firing.fire(()))
                    .flatten().expect("the Retry batch must lend its send_keys_changed reaction");
            }
        }
    };
}
