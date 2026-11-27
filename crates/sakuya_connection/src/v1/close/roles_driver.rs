//! Apply the recorded close to the connection's established and link paths.

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    need::{
        At, Cap, Clock, Members, Mut, OneAtATime, OwnKey, Plus, PlusView, Pos, Ref, Requests, Under,
    },
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_recovery_v1::rtt::RttEstimator;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::role::Role;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionRequest, LinkPathRequest, LogicalPathRequest},
    role::{LinkPathRole, LinkPathRoleChanged},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        confirmation::HandshakeConfirmation,
        idle::IdleTimeout,
        keys::timer::retirement_delay,
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
        spaces::driver::PacketNumbers,
    },
};

use super::{CloseReasonRecord, LocalCloseCause};

type Root<T, P> = kind::Connection<T, P>;
type Path<T, P> = kind::LogicalPath<T, P>;
type Over<T, P> = kind::LinkPath<T, P>;
type CloseRoot<T, P> = Requests<NodeRequest<Root<T, P>, Root<T, P>>>;
type EndPath<T, P> = Requests<NodeRequest<Root<T, P>, Path<T, P>>>;
type EndRecovery<T, P> = Requests<NodeRequest<Root<T, P>, Over<T, P>>>;
type LinkKey<T, P> = HList![At<PacketNumbers, OwnKey<PathKey<P>>>, OwnKey<LinkIdOf<T>>];
type AtLink<T, P> = Plus<
    HList![
        LinkKey<T, P>, Mut<LinkPathRole<InstantOf<T>>>, Cap<LinkPathRoleChanged>, EndPath<T, P>, EndRecovery<T, P>,
    ],
>;
type Paths<T, P> =
    Under<HandshakeConfirmation, OneAtATime<At<LinkPathRole<InstantOf<T>>, AtLink<T, P>>>>;
type Reason<T, P> = HList![
    Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    Ref<DatagramAcceptance>
];
type Timing<T, P> = HList![
    Ref<IdleTimeout<InstantOf<T>>>, Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
    Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
    Clock<<T as ConnectionChoices>::Clock>,
];
type Closing<T, P> = HList![Reason<T, P>, Timing<T, P>, Paths<T, P>, CloseRoot<T, P>];

/// Borrows to apply a close reason at the connection root.
pub type BeginClosing<T, P> = Plus<Closing<T, P>>;

enum Disposition {
    Close,
    Drain,
    End,
}

/// End the established layer and start closing or draining the link paths.
/// The driver applies the pending node requests before polling another call.
pub fn begin_closing<T, P, I: Pos>(mut needs: PlusView<'_, Closing<T, P>, I>)
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    let disposition = {
        let hlist_pat![record, acceptance] = needs.take::<Reason<T, P>, _>();
        let Some(reason) = record.reason() else {
            return;
        };
        match reason {
            CloseReason::Peer(_) | CloseReason::StatelessReset => Disposition::Drain,
            CloseReason::Local(cause) => match &**cause {
                LocalCloseCause::LinkEnded(_) => Disposition::End,
                LocalCloseCause::Application(_)
                    if <T::Side as CommonSide>::ROLE == Role::Client
                        && *acceptance == DatagramAcceptance::NoneAccepted =>
                {
                    Disposition::End
                }
                _ => Disposition::Close,
            },
            CloseReason::IdleTimeout
            | CloseReason::Aborted(_)
            | CloseReason::VersionNegotiation { .. }
            | CloseReason::RetryAbandoned => Disposition::End,
        }
    };
    apply_period::<T, P, I>(needs, disposition);
}

/// Drain the connection after a peer close, preserving any earlier close
/// reason and each closing link path's original end time.
pub fn begin_draining<T, P, I: Pos>(needs: PlusView<'_, Closing<T, P>, I>)
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    apply_period::<T, P, I>(needs, Disposition::Drain);
}

fn apply_period<T, P, I: Pos>(mut needs: PlusView<'_, Closing<T, P>, I>, disposition: Disposition)
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    if matches!(disposition, Disposition::End) {
        needs.take::<CloseRoot<T, P>, _>().push(NodeRequest::new(
            KeyAddress::here(),
            ConnectionRequest::EndConnection,
        ));
        return;
    }
    let end = {
        let hlist_pat![idle, peer, thresholds, rtts, clock] = needs.take::<Timing<T, P>, _>();
        let now = clock.now();
        let delay = retirement_delay(
            rtts.iter().map(|(_, rtt)| rtt.0.estimate()),
            thresholds.0.granularity(),
            peer.max_ack_delay,
            idle.probe_timeout(),
        );
        clock.checked_add(now, delay).unwrap_or(now)
    };
    let mut keep = false;
    needs.take::<Paths<T, P>, _>().for_each_mut(|_, mut path| {
        let hlist_pat![path_key, link] = path.take::<LinkKey<T, P>, _>();
        let role = path.take::<Mut<LinkPathRole<InstantOf<T>>>, _>();
        if matches!(disposition, Disposition::Close) && *role == LinkPathRole::Candidate {
            let at = KeyAddress::<Root<T, P>, Root<T, P>>::child::<Path<T, P>, _>(path_key);
            path.take::<EndPath<T, P>, _>()
                .push(NodeRequest::new(at, LogicalPathRequest::EndLinkPath(link)));
            return;
        }
        keep = true;
        let had_recovery = role.has_recovery();
        let changed = match disposition {
            Disposition::Close => role.close(end),
            Disposition::Drain => role.drain(end),
            Disposition::End => unreachable!("an immediate end does not visit link paths"),
        };
        if changed.is_some() {
            path.take::<Cap<LinkPathRoleChanged>, _>().fire(());
        }
        if had_recovery {
            let at = KeyAddress::<Root<T, P>, Root<T, P>>::below::<Path<T, P>, _, _>(
                path_key,
                KeyAddress::<Path<T, P>, Path<T, P>>::child::<Over<T, P>, _>(link),
            );
            path.take::<EndRecovery<T, P>, _>()
                .push(NodeRequest::new(at, LinkPathRequest::EndRecovery));
        }
    });
    needs.take::<CloseRoot<T, P>, _>().push(NodeRequest::new(
        KeyAddress::here(),
        if keep {
            ConnectionRequest::EndEstablished
        } else {
            ConnectionRequest::EndConnection
        },
    ));
}
