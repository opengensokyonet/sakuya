//! Drain the connection when routing recognizes a stateless reset.

use core::task::Waker;

use frunk_core::{HList, hlist_pat};
use nitori_driver::need::{Members, Plus, PlusView, Pos, Ref, Under};
use sakuya_stream_v1::connection::CloseReason;

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    role::LinkPathRole,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices,
        confirmation::HandshakeConfirmation,
        connection_ids::reset_token_driver::PathResetSignal,
        dispatch::core_driver::{ReceivePeerClose, close_from_peer},
    },
};

type CheckReset<T> = HList![
    Ref<PathResetSignal>,
    Under<HandshakeConfirmation, Ref<LinkPathRole<InstantOf<T>>>>
];
type ResetSteps<T, P> = HList![CheckReset<T>, ReceivePeerClose<T, P>];

/// The receive signal, current roles, and borrows to start peer draining.
pub type ReceiveStatelessReset<T, P> = Plus<ResetSteps<T, P>>;

/// Wake the receiving call when routing marks its logical path, or drain now
/// if the reset was already marked. Returns whether draining began.
pub fn receive_stateless_reset<T, P, I: Pos>(
    mut needs: PlusView<'_, ResetSteps<T, P>, I>,
    waker: &Waker,
) -> bool
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    {
        let hlist_pat![signal, paths] = needs.take::<CheckReset<T>, _>();
        signal.0.register(waker);
        if !signal.0.received()
            || paths
                .iter()
                .all(|(_, role)| matches!(role, LinkPathRole::Draining(_)))
        {
            return false;
        }
    }
    close_from_peer::<T, P, _>(
        needs.take::<ReceivePeerClose<T, P>, _>(),
        CloseReason::StatelessReset,
    );
    true
}
