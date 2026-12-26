//! The termination policy of a stream's sending part is open to an extension
//! and may do what version 1's does not, on both sets: making it panics as a
//! frame of the peer creates the stream, and who waits to accept one is woken
//! all the same; or it resets the stream as its FIN is first sent, which who
//! waits for the acknowledgment of the stream is told at once.

use core::{future::Future as _, pin::pin, task::Poll};
use std::panic::{AssertUnwindSafe, catch_unwind};

use sakuya_wire_v1::application_error::ApplicationErrorCode;

use super::{
    super::test_resets::{MAKING_PANICS, SENT_AFTER_CLOSE},
    ComparedSet, Locked, Owned,
    final_size::{Harness, on_both_sets, v, write},
    publisher_panics::Task,
};
use crate::v1::application_handles::{
    layer_call::LayerCall,
    stream::{AllAcknowledgedError, CloseStream as _},
};

on_both_sets!(
    a_stream_frame_wakes_who_waits_to_accept,
    a_stop_of_the_peer_wakes_who_waits_to_accept,
    a_reset_as_the_fin_is_sent_wakes_who_waits_for_the_acknowledgment,
);

/// The first bidirectional stream of the peer.
const PEER_BI: u32 = 1;

/// A task waits to accept a bidirectional stream of the peer, then `frame`
/// creates one, whose sending part cannot be made.
fn the_wait_to_accept_is_woken<S: ComparedSet>(frame: impl FnOnce(&Harness<S>)) {
    let harness = Harness::<S>::new();
    let accepting = Task::new(&harness);
    let mut accept = pin!(LayerCall::new(harness.lender.clone(), S::accept_bi()));
    assert!(accept.as_mut().poll(&mut accepting.cx()).is_pending());

    MAKING_PANICS.set(true);
    let unwound = catch_unwind(AssertUnwindSafe(|| frame(&harness)));
    MAKING_PANICS.set(false);
    assert!(unwound.is_err(), "no policy was made");
    harness.end(true);

    accepting.assert_woken("to accept");
    assert!(matches!(
        accept.as_mut().poll(&mut accepting.cx()),
        Poll::Ready(Err(_))
    ));
}

fn a_stream_frame_wakes_who_waits_to_accept<S: ComparedSet>() {
    the_wait_to_accept_is_woken::<S>(|harness| harness.data(PEER_BI, 0, 10, false));
}

fn a_stop_of_the_peer_wakes_who_waits_to_accept<S: ComparedSet>() {
    the_wait_to_accept_is_woken::<S>(|harness| harness.stop_sending(PEER_BI));
}

/// The wait begins once the stream is closed, so that the close is not what
/// wakes it.
fn a_reset_as_the_fin_is_sent_wakes_who_waits_for_the_acknowledgment<S: ComparedSet>() {
    SENT_AFTER_CLOSE.set(Some(ApplicationErrorCode::new(v(7))));
    let harness = Harness::<S>::new();
    let (mut writer, stream) = harness.writer();
    SENT_AFTER_CLOSE.set(None);
    write(&mut writer, 10);
    writer.close().expect("the stream is open");
    let waiting = Task::new(&harness);
    let mut acknowledged = pin!(writer.all_acknowledged());
    assert!(acknowledged.as_mut().poll(&mut waiting.cx()).is_pending());

    harness.send(stream);

    waiting.assert_woken("for the acknowledgment");
    assert!(matches!(
        acknowledged.as_mut().poll(&mut waiting.cx()),
        Poll::Ready(Err(AllAcknowledgedError::Reset { .. }))
    ));
}
