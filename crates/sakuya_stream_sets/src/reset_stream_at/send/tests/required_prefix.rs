//! [`PrefixKeepingTermination`]: a prefix that the automatic resets keep.
use std::sync::Arc;

use bytes::Bytes;
use sakuya_stream_reset_stream_at::send::LocalResetAt;
use sakuya_stream_v1::{
    connection_send_credit::AtomicConnectionCreditReservation,
    send::{
        EndSource, SendEndState, composition::SendComposition, flow_control::FullCeilingAdmission,
    },
    send_buffer::offset_map::OffsetMapStreamSendBuffer,
    send_options::{SendOptions, destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::application_error::ApplicationErrorCode;

use super::{SUPPORT, is_reset_stream_at, reset_at_state, reset_state, reset_target};
use crate::{
    reset_stream_at::send::{PrefixKeepingTermination, ResetStreamAtSender as _},
    send::{
        StreamSender,
        termination::ResetOnAbandonTermination,
        test_support::{
            CODE, Connection, DirectOnly, EXHAUSTED_CODE, OTHER_CODE, TestCloseCause, direct,
            expose, new_connection, options, send_end, source, stream, v, write_all,
        },
    },
};

const ABANDON_CODE: ApplicationErrorCode = ApplicationErrorCode::new(VarInt::from_u32(0x10c));

/// A sender with the policy that keeps a required prefix.
#[allow(clippy::type_complexity)] // the composition written out
fn prefix_sender(
    connection: &Arc<Connection>,
    peer_stream_limit: u32,
) -> StreamSender<
    SendComposition<
        OffsetMapStreamSendBuffer<
            Bytes,
            AtomicConnectionCreditReservation,
            SendOptions<Urgency, AnyActiveLinkPath>,
        >,
        FullCeilingAdmission,
        PrefixKeepingTermination,
    >,
    Connection,
    TestCloseCause,
    LocalResetAt,
> {
    StreamSender::new(
        stream(),
        v(peer_stream_limit),
        SendComposition::new(
            OffsetMapStreamSendBuffer::new(),
            FullCeilingAdmission::new(),
            PrefixKeepingTermination::new(ResetOnAbandonTermination::new(
                ABANDON_CODE,
                EXHAUSTED_CODE,
            )),
        ),
        Arc::clone(connection),
    )
}

#[test]
fn stop_sending_keeps_a_written_prefix() {
    let connection = new_connection(1000);
    let mut sender = prefix_sender(&connection, 1000);
    sender
        .composition_mut()
        .termination
        .require_prefix(SUPPORT, v(3));
    write_all(&mut sender, 100);
    sender.on_stop_sending(CODE);
    assert_eq!(
        sender.end_state(),
        reset_at_state(CODE, 3, 3, EndSource::Policy)
    );
    // what was sent already is part of the final size
    let mut sender = prefix_sender(&connection, 1000);
    sender
        .composition_mut()
        .termination
        .require_prefix(SUPPORT, v(3));
    write_all(&mut sender, 100);
    expose(&mut sender, 40);
    sender.on_stop_sending(CODE);
    assert_eq!(
        sender.end_state(),
        reset_at_state(CODE, 3, 40, EndSource::Policy)
    );
}

#[test]
fn stop_sending_before_the_prefix_resets_with_the_write_that_completes_it() {
    let connection = new_connection(1000);
    let mut sender = prefix_sender(&connection, 2);
    sender
        .composition_mut()
        .termination
        .require_prefix(SUPPORT, v(3));
    // the stream's credit is short of the prefix
    let mut prefix = source(3);
    sender.write(&mut prefix, &options()).unwrap();
    assert_eq!(prefix.len(), 1);
    sender.on_stop_sending(CODE);
    sender.on_stop_sending(OTHER_CODE);
    assert_eq!(sender.end_state(), SendEndState::Open);
    sender.on_max_stream_data(v(1000));
    sender.write(&mut prefix, &options()).unwrap();
    // the first code is kept
    assert_eq!(
        sender.end_state(),
        reset_at_state(CODE, 3, 3, EndSource::Policy)
    );
    assert!(sender.write(&mut source(1), &options()).is_err());
    expose(&mut sender, 3);
    assert!(is_reset_stream_at(send_end(&mut sender)));
}

#[test]
fn stop_sending_lowers_a_reliable_size_to_the_prefix() {
    let connection = new_connection(1000);
    for (before, after) in [(60, 3), (3, 3), (1, 1)] {
        let mut sender = prefix_sender(&connection, 1000);
        sender
            .composition_mut()
            .termination
            .require_prefix(SUPPORT, v(3));
        write_all(&mut sender, 100);
        sender
            .reset_at_with_final_size(SUPPORT, CODE, v(before), v(100))
            .unwrap();
        sender.on_stop_sending(OTHER_CODE);
        assert_eq!(sender.reliable_size(), v(after), "from {before}");
    }
    // the application's own reset stays a RESET_STREAM
    let mut sender = prefix_sender(&connection, 1000);
    sender
        .composition_mut()
        .termination
        .require_prefix(SUPPORT, v(3));
    write_all(&mut sender, 100);
    sender.reset(CODE).unwrap();
    sender.on_stop_sending(OTHER_CODE);
    assert_eq!(
        sender.end_state(),
        reset_state(CODE, 0, EndSource::Application)
    );
}

#[test]
fn an_abandoned_writer_keeps_only_a_written_prefix() {
    let connection = new_connection(1000);
    let mut sender = prefix_sender(&connection, 1000);
    sender
        .composition_mut()
        .termination
        .require_prefix(SUPPORT, v(3));
    write_all(&mut sender, 100);
    sender.on_writer_abandoned();
    assert!(matches!(
        sender.end_state(),
        SendEndState::Reset { target: LocalResetAt::ResetAt(target), .. }
            if target == reset_target(ABANDON_CODE, 3, 3)
    ));

    for stopped in [false, true] {
        let mut sender = prefix_sender(&connection, 1000);
        sender
            .composition_mut()
            .termination
            .require_prefix(SUPPORT, v(3));
        write_all(&mut sender, 2);
        if stopped {
            sender.on_stop_sending(CODE);
        }
        sender.on_writer_abandoned();
        assert!(
            matches!(
                sender.end_state(),
                SendEndState::Reset {
                    target: LocalResetAt::Reset(_),
                    ..
                }
            ),
            "stopped: {stopped}"
        );
    }
}

#[test]
fn a_closed_stream_keeps_only_a_written_prefix() {
    let connection = new_connection(1000);
    for (written, reliable) in [(2, 0), (10, 3)] {
        let mut sender = prefix_sender(&connection, 1000);
        sender
            .composition_mut()
            .termination
            .require_prefix(SUPPORT, v(3));
        write_all(&mut sender, written);
        sender.close().unwrap();
        sender.on_stop_sending(CODE);
        assert_eq!(sender.reliable_size(), v(reliable));
        assert_eq!(sender.end_state().final_size(), Some(v(written)));
    }
}

#[test]
fn without_a_prefix_the_resets_are_the_default_ones() {
    let connection = new_connection(1000);
    let mut sender = prefix_sender(&connection, 1000);
    write_all(&mut sender, 100);
    sender.on_stop_sending(CODE);
    assert_eq!(sender.end_state(), reset_state(CODE, 0, EndSource::Policy));
}

/// Data past the prefix without a destination leaves the prefix; a part of the
/// prefix without one gives it up.
#[test]
fn an_exhausted_destination_gives_up_only_a_prefix_it_holds() {
    let connection = new_connection(10_000);
    for (lost, open, reliable) in [
        (100, false, 100),
        (0, false, 0),
        (100, true, 100),
        (0, true, 0),
    ] {
        let mut sender = StreamSender::<_, Connection, TestCloseCause, LocalResetAt, _, _>::new(
            stream(),
            v(1000),
            SendComposition::new(
                OffsetMapStreamSendBuffer::<Bytes, _, _>::new(),
                FullCeilingAdmission::new(),
                PrefixKeepingTermination::new(ResetOnAbandonTermination::new(
                    ABANDON_CODE,
                    EXHAUSTED_CODE,
                )),
            ),
            Arc::clone(&connection),
        );
        sender
            .composition_mut()
            .termination
            .require_prefix(SUPPORT, v(100));
        sender.write(&mut source(300), &direct()).unwrap();
        for _ in 0..2 {
            sender.select(&DirectOnly, 100).unwrap();
        }
        sender.expose_usage_through(v(200)).unwrap();
        if !open {
            sender.reset_at(SUPPORT, CODE, v(250)).unwrap();
        }
        sender.on_data_lost(v(lost)..v(lost + 100));
        let expected = match (open, reliable) {
            (true, 0) => reset_state(EXHAUSTED_CODE, 200, EndSource::Policy),
            (true, _) => reset_at_state(EXHAUSTED_CODE, reliable, 200, EndSource::Policy),
            (false, _) => reset_at_state(CODE, reliable, 250, EndSource::Policy),
        };
        assert_eq!(
            sender.end_state(),
            expected,
            "lost from {lost}, open: {open}"
        );
    }
}
