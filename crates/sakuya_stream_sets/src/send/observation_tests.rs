use super::test_support::{
    CODE, OTHER_CODE, close_reason, completing_sender, new_connection, send_end, v, write_all,
};
use core::task::Poll;
use sakuya_stream_v1::connection::{LayerEnd, LayerEndedError};
use sakuya_stream_v1::send::local_reset::LocalReset;
use sakuya_stream_v1::send::{ConfirmedEnd, SendProgress, SendTerminalState};

#[test]
fn first_confirmation_wins_and_late_stop_is_ignored() {
    use SendTerminalState::{DataRecvd, ResetRecvd};
    for (first, second, expected) in [
        (DataRecvd, ResetRecvd, ConfirmedEnd::Fin),
        (ResetRecvd, DataRecvd, ConfirmedEnd::Reset(CODE)),
    ] {
        let connection = new_connection(100);
        let mut sender = completing_sender::<LocalReset>(&connection, 100, 8);
        write_all(&mut sender, 8);
        assert_eq!(sender.send_progress(), Ok(SendProgress::Open));
        assert_eq!(sender.stopped(), Poll::Pending);
        sender.close().unwrap();
        let fixed = SendProgress::Fixed { final_size: v(8) };
        assert_eq!(sender.send_progress(), Ok(fixed));
        send_end(&mut sender);
        sender.reset(CODE).unwrap();
        assert_eq!(sender.send_progress(), Ok(fixed));
        send_end(&mut sender);
        assert_eq!(sender.stopped(), Poll::Pending);
        sender.enter_terminal_state(first).unwrap();
        let confirmed = SendProgress::Confirmed {
            final_size: v(8),
            end: expected,
        };
        assert_eq!(sender.send_progress(), Ok(confirmed));
        assert_eq!(sender.stopped(), Poll::Ready(Ok(None)));
        let events = sender.composition().termination.events.len();
        sender.on_stop_sending(OTHER_CODE);
        assert_eq!(sender.composition().termination.events.len(), events);
        assert_eq!(sender.stop_sending_code(), None);
        assert_eq!(sender.stopped(), Poll::Ready(Ok(None)));
        sender.enter_terminal_state(second).unwrap();
        assert_eq!(sender.send_progress(), Ok(confirmed));
    }
}

#[test]
fn stop_precedes_completion_but_layer_end_overrides_both() {
    let connection = new_connection(100);
    let mut sender = completing_sender::<LocalReset>(&connection, 100, 0);
    sender.on_stop_sending(CODE);
    sender.on_stop_sending(OTHER_CODE);
    assert_eq!(sender.composition().termination.events.len(), 2);
    assert_eq!(sender.stopped(), Poll::Ready(Ok(Some(CODE))));
    sender.close().unwrap();
    send_end(&mut sender);
    sender.reset(CODE).unwrap();
    // No reset was sent when the original FIN completed delivery.
    sender
        .enter_terminal_state(SendTerminalState::DataRecvd)
        .unwrap();
    assert_eq!(
        sender.send_progress(),
        Ok(SendProgress::Confirmed {
            final_size: v(0),
            end: ConfirmedEnd::Fin
        })
    );
    assert_eq!(sender.stopped(), Poll::Ready(Ok(Some(CODE))));
    let end = LayerEnd::ConnectionClosed(close_reason());
    sender.on_layer_ended(end.clone());
    assert_eq!(
        sender.stopped(),
        Poll::Ready(Err(LayerEndedError::new(end.clone())))
    );
    assert_eq!(sender.send_progress(), Err(LayerEndedError::new(end)));
}

#[cfg(feature = "reset_stream_at")]
#[test]
fn only_the_effective_reset_can_confirm_its_prefix() {
    use super::EnterTerminalStateError;
    use crate::reset_stream_at::send::ResetStreamAtSender;
    use sakuya_stream_reset_stream_at::send::{
        ConfirmedResetAt, LocalResetAt, PeerResetStreamAtSupport,
    };
    use sakuya_wire_reset_stream_at::ResetStreamAt;
    let support = PeerResetStreamAtSupport::from_peer_parameter(ResetStreamAt);
    for prefix in [Some(3), Some(0), None] {
        let connection = new_connection(100);
        let mut sender = completing_sender::<LocalResetAt>(&connection, 100, 8);
        write_all(&mut sender, 8);
        sender.close().unwrap();
        send_end(&mut sender);
        sender.reset_at(support, CODE, v(5)).unwrap();
        send_end(&mut sender);
        sender
            .reset_at(support, CODE, v(prefix.unwrap_or(0)))
            .unwrap();
        assert_eq!(
            sender.enter_terminal_state(SendTerminalState::DataRecvd),
            Err(EnterTerminalStateError::DataRecvdEndNotSent)
        );
        send_end(&mut sender);
        let (state, reset) = match prefix {
            Some(length) => (
                SendTerminalState::DataRecvd,
                ConfirmedResetAt::Reliable {
                    code: CODE,
                    reliable_size: v(length),
                },
            ),
            None => {
                sender.reset(CODE).unwrap();
                send_end(&mut sender);
                (SendTerminalState::ResetRecvd, ConfirmedResetAt::Plain(CODE))
            }
        };
        assert_eq!(
            sender.send_progress(),
            Ok(SendProgress::Fixed { final_size: v(8) })
        );
        sender.enter_terminal_state(state).unwrap();
        assert_eq!(
            sender.send_progress(),
            Ok(SendProgress::Confirmed {
                final_size: v(8),
                end: ConfirmedEnd::Reset(reset)
            })
        );
    }
}
