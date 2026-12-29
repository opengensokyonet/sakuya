use super::*;
use core::task::Poll::{Pending, Ready};
use sakuya_stream_v1::connection::LayerEnd;
use sakuya_stream_v1::receive::ReceiveStreamState;
use sakuya_stream_v1::receive::peer::{
    OffsetProgress, PeerEnd, PeerReceiveResult as Outcome, PeerReceiveState as State,
    PeerReceiveTarget as Target,
    ResetWhen::{Any, OwedBelow},
};

#[test]
fn offset_waits_use_accounting_and_stop_at_the_final_size() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    assert_eq!(receiver.observe_peer(Target::FinalSize), Pending);
    assert_eq!(
        receiver.observe_peer(Target::Reset(OwedBelow(v(0)))),
        Ready(Ok(Outcome::Reset(None)))
    );
    receiver
        .on_stream_frame(stream(8, 2, false).lent(), &mut connection)
        .unwrap();
    assert_eq!(
        receiver.peer_receive_state(),
        Ok(State::Open {
            accounted_end: v(10)
        })
    );
    assert_eq!(
        receiver.observe_peer(Target::Beyond(v(9))),
        Ready(Ok(Outcome::Beyond(OffsetProgress::Reached(v(10)))))
    );
    assert_eq!(receiver.observe_peer(Target::Beyond(v(10))), Pending);
    receiver.abort_reading(c(1));
    assert_eq!(receiver.observe_peer(Target::Reset(Any)), Pending);
    assert_eq!(receiver.observe_peer(Target::FinalSize), Pending);
    receiver
        .on_stream_frame(stream(10, 0, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(
        receiver.observe_peer(Target::Beyond(v(10))),
        Ready(Ok(Outcome::Beyond(OffsetProgress::FinalSize(v(10)))))
    );
    assert_eq!(
        receiver.observe_peer(Target::FinalSize),
        Ready(Ok(Outcome::FinalSize(PeerEnd::Fin { final_size: v(10) })))
    );
    assert_eq!(receiver.observe_peer(Target::Reset(Any)), Pending);
    receiver.on_stop_sent().unwrap();
    assert_eq!(
        receiver.observe_peer(Target::Reset(Any)),
        Ready(Ok(Outcome::Reset(None)))
    );
    receiver
        .on_reset_stream(reset(2, 10), &mut connection)
        .unwrap();
    assert_eq!(
        receiver.peer_receive_state(),
        Ok(State::Fin { final_size: v(10) })
    );
    assert_eq!(receiver.delivered_end(), Ok(v(0)));
}

#[test]
fn a_new_stop_duty_cannot_reopen_a_frozen_direction() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver.reader_dropped();
    receiver
        .on_stream_frame(stream(10, 0, true).lent(), &mut connection)
        .unwrap();
    assert!(receiver.is_terminal());
    receiver.stop(c(4)).unwrap();
    assert!(!receiver.is_terminal());
    assert_eq!(
        receiver.observe_peer(Target::Reset(Any)),
        Ready(Ok(Outcome::Reset(None)))
    );
    receiver
        .on_reset_stream(reset(7, 10), &mut connection)
        .unwrap();
    assert_eq!(
        receiver.peer_receive_state(),
        Ok(State::Fin { final_size: v(10) })
    );
}

#[test]
fn suppressing_a_read_error_does_not_hide_the_peer_reset() {
    let (mut receiver, mut connection) = new_receiver(scripted(|event, _| match event {
        TerminationEvent::RemoteReset => {
            TerminationDecision::keep().with_reset_presentation(ResetPresentation::Suppress)
        }
        _ => TerminationDecision::keep(),
    }));
    receiver
        .on_reset_stream(reset(7, 0), &mut connection)
        .unwrap();
    assert_eq!(receiver.read_chunk(NonZeroUsize::MIN), Ok(ReadOutcome::End));
    assert_eq!(
        receiver.observe_peer(Target::Reset(Any)),
        Ready(Ok(Outcome::Reset(Some(RemoteReset {
            code: c(7),
            final_size: v(0)
        }))))
    );
}

#[test]
fn empty_fin_still_allows_a_reset_until_eof() {
    for read_first in [false, true] {
        let (mut receiver, mut connection) = new_receiver(keep_all());
        receiver
            .on_stream_frame(stream(0, 0, true).lent(), &mut connection)
            .unwrap();
        assert_eq!(receiver.observe_peer(Target::Reset(Any)), Pending);
        assert_eq!(
            receiver.observe_peer(Target::Reset(OwedBelow(v(1)))),
            Pending
        );
        assert_eq!(
            receiver.observe_peer(Target::Reset(OwedBelow(v(0)))),
            Ready(Ok(Outcome::Reset(None)))
        );
        if read_first {
            assert_eq!(receiver.read_chunk(NonZeroUsize::MIN), Ok(ReadOutcome::End));
            assert_eq!(receiver.receive_state(), ReceiveStreamState::DataRead);
            assert_eq!(
                receiver.observe_peer(Target::Reset(Any)),
                Ready(Ok(Outcome::Reset(None)))
            );
            receiver.abort_reading(c(4));
        }
        receiver
            .on_reset_stream(reset(3, 0), &mut connection)
            .unwrap();
        let reset_facts = RemoteReset {
            code: c(3),
            final_size: v(0),
        };
        assert_eq!(receiver.remote_reset(), Some(reset_facts));
        let expected = (!read_first).then_some(reset_facts);
        for when in [Any, OwedBelow(v(1))] {
            assert_eq!(
                receiver.observe_peer(Target::Reset(when)),
                Ready(Ok(Outcome::Reset(expected)))
            );
        }
        assert_eq!(
            receiver.peer_receive_state(),
            Ok(expected.map_or(State::Fin { final_size: v(0) }, State::Reset))
        );
        assert!(
            receiver
                .on_reset_stream(reset(3, 1), &mut connection)
                .is_err()
        );
        receiver.layer_ended(LayerEnd::ConnectionClosed(close_reason()));
        assert!(matches!(
            receiver.observe_peer(Target::Reset(OwedBelow(v(0)))),
            Ready(Err(_))
        ));
        assert!(receiver.peer_receive_state().is_err());
        assert!(receiver.delivered_end().is_err());
    }
}

#[test]
fn delivery_tracks_copies_chunks_and_skips_but_not_discarded_data() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 16, false).lent(), &mut connection)
        .unwrap();
    assert_eq!(receiver.delivered_end(), Ok(v(0)));
    let mut target = [0u8; 3];
    assert_eq!(
        receiver.read_into(&mut &mut target[..]),
        Ok(ReadOutcome::Data(NonZeroUsize::new(3).unwrap()))
    );
    assert_eq!(receiver.delivered_end(), Ok(v(3)));
    assert_eq!(
        receiver.read_chunk(NonZeroUsize::new(2).unwrap()),
        Ok(ReadOutcome::Data(data(3, 2)))
    );
    assert_eq!(receiver.delivered_end(), Ok(v(5)));
    // Skip uses an empty read for zero and discards a bounded chunk otherwise.
    let mut empty: &mut [u8] = &mut [];
    assert_eq!(receiver.read_into(&mut empty), Ok(ReadOutcome::NoProgress));
    assert_eq!(receiver.delivered_end(), Ok(v(5)));
    let ReadOutcome::Data(skipped) = receiver.read_chunk(NonZeroUsize::new(4).unwrap()).unwrap()
    else {
        panic!("missing skip chunk")
    };
    assert_eq!(skipped.len(), 4);
    assert_eq!(receiver.delivered_end(), Ok(v(9)));
    receiver.abort_reading(c(1));
    assert!(receiver.parts().buffer.is_destroyed());
    assert_eq!(receiver.delivered_end(), Ok(v(9)));
    receiver
        .on_reset_stream(reset(5, 20), &mut connection)
        .unwrap();
    assert_eq!(receiver.delivered_end(), Ok(v(9)));
    receiver.reader_dropped();
    assert_eq!(receiver.delivered_end(), Ok(v(9)));
}

#[test]
fn live_errors_preserve_committed_failures_and_exclude_dropped_access() {
    use sakuya_stream_v1::receive::read::LiveReadError;

    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_reset_stream(reset(3, 10), &mut connection)
        .unwrap();
    let error = receiver.read_chunk(NonZeroUsize::MIN).unwrap_err();
    assert_eq!(
        LiveReadError::try_from(error),
        Ok(LiveReadError::Reset {
            reset: RemoteReset {
                code: c(3),
                final_size: v(10)
            },
            complete: false,
        })
    );
    receiver.reader_dropped();
    let error = receiver.read_chunk(NonZeroUsize::MIN).unwrap_err();
    assert_eq!(error.to_string(), "cannot read from this stream receiver");
    let cause = core::error::Error::source(&error).unwrap();
    assert_eq!(
        cause.downcast_ref::<ReaderDroppedError>(),
        Some(&ReaderDroppedError)
    );
    assert_eq!(LiveReadError::try_from(error), Err(ReaderDroppedError));

    let (mut receiver, _) = new_receiver(keep_all());
    receiver.layer_ended(LayerEnd::ZeroRttRejected);
    let error = receiver.read_chunk(NonZeroUsize::MIN).unwrap_err();
    assert!(matches!(LiveReadError::try_from(error),
        Ok(LiveReadError::LayerEnded { source }) if source.end() == &LayerEnd::ZeroRttRejected));
}

#[cfg(feature = "reset_stream_at")]
mod reliable {
    use super::*;
    use crate::reset_stream_at::receive::ResetStreamAtReceiver;
    use sakuya_stream_reset_stream_at::receive::{OnResetStreamError, RemoteResetAt};
    use sakuya_stream_v1::receive::composition::ReceiveComposition;
    use sakuya_stream_v1::receive::flow_control::SlidingWindowAdvertisement;
    use sakuya_stream_v1::receive::test_support::stream_id;
    use sakuya_var_int::VarIntField;
    use sakuya_wire_reset_stream_at::ResetStreamAtFrame;

    type ReliableReceiver = StreamReceiver<
        ReceiveComposition<
            FragmentedStreamReceiveBuffer,
            SlidingWindowAdvertisement,
            FollowingTermination,
        >,
        TestCloseCause,
        RemoteResetAt,
    >;

    fn receiver() -> ReliableReceiver {
        StreamReceiver::new(
            ReceiveComposition::new(
                FragmentedStreamReceiveBuffer::new(),
                SlidingWindowAdvertisement::new(v(100)),
                FollowingTermination::new(c(10)),
            ),
            v(100),
        )
    }

    fn at(length: u32) -> ResetStreamAtFrame {
        ResetStreamAtFrame::new(
            stream_id(),
            VarIntField::shortest(c(7)),
            VarIntField::shortest(v(20)),
            VarIntField::shortest(v(length)),
        )
        .unwrap()
    }

    fn facts(length: u32) -> RemoteResetAt {
        RemoteResetAt::new(c(7), v(20), v(length)).unwrap()
    }

    #[test]
    fn any_reset_includes_the_largest_possible_owed_end() {
        let mut receiver = receiver();
        receiver.open_limit(VarInt::MAX);
        let mut connection = ConnectionReceiveFlowController::new(VarInt::MAX);
        let reset = RemoteResetAt::new(c(7), VarInt::MAX, VarInt::MAX).unwrap();
        receiver.on_remote_reset(reset, &mut connection).unwrap();
        assert_eq!(
            receiver.observe_peer(Target::Reset(Any)),
            Ready(Ok(Outcome::Reset(Some(reset))))
        );
        assert_eq!(
            receiver.observe_peer(Target::Reset(OwedBelow(VarInt::MAX))),
            Pending
        );
        assert_eq!(
            receiver.observe_peer(Target::Beyond(VarInt::MAX)),
            Ready(Ok(Outcome::Beyond(OffsetProgress::FinalSize(VarInt::MAX))))
        );
    }

    #[test]
    fn late_resets_after_eof_still_have_to_agree_on_the_code() {
        let mut receiver = receiver();
        let mut connection = ConnectionReceiveFlowController::new(v(100));
        receiver
            .on_stream_frame(stream(0, 20, true).lent(), &mut connection)
            .unwrap();
        assert_eq!(
            receiver.read_chunk(NonZeroUsize::MAX),
            Ok(ReadOutcome::Data(data(0, 20)))
        );
        assert_eq!(receiver.read_chunk(NonZeroUsize::MIN), Ok(ReadOutcome::End));
        receiver.on_reset_stream_at(at(8), &mut connection).unwrap();
        assert_eq!(
            receiver.peer_receive_state(),
            Ok(State::Fin { final_size: v(20) })
        );
        assert_eq!(
            receiver.observe_peer(Target::Reset(Any)),
            Ready(Ok(Outcome::Reset(None)))
        );
        assert!(matches!(
            receiver.on_reset_stream(reset(8, 20), &mut connection),
            Err(OnResetStreamError::ResetCodeChanged { .. })
        ));
    }

    #[test]
    fn equal_prefix_is_a_reset_but_only_strict_shrink_matches_a_threshold() {
        let mut receiver = receiver();
        let mut connection = ConnectionReceiveFlowController::new(v(100));
        receiver
            .on_stream_frame(stream(20, 0, true).lent(), &mut connection)
            .unwrap();
        assert_eq!(receiver.observe_peer(Target::Reset(Any)), Pending);
        for (length, expected, previous) in
            [(20, 20, 20), (8, 8, 20), (12, 8, 8), (8, 8, 8), (5, 5, 8)]
        {
            receiver
                .on_reset_stream_at(at(length), &mut connection)
                .unwrap();
            let reset = facts(expected);
            assert_eq!(receiver.peer_receive_state(), Ok(State::Reset(reset)));
            assert_eq!(
                receiver.observe_peer(Target::FinalSize),
                Ready(Ok(Outcome::FinalSize(PeerEnd::Reset(reset))))
            );
            assert_eq!(
                receiver.observe_peer(Target::Reset(Any)),
                Ready(Ok(Outcome::Reset(Some(reset))))
            );
            let hit = if expected < previous {
                Ready(Outcome::Reset(Some(reset)))
            } else {
                Pending
            };
            assert_eq!(
                receiver.observe_peer(Target::Reset(OwedBelow(v(previous)))),
                hit.map(Ok)
            );
        }
        let plain = RemoteResetAt::plain(c(7), v(20));
        for _ in 0..2 {
            receiver
                .on_reset_stream(reset(7, 20), &mut connection)
                .unwrap();
            receiver
                .on_stream_frame(stream(20, 0, true).lent(), &mut connection)
                .unwrap();
            assert_eq!(receiver.peer_receive_state(), Ok(State::Reset(plain)));
            assert_eq!(
                receiver.observe_peer(Target::Reset(OwedBelow(v(5)))),
                Ready(Ok(Outcome::Reset(Some(plain))))
            );
        }
    }

    #[test]
    fn data_read_from_reliable_reset_freezes_the_actual_reset() {
        for length in [0, 5] {
            let mut receiver = receiver();
            let mut connection = ConnectionReceiveFlowController::new(v(100));
            receiver
                .on_reset_stream_at(at(length), &mut connection)
                .unwrap();
            if length > 0 {
                receiver
                    .on_stream_frame(stream(0, length, false).lent(), &mut connection)
                    .unwrap();
                assert_eq!(
                    receiver.read_chunk(NonZeroUsize::MAX),
                    Ok(ReadOutcome::Data(data(0, length)))
                );
            }
            assert_eq!(
                receiver.read_chunk(NonZeroUsize::MAX),
                Err(ReadError::Reset {
                    reset: facts(length),
                    complete: false
                })
            );
            assert_eq!(receiver.receive_state(), ReceiveStreamState::DataRead);
            receiver
                .on_reset_stream(reset(7, 20), &mut connection)
                .unwrap();
            assert_eq!(
                receiver.remote_reset(),
                Some(RemoteResetAt::plain(c(7), v(20)))
            );
            assert_eq!(
                receiver.peer_receive_state(),
                Ok(State::Reset(facts(length)))
            );
            assert_eq!(
                receiver.observe_peer(Target::Reset(Any)),
                Ready(Ok(Outcome::Reset(Some(facts(length)))))
            );
            assert_eq!(
                receiver.observe_peer(Target::Reset(OwedBelow(v(length)))),
                Ready(Ok(Outcome::Reset(None)))
            );
            assert_eq!(receiver.delivered_end(), Ok(v(length)));
            assert!(matches!(
                receiver.on_reset_stream(reset(8, 20), &mut connection),
                Err(OnResetStreamError::ResetCodeChanged { .. })
            ));
        }
    }

    #[test]
    fn plain_after_zero_changes_protocol_kind_without_further_shrink() {
        let mut receiver = receiver();
        let mut connection = ConnectionReceiveFlowController::new(v(100));
        receiver.on_reset_stream_at(at(0), &mut connection).unwrap();
        assert_eq!(receiver.peer_receive_state(), Ok(State::Reset(facts(0))));
        receiver
            .on_reset_stream(reset(7, 20), &mut connection)
            .unwrap();
        assert_eq!(
            receiver.peer_receive_state(),
            Ok(State::Reset(RemoteResetAt::plain(c(7), v(20))))
        );
        assert_eq!(
            receiver.observe_peer(Target::Reset(OwedBelow(v(0)))),
            Ready(Ok(Outcome::Reset(None)))
        );
        assert!(matches!(
            receiver.read_chunk(NonZeroUsize::MIN),
            Err(ReadError::Reset { .. })
        ));
        assert_eq!(receiver.receive_state(), ReceiveStreamState::ResetRead);
    }
}
