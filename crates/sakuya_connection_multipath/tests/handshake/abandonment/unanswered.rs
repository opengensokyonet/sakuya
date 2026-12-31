//! The client's own PATH_ABANDON is acknowledged and the server does not
//! answer it: the policy decides once whether to keep the path or close
//! the connection (RFC 10069 §3.4).

use super::*;
use crate::client::{
    UnansweredAnswer, UnansweredAsked, answer_unanswered_abandon, take_unanswered_asked,
};

// The client's probe timeout now, the one a path without an active link
// path uses.
fn probe_timeout(pair: &mut Connected) -> Duration {
    use sakuya_connection::v1::driver_declarations::IdleTimeout;

    pair.client
        .operate(
            &sakuya_connection::kind::Open::<ClientChoices, Parts>::at(),
            |view| ViewField::<IdleTimeout<Duration>>::field(&view).probe_timeout(),
        )
        .unwrap()
        .expect("the connection is open")
}

// The client abandons prepared path one itself, with the policy answering
// `answer`, and the server acknowledges the frame without answering it.
// Return the instant of the decision, and the earliest close: three probe
// timeouts, as at the frame's only send, after that send (RFC 10069 §3.4).
fn acknowledged_unanswered(policy: UnansweredAnswer) -> (Connected, Duration, Duration) {
    let mut pair = with_reservation();
    let mut payload = Vec::new();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &payload);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, true, true));
    answer_unanswered_abandon(policy);
    request!(
        pair.client,
        sakuya_connection::kind::ConnectionRequest::AbandonPath {
            path: ADDITIONAL_PATH,
            error: APPLICATION_ABANDON_PATH,
        }
    );
    let sent = common::now();
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    assert_eq!(
        answer(&mut pair, ADDITIONAL_PATH),
        Some(Answering::InFlight)
    );
    let earliest = sent + probe_timeout(&mut pair) * 3;
    assert!(take_unanswered_asked().is_empty());
    advance_to(common::now() + ms(10));
    let at = common::now();
    acknowledge_path_zero(&mut pair, 1002);
    assert_eq!(answer(&mut pair, ADDITIONAL_PATH), None);
    (pair, at, earliest)
}

// What the policy was asked, once, at `at` for path one: the earliest
// close is `earliest`.
fn asked_once(at: Duration, earliest: Duration) {
    let asked = take_unanswered_asked();
    let [
        UnansweredAsked {
            path,
            error_code,
            earliest_after,
        },
    ] = asked[..]
    else {
        panic!("{asked:?}")
    };
    assert_eq!(path, ADDITIONAL_PATH);
    assert_eq!(error_code, APPLICATION_ABANDON_PATH);
    // Three probe timeouts from the frame's send, 10 ms before.
    assert_eq!(at + earliest_after, earliest);
}

// Poll each millisecond from the client's current instant through `until`,
// asserting that the connection stays open.
fn stays_open_through(pair: &mut Connected, until: Duration) {
    let mut at = common::now();
    while at < until {
        at += ms(1);
        advance_to(at);
        assert!(pair.client_outer.poll(&mut pair.client).is_pending());
        assert_open(pair);
    }
}

// Whether a 1-RTT packet from the `from`th sent packet on carries a
// CONNECTION_CLOSE with NO_ERROR, and none goes on path one.
fn closes_without_error(from: usize) -> bool {
    use core::marker::PhantomData;
    use nitori_driver::nitori_hetero::sum::Sum2;
    use sakuya_wire_v1::{
        encryption_level::EncryptionLevel,
        frame::{FrameRun, connection_close::CloseErrorCode, set::Frames},
    };

    let headers = common::events::sent_headers(Role::Client);
    let mut closes = Vec::new();
    for ((level, _, _, payload), header) in common::events::sent_details(Role::Client)
        .into_iter()
        .zip(headers)
        .skip(from)
    {
        if level != EncryptionLevel::OneRtt {
            continue;
        }
        let on_path_one = header[1..9] == [0x51; 8] || header[1..9] == [0x52; 8];
        for frame in Frames::new(&payload[..], PhantomData::<Parts>) {
            if let Sum2::V0(FrameRun::ConnectionClose(close)) = frame.unwrap() {
                closes.push((on_path_one, close.error_code()));
            }
        }
    }
    !closes.is_empty()
        && closes.iter().all(|(on_path_one, code)| {
            !on_path_one
                && matches!(code, CloseErrorCode::Transport { code, frame_type }
                    if code.get() == TransportErrorCode::NO_ERROR
                        && frame_type.get() == VarInt::ZERO)
        })
}

// The connection closes at `at`, not before, for the unanswered
// abandonment of path one, sending NO_ERROR on path zero.
fn closes_at(pair: &mut Connected, at: Duration) {
    stays_open_through(pair, at - ms(1));
    assert!(nodes(pair, ADDITIONAL_PATH).2);
    common::take_sent();
    let from = sent_count();
    advance_to(at);
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    let reason = reason(&mut pair.client.connection().borrow_mut());
    let Some(CloseReason::Local(cause)) = &reason else {
        panic!("{reason:?}")
    };
    let LocalCloseCause::Connection(error) = &**cause else {
        panic!("{cause:?}")
    };
    assert_eq!(error.code(), TransportErrorCode::NO_ERROR);
    assert_eq!(error.frame_type(), None);
    assert_eq!(
        error.to_string(),
        "the peer did not answer PATH_ABANDON for path 1"
    );
    assert!(
        closes_without_error(from),
        "the close went out on path zero"
    );
    assert!(!common::take_sent().is_empty());
}

// The default answer keeps path one's receive state: the connection stays
// open, and the server's later answer starts the retention without
// another question.
#[test]
fn an_unanswered_abandonment_keeps_the_path_by_default() {
    let (mut pair, at, earliest) = acknowledged_unanswered(UnansweredAnswer::Retain);
    asked_once(at, earliest);
    stays_open_through(&mut pair, earliest + ms(1000));
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, false, true));
    assert!(!retained(&mut pair, ADDITIONAL_PATH));
    acknowledge_path_zero(&mut pair, 1003);
    let mut payload = Vec::new();
    abandon(&mut payload);
    deliver(&mut pair, 1004, &payload);
    assert!(retained(&mut pair, ADDITIONAL_PATH));
    assert!(take_unanswered_asked().is_empty());
    assert_open(&mut pair);
}

// A close asked for before the earliest instant takes effect then.
#[test]
fn a_close_before_the_earliest_instant_waits_for_it() {
    let (mut pair, at, earliest) = acknowledged_unanswered(UnansweredAnswer::CloseNow);
    asked_once(at, earliest);
    closes_at(&mut pair, earliest);
}

// A close asked for after the earliest instant takes effect at its own.
#[test]
fn a_close_takes_effect_at_the_chosen_instant() {
    let (mut pair, at, earliest) =
        acknowledged_unanswered(UnansweredAnswer::CloseAfterEarliest(ms(30)));
    asked_once(at, earliest);
    closes_at(&mut pair, earliest + ms(30));
    assert!(take_unanswered_asked().is_empty());
}

// The server answers before the close: the close is cancelled.
#[test]
fn the_answer_before_the_close_cancels_it() {
    let (mut pair, at, earliest) = acknowledged_unanswered(UnansweredAnswer::CloseNow);
    asked_once(at, earliest);
    advance_to(earliest - ms(10));
    let mut payload = Vec::new();
    abandon(&mut payload);
    deliver(&mut pair, 1003, &payload);
    assert!(retained(&mut pair, ADDITIONAL_PATH));
    stays_open_through(&mut pair, earliest + ms(100));
    assert!(take_unanswered_asked().is_empty());
}

// The server abandons path one first: the client's PATH_ABANDON answers
// it, and its acknowledgment asks nothing.
#[test]
fn an_answer_to_the_peers_abandonment_asks_nothing() {
    let mut pair = with_reservation();
    let mut payload = Vec::new();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &payload);
    answer_unanswered_abandon(UnansweredAnswer::CloseNow);
    payload.clear();
    abandon(&mut payload);
    deliver(&mut pair, 1002, &payload);
    assert_eq!(
        answer(&mut pair, ADDITIONAL_PATH),
        Some(Answering::InFlight)
    );
    acknowledge_path_zero(&mut pair, 1003);
    assert_eq!(answer(&mut pair, ADDITIONAL_PATH), None);
    assert!(take_unanswered_asked().is_empty());
    stays_open_through(&mut pair, common::now() + ms(500));
}
