//! The same receiver across prereading, handover and later activation.

use core::{
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Waker},
};
use std::{sync::Arc, task::Wake};

use super::*;
use crate::v1::crypto::FirstFlightCrypto;

/// Counts its wakes.
#[derive(Default)]
struct Signal(AtomicUsize);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn preread_growth_keeps_the_same_initial_and_defers_the_next_buffer() {
    use CryptoLevel::{Handshake, Initial, OneRtt};
    BUILT.with(|count| count.set(0));
    let small = InitialWindow::check(4096, 0).unwrap();
    let mut capacities = CryptoReceiveCapacities::server_initial(small);
    let mut first = FirstFlightCrypto::<Counted>::new(&capacities);
    first.receive_frame(v(0), b"a").unwrap();
    first.receive_frame(v(2), b"c").unwrap();
    let mut bytes = Vec::new();
    assert_eq!(first.with_reader(|input| input.read_into(&mut bytes)), 1);
    assert!(
        first
            .ensure_initial_window(InitialWindow::check(5000, 4800).unwrap())
            .unwrap()
    );
    assert!(!first.ensure_initial_window(small).unwrap());
    first.receive_frame(v(5000), b"x").unwrap();
    let mut receiver = first.into_receiver(&mut capacities);
    assert_eq!(BUILT.with(Cell::get), 1);
    assert_eq!(capacities.capacity(Initial), Some(5000));
    assert_eq!(receiver.window_state(Handshake), CryptoWindowState::Pending);
    assert_eq!(receiver.window_state(OneRtt), CryptoWindowState::Refused);
    assert!(receiver.already_received(Initial, v(0), 1));
    receiver.receive_frame(Initial, v(1), b"b").unwrap();
    assert_eq!(receiver.read_into(&mut bytes), 2);
    assert_eq!(bytes, b"abc");
    receiver
        .enable_handshake(HandshakeWindow::check(4096, 0).unwrap())
        .unwrap();
    assert_eq!(
        receiver.move_input_to(Handshake),
        Err(CryptoLevelMoveError::UnreadBytes { level: Initial })
    );
    assert_eq!(BUILT.with(Cell::get), 2);
}

#[test]
fn installing_a_later_window_and_growing_initial_preserve_the_reader() {
    use CryptoLevel::{Handshake, Initial, OneRtt};
    BUILT.with(|count| count.set(0));
    let initial = InitialWindow::check(4096, 0).unwrap();
    let limits = CryptoReceiveCapacities::server_initial(initial);
    let mut r = CryptoReceiver::<Counted>::new(&limits);
    let signal = Arc::<Signal>::default();
    let task = Waker::from(Arc::clone(&signal));
    let mut cx = Context::from_waker(&task);
    let mut out = Vec::new();
    r.receive_frame(Initial, v(0), b"a").unwrap();
    assert_eq!(r.read_into(&mut out), 1);
    r.receive_frame(Initial, v(2), b"c").unwrap();
    assert!(r.poll_read(&mut cx, &mut out).is_pending());
    assert!(matches!(
        r.receive_frame(Handshake, v(0), b"ignored"),
        Err(CryptoFrameError::NotEnabled { source }) if source.level() == Handshake
    ));
    assert!(matches!(
        r.move_input_to(Handshake),
        Err(CryptoLevelMoveError::NotEnabled { source }) if source.level() == Handshake
    ));
    assert_eq!(r.reading(), Initial);
    assert_eq!(
        r.enable_one_rtt(OneRttWindow::check(8192, 0).unwrap()),
        Err(CryptoWindowError::Refused)
    );
    assert_eq!(BUILT.with(Cell::get), 1);
    let larger = InitialWindow::check(8192, 6000).unwrap();
    assert!(r.ensure_initial_window(larger).unwrap());
    assert!(!r.ensure_initial_window(initial).unwrap());
    assert_eq!(
        r.window_state(Initial),
        CryptoWindowState::Open { capacity: 8192 }
    );
    r.enable_handshake(HandshakeWindow::check(7000, 6000).unwrap())
        .unwrap();
    r.receive_frame(Handshake, v(1), b"s").unwrap();
    assert_eq!(signal.0.load(Ordering::Relaxed), 0);
    r.receive_frame(Initial, v(1), b"b").unwrap();
    assert_eq!(signal.0.load(Ordering::Relaxed), 1);
    assert_eq!(r.read_into(&mut out), 2);
    r.move_input_to(Handshake).unwrap();
    assert_eq!(r.window_state(Initial), CryptoWindowState::Left);
    assert_eq!(
        r.ensure_initial_window(larger),
        Err(CryptoWindowError::Left { level: Initial })
    );
    r.receive_frame(Initial, v(0), b"abc").unwrap();
    assert_eq!(
        r.receive_frame(Initial, v(3), b"x"),
        Err(CryptoFrameError::BeyondReceivedEnd { level: Initial })
    );
    r.receive_frame(Handshake, v(0), b"h").unwrap();
    assert_eq!(r.read_into(&mut out), 2);
    assert_eq!(out, b"abchs");
    r.receive_frame(OneRtt, v(0), b"").unwrap();
    assert_eq!(
        r.receive_frame(OneRtt, v(0), b"x"),
        Err(CryptoFrameError::Refused)
    );
    assert_eq!(BUILT.with(Cell::get), 2);
}

#[test]
fn all_at_once_windows_can_be_reused_but_not_replaced_or_reopened() {
    use CryptoLevel::{Handshake, OneRtt};
    BUILT.with(|count| count.set(0));
    let handshake = HandshakeWindow::check(6000, 0).unwrap();
    let tickets = OneRttWindow::check(7000, 0).unwrap();
    let limits = CryptoReceiveCapacities::client_windows(
        InitialWindow::check(4096, 0).unwrap(),
        handshake,
        tickets,
    );
    let mut r = CryptoReceiver::<Counted>::new(&limits);
    r.receive_frame(Handshake, v(1), b"b").unwrap();
    r.receive_frame(OneRtt, v(1), b"d").unwrap();
    r.enable_handshake(handshake).unwrap();
    r.enable_handshake(HandshakeWindow::check(4096, 0).unwrap())
        .unwrap();
    r.enable_one_rtt(OneRttWindow::check(4096, 0).unwrap())
        .unwrap();
    assert_eq!(
        r.window_state(Handshake),
        CryptoWindowState::Open { capacity: 6000 }
    );
    assert_eq!(
        r.window_state(OneRtt),
        CryptoWindowState::Open { capacity: 7000 }
    );
    let mut out = Vec::new();
    r.move_input_to(Handshake).unwrap();
    r.receive_frame(Handshake, v(0), b"a").unwrap();
    assert_eq!(r.read_into(&mut out), 2);
    r.move_input_to(OneRtt).unwrap();
    assert_eq!(
        r.enable_handshake(handshake),
        Err(CryptoWindowError::Left { level: Handshake })
    );
    r.enable_one_rtt(tickets).unwrap();
    r.receive_frame(OneRtt, v(0), b"c").unwrap();
    assert_eq!(r.read_into(&mut out), 2);
    assert_eq!(out, b"abcd");
    assert_eq!(BUILT.with(Cell::get), 3);
}

#[test]
fn client_settings_cannot_enlarge_a_server_preread_or_enable_tickets() {
    use CryptoLevel::{Handshake, Initial, OneRtt};
    let start = InitialWindow::check(4096, 0).unwrap();
    let larger = InitialWindow::check(8192, 0).unwrap();
    let tickets = OneRttWindow::check(9000, 0).unwrap();
    let handshake = HandshakeWindow::check(6000, 0).unwrap();
    for mut settings in [
        CryptoReceiveCapacities::client_initial(larger),
        CryptoReceiveCapacities::client_windows(larger, handshake, tickets),
    ] {
        let next = settings.window_state(Handshake);
        let mut first = FirstFlightCrypto::<Counted>::start(start);
        first.receive_frame(v(0), b"a").unwrap();
        let mut r = first.into_receiver(&mut settings);
        assert_eq!(settings.capacity(Initial), Some(4096));
        assert_eq!(settings.window_state(OneRtt), CryptoWindowState::Refused);
        assert_eq!(r.window_state(Handshake), next);
        assert_eq!(r.enable_one_rtt(tickets), Err(CryptoWindowError::Refused));
        assert_eq!(
            r.receive_frame(Initial, v(4096), b"x"),
            Err(CryptoFrameError::BufferExceeded { level: Initial })
        );
        assert!(r.ensure_initial_window(larger).unwrap());
        r.receive_frame(Initial, v(4096), b"x").unwrap();
        let mut bytes = Vec::new();
        assert_eq!(r.read_into(&mut bytes), 1);
        assert_eq!(bytes, b"a");
    }
}

#[test]
fn a_short_handshake_grant_leaves_the_client_free_to_retry() {
    use CryptoLevel::{Handshake, Initial};
    BUILT.with(|count| count.set(0));
    let limits = CryptoReceiveCapacities::client_initial_for(
        InitialWindow::check(4096, 0).unwrap(),
        6000,
        8000,
    );
    let mut r = CryptoReceiver::<Counted>::new(&limits);
    let short = HandshakeWindow::check(5999, 4096).unwrap();
    assert_eq!(
        r.enable_handshake(short),
        Err(CryptoWindowError::Insufficient {
            source: CryptoCapacityError {
                level: Handshake,
                capacity: 5999,
                minimum: 6000,
            },
        })
    );
    assert_eq!(r.reading(), Initial);
    assert_eq!(r.window_state(Handshake), CryptoWindowState::Pending);
    assert_eq!(BUILT.with(Cell::get), 1);
    r.enable_handshake(HandshakeWindow::check(6000, 6000).unwrap())
        .unwrap();
    assert_eq!(
        r.window_state(Handshake),
        CryptoWindowState::Open { capacity: 6000 }
    );
    assert_eq!(BUILT.with(Cell::get), 2);
}

#[test]
fn a_short_ticket_grant_keeps_the_handshake_buffer_and_allows_retry() {
    use CryptoLevel::{Handshake, OneRtt};
    BUILT.with(|count| count.set(0));
    let limits = CryptoReceiveCapacities::client_initial_for(
        InitialWindow::check(4096, 0).unwrap(),
        6000,
        8000,
    );
    let mut r = CryptoReceiver::<Counted>::new(&limits);
    r.enable_handshake(HandshakeWindow::check(6000, 6000).unwrap())
        .unwrap();
    r.move_input_to(Handshake).unwrap();
    r.receive_frame(Handshake, v(0), b"h").unwrap();
    let short = OneRttWindow::check(7999, 6000).unwrap();
    assert_eq!(
        r.enable_one_rtt(short),
        Err(CryptoWindowError::Insufficient {
            source: CryptoCapacityError {
                level: OneRtt,
                capacity: 7999,
                minimum: 8000,
            },
        })
    );
    assert_eq!(r.reading(), Handshake);
    assert_eq!(r.window_state(OneRtt), CryptoWindowState::Pending);
    assert_eq!(BUILT.with(Cell::get), 2);
    r.enable_one_rtt(OneRttWindow::check(8000, 8000).unwrap())
        .unwrap();
    assert_eq!(BUILT.with(Cell::get), 3);
    let mut bytes = Vec::new();
    assert_eq!(r.read_into(&mut bytes), 1);
    r.move_input_to(OneRtt).unwrap();
    r.receive_frame(OneRtt, v(0), b"t").unwrap();
    assert_eq!(r.read_into(&mut bytes), 1);
    assert_eq!(bytes, b"ht");
}

#[test]
fn preread_uses_the_final_servers_handshake_requirement() {
    use CryptoLevel::{Handshake, Initial, OneRtt};
    BUILT.with(|count| count.set(0));
    let initial = InitialWindow::check(4096, 0).unwrap();
    let before = CryptoReceiveCapacities::server_initial_for(initial, 5000);
    let mut first = FirstFlightCrypto::<Counted>::new(&before);
    first.receive_frame(v(0), b"a").unwrap();
    first.receive_frame(v(2), b"c").unwrap();
    let mut bytes = Vec::new();
    assert_eq!(first.with_reader(|input| input.read_into(&mut bytes)), 1);

    let mut selected = CryptoReceiveCapacities::server_initial_for(initial, 7000);
    let mut r = first.into_receiver(&mut selected);
    let short = HandshakeWindow::check(5000, 5000).unwrap();
    assert_eq!(
        r.enable_handshake(short),
        Err(CryptoWindowError::Insufficient {
            source: CryptoCapacityError {
                level: Handshake,
                capacity: 5000,
                minimum: 7000,
            },
        })
    );
    assert_eq!(r.window_state(Handshake), CryptoWindowState::Pending);
    assert_eq!(r.window_state(OneRtt), CryptoWindowState::Refused);
    assert_eq!(BUILT.with(Cell::get), 1);
    r.receive_frame(Initial, v(1), b"b").unwrap();
    assert_eq!(r.read_into(&mut bytes), 2);
    assert_eq!(bytes, b"abc");
    r.enable_handshake(HandshakeWindow::check(7000, 7000).unwrap())
        .unwrap();
    r.move_input_to(Handshake).unwrap();
    assert_eq!(BUILT.with(Cell::get), 2);
}

#[test]
fn checking_later_grants_does_not_open_buffers_or_waive_activation_order() {
    use CryptoLevel::{Handshake, OneRtt};
    BUILT.with(|count| count.set(0));
    let limits = CryptoReceiveCapacities::client_initial_for(
        InitialWindow::check(4096, 0).unwrap(),
        6000,
        8000,
    );
    let mut r = CryptoReceiver::<Counted>::new(&limits);
    let handshake = HandshakeWindow::check(6000, 0).unwrap();
    let tickets = OneRttWindow::check(8000, 0).unwrap();
    let short = HandshakeWindow::check(5999, 0).unwrap();
    assert_eq!(r.check_handshake_window(short), r.enable_handshake(short));
    assert!(matches!(
        r.check_one_rtt_window(OneRttWindow::check(7999, 0).unwrap()),
        Err(CryptoWindowError::Insufficient { source }) if source.level == OneRtt
            && source.minimum == 8000 && source.capacity == 7999
    ));
    r.check_handshake_window(handshake).unwrap();
    r.check_one_rtt_window(tickets).unwrap();
    assert_eq!(r.window_state(Handshake), CryptoWindowState::Pending);
    assert_eq!(r.window_state(OneRtt), CryptoWindowState::Pending);
    assert_eq!(BUILT.with(Cell::get), 1);
    assert!(matches!(
        r.enable_one_rtt(tickets),
        Err(CryptoWindowError::NotEnabled { .. })
    ));
    r.enable_handshake(handshake).unwrap();
    r.enable_one_rtt(tickets).unwrap();
    let larger = OneRttWindow::check(8001, 0).unwrap();
    // A larger grant is accepted, and the check itself raises nothing.
    r.check_one_rtt_window(larger).unwrap();
    assert_eq!(
        r.window_state(OneRtt),
        CryptoWindowState::Open { capacity: 8000 }
    );
}

/// A later window is raised with data in it: what lies ahead of a gap stays,
/// the read position too, and frames up to the new bound are taken.
#[test]
fn a_later_window_is_raised_with_data_and_a_gap_in_it() {
    use CryptoLevel::{Handshake, OneRtt};
    BUILT.with(|count| count.set(0));
    let limits = CryptoReceiveCapacities::client_windows(
        InitialWindow::check(4096, 0).unwrap(),
        HandshakeWindow::check(4096, 0).unwrap(),
        OneRttWindow::check(4096, 0).unwrap(),
    );
    let mut r = CryptoReceiver::<Counted>::new(&limits);
    let built = BUILT.with(Cell::get);
    let mut out = Vec::new();
    for level in [Handshake, OneRtt] {
        let signal = Arc::<Signal>::default();
        let task = Waker::from(Arc::clone(&signal));
        out.clear();
        r.move_input_to(level).unwrap();
        r.receive_frame(level, v(0), b"ab").unwrap();
        assert_eq!(r.read_into(&mut out), 2);
        let mut cx = Context::from_waker(&task);
        r.receive_frame(level, v(4096), b"xy").unwrap();
        assert_eq!(
            r.receive_frame(level, v(8000), b"z"),
            Err(CryptoFrameError::BufferExceeded { level })
        );
        assert!(r.poll_read(&mut cx, &mut out).is_pending());
        match level {
            Handshake => r.enable_handshake(HandshakeWindow::check(8192, 0).unwrap()),
            _ => r.enable_one_rtt(OneRttWindow::check(8192, 0).unwrap()),
        }
        .unwrap();
        assert_eq!(
            r.window_state(level),
            CryptoWindowState::Open { capacity: 8192 }
        );
        assert_eq!(signal.0.load(Ordering::Relaxed), 0);
        r.receive_frame(level, v(8000), b"z").unwrap();
        assert_eq!(signal.0.load(Ordering::Relaxed), 1, "the reader waits on");
        r.receive_frame(level, v(2), &[b'-'; 4094]).unwrap();
        r.receive_frame(level, v(4098), &[b'-'; 3902]).unwrap();
        assert_eq!(r.read_into(&mut out), 7999);
        assert_eq!(
            (&out[..3], &out[4095..4099], out[8000]),
            (&b"ab-"[..], &b"-xy-"[..], b'z')
        );
        assert_eq!(
            r.receive_frame(level, v(8001 + 8191), b"zz"),
            Err(CryptoFrameError::BufferExceeded { level })
        );
    }
    assert_eq!(BUILT.with(Cell::get), built, "the buffers are the same");
}
