//! The client opens a path through its connection handle: over a link it
//! names, with the path ID the connection chooses, at once or once the
//! server allows another path (RFC 10069 §3.1).

use super::*;
use core::task::Poll;
use sakuya_connection_multipath::paths::budget::PathBudget;
use sakuya_wire_multipath::transport_parameter::InitialMaxPathId;

// The client challenges the server's address on the new path with a
// datagram expanded to 1200 bytes; the server's response validates both
// the address and the minimum (RFC 9000 §8.2, §14; RFC 10069 §3.1). With
// path zero abandoned, a request and its answer can only go over path one.
#[test]
fn incompatible_link_preserves_path_one_for_clear_bidirectional_data() {
    run(async {
        let ends = Ends::start(paths()).await;
        let (binding, driver) = ends
            .client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let incompatible = ends.client_link(&binding, ends.address).await;
        watch_last_link(pin!(driver), &ends, incompatible, false, Entry::Open);
        let (link, relay) = ends.relayed_link().await;
        let path = ends
            .client_conn
            .try_open_path(link)
            .expect("path one opens at once");
        assert_eq!(path.id(), EXTRA);
        within("path one is validated", path.validated())
            .await
            .expect("path one is validated");

        assert!(relay.up().iter().all(|wire| wire[0] & 0x40 == 0));
        assert!(relay.down().iter().all(|(wire, _)| wire[0] & 0x40 == 0));
        let up = read_up(&ends.server_state, &relay.up());
        let first = up.first().expect("the client sent on path one");
        assert_eq!(first.path, EXTRA);
        assert!(first.frames.contains(&Seen::PathChallenge), "{first:?}");
        assert!(first.len >= 1200, "the challenge was expanded: {first:?}");
        let down = read_down(&ends.client_state, &relay.down());
        assert!(
            down.iter().any(|(read, via)| *via == Via::Near
                && read.path == EXTRA
                && read.frames.contains(&Seen::PathResponse)),
            "{down:?}"
        );
        assert_eq!(
            client_links(&ends.client_state, EXTRA)
                .iter()
                .map(|link| (link.peer, link.role, link.validation))
                .collect::<Vec<_>>(),
            [(
                relay.near,
                LinkPathRoleKind::Active,
                AddressValidation::Validated
            )]
        );

        ends.client_conn
            .abandon_path(PathId::ZERO, APPLICATION_ABANDON_PATH);
        within(
            "the client stops sending on path zero",
            ends.client_conn.path_sending_stopped(PathId::ZERO),
        )
        .await;
        ends.exchange().await;
        assert!(relay.up().iter().all(|wire| wire[0] & 0x40 == 0));
        assert!(relay.down().iter().all(|(wire, _)| wire[0] & 0x40 == 0));
        let up = read_up(&ends.server_state, &relay.up());
        assert!(has(&up, EXTRA, Seen::Stream), "{up:?}");
        let down = read_down(&ends.client_state, &relay.down())
            .into_iter()
            .map(|(read, _)| read)
            .collect::<Vec<_>>();
        assert!(has(&down, EXTRA, Seen::Stream), "{down:?}");
    });
}

// The server allows the client paths zero and one only: an open of a
// further path waits, the client tells the server it is blocked, and the
// server allows one more path, which the open then takes.
#[test]
fn an_open_waits_until_the_server_allows_another_path() {
    run(async {
        let limited = MultipathConnectionArgs {
            budget: Some(
                PathBudget::new(
                    NonZeroU64::new(3).unwrap(),
                    Some(InitialMaxPathId::new(EXTRA)),
                )
                .unwrap(),
            ),
            policy: OnePathAtATime,
        };
        let ends = Ends::start(limited).await;
        let (link, _relay) = ends.relayed_link().await;
        let first = ends
            .client_conn
            .try_open_path(link)
            .expect("path one opens at once");
        assert_eq!(first.id(), EXTRA);

        let (link, _second_relay) = ends.relayed_link().await;
        let mut open = pin!(ends.client_conn.open_path(link));
        let waited = core::future::poll_fn(|cx| Poll::Ready(open.as_mut().poll(cx))).await;
        assert!(waited.is_pending(), "the server allows no third path yet");
        let second = within("the server allows a third path", open)
            .await
            .expect("the open takes the path the server allowed");
        assert_eq!(second.id(), CARRIER);
    });
}

// Once path one is validated beside path zero, both of the client's link
// paths are active: the room of a datagram's frames for any active link
// path is the larger of their rooms, each read from its own components.
#[test]
fn two_active_link_paths_answer_with_the_larger_room() {
    use sakuya_connection::{
        kind::Established,
        send_strategy::{AnyActiveLinkPath, LinkPathRoleKind, datagram_room::LinkPathDatagramRoom},
        v1::datagram_room::{DatagramRoomNeeds, LendDatagramRoom},
    };
    type Composition = ClientComposition;
    type Needs = DatagramRoomNeeds<ClientChoices, Parts, List![]>;
    run(async {
        let ends = Ends::start(paths()).await;
        let (link, _relay) = ends.relayed_link().await;
        let path = ends
            .client_conn
            .try_open_path(link)
            .expect("path one opens at once");
        within("path one is validated", path.validated())
            .await
            .expect("path one is validated");

        let lent = ends.client_state.borrow_mut().lend::<_, Needs, _>(
            &Established::<ClientChoices, Parts>::at(),
            |view| {
                <Composition as LendDatagramRoom<ClientChoices, Parts, List![]>>::lend_datagram_rooms(
                    view,
                    |_| (),
                    |_, rooms| rooms.to_vec(),
                )
            },
        );
        let Ok(Some(((), rooms))) = lent else {
            panic!("the established layer is lent: {lent:?}");
        };
        let lent_answer = ends.client_state.borrow_mut().lend::<_, Needs, _>(
            &Established::<ClientChoices, Parts>::at(),
            |view| {
                <Composition as LendDatagramRoom<ClientChoices, Parts, List![]>>::answer_datagram_room(
                    view,
                    |_| (),
                    &AnyActiveLinkPath,
                )
            },
        );
        let Ok(Some(((), answer))) = lent_answer else {
            panic!("the established layer is lent: {lent_answer:?}");
        };
        let mut active = rooms
            .iter()
            .filter(|room| room.role == LinkPathRoleKind::Active)
            .map(|LinkPathDatagramRoom { link_path, .. }| link_path.path)
            .collect::<Vec<_>>();
        active.sort();
        assert_eq!(active, [PathId::ZERO, EXTRA], "{rooms:?}");
        assert!(
            rooms.iter().all(|room| room.frame_room >= 1171),
            "{rooms:?}"
        );
        assert_eq!(
            answer,
            rooms.iter().map(|room| room.frame_room).max(),
            "{rooms:?}"
        );
    });
}

enum Entry<'a> {
    Open,
    Probe,
    Running(
        &'a mut v1::continuation::Running<
            sakuya_connection::shared::SharedConnectionDriver<Rc<RefCell<ClientDriver>>>,
        >,
    ),
}

// Poll the binding directly so the last EndpointLink use synchronously
// reenters the same connection from the receive loop's waker.
fn watch_last_link<F: std::future::Future>(
    mut driver: std::pin::Pin<&mut F>,
    ends: &Ends,
    link: LinkOf<Udp>,
    panic_on_wake: bool,
    entry: Entry<'_>,
) {
    use sakuya_connection_multipath::application::TryOpenPathError;
    use std::{
        cell::Cell,
        task::{Context, Wake, Waker},
    };
    thread_local! {
        static OWNER: RefCell<Option<Rc<RefCell<ClientDriver>>>> = const {RefCell::new(None)};
        static WOKE: Cell<bool> = const {Cell::new(false)};
    }
    struct Reenter(bool);
    impl Wake for Reenter {
        fn wake(self: Arc<Self>) {
            OWNER.with_borrow(|owner| {
                if let Some(owner) = owner {
                    let _driver = owner
                        .try_borrow_mut()
                        .expect("link wake inside connection loan");
                    WOKE.set(true);
                    if self.0 {
                        std::panic::panic_any(71_u8);
                    }
                }
            });
        }
    }
    let waker = Waker::from(Arc::new(Reenter(panic_on_wake)));
    let mut cx = Context::from_waker(&waker);
    assert!(driver.as_mut().poll(&mut cx).is_pending());
    OWNER.set(Some(ends.client_state.clone()));
    WOKE.set(false);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !matches!(entry, Entry::Open) {
            use sakuya_connection::{
                composition::__private::nitori_driver::need::Cap,
                v1::application_handles::{
                    atomic_caps::{ProbeLinkPathCap, ProbeLinkPathError},
                    entry::ConnectionLoan,
                },
            };
            type Probe = Cap<ProbeLinkPathCap<ClientChoices, Parts>>;
            let result = if let Entry::Running(running) = entry {
                running.with_driver(|driver| {
                    driver
                        .lend::<Connection<ClientChoices, Parts>, Probe, _>(
                            &KeyAddress::here(),
                            |guard| guard.probe_and_switch(PathId::ZERO, link),
                        )
                        .unwrap()
                        .unwrap()
                })
            } else {
                ends.client_conn.lend_connection::<Probe, (), _>(|loan| {
                    let ConnectionLoan::Live(guard) = loan else {
                        panic!("live connection")
                    };
                    guard.probe_and_switch(PathId::ZERO, link)
                })
            };
            assert!(matches!(
                result,
                Err(ProbeLinkPathError::IncompatibleQuicBit { .. })
            ));
        } else {
            assert!(matches!(
                ends.client_conn.try_open_path(link),
                Err(TryOpenPathError::IncompatibleQuicBit { .. })
            ));
        }
    }));
    OWNER.set(None);
    if panic_on_wake {
        let Err(payload) = result else {
            panic!("expected reentrant wake")
        };
        assert_eq!(payload.downcast_ref::<u8>(), Some(&71));
    } else {
        result.unwrap();
    }
    assert!(WOKE.get(), "the final use must wake the binding");
    assert!(driver.as_mut().poll(&mut cx).is_pending());
}

#[test]
fn last_link_wake_can_unwind_without_consuming_a_path_or_poisoning_the_connection() {
    run(async {
        let ends = Ends::start(paths()).await;
        let (binding, driver) = ends
            .client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let link = ends.client_link(&binding, ends.address).await;
        watch_last_link(pin!(driver), &ends, link, true, Entry::Open);
        let (link, _relay) = ends.relayed_link().await;
        let path = ends
            .client_conn
            .try_open_path(link)
            .expect("path remains available");
        assert_eq!(path.id(), EXTRA);
        within("path validates after unwind", path.validated())
            .await
            .unwrap();
        ends.exchange().await;
    });
}

#[test]
fn rejected_probe_guard_releases_last_link_after_connection_loan() {
    run(async {
        let ends = Ends::start(paths()).await;
        let (binding, driver) = ends
            .client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let link = ends.client_link(&binding, ends.address).await;
        watch_last_link(pin!(driver), &ends, link, false, Entry::Probe);
        ends.exchange().await;
    });
}

#[test]
fn running_releases_rejected_probe_after_unlock_even_when_wake_panics() {
    run(async {
        let ends = Ends::start(paths()).await;
        let mut running = v1::continuation::Running::new(
            sakuya_connection::shared::SharedConnectionDriver::new(ends.client_state.clone()),
        );
        for panic_on_wake in [false, true] {
            let (binding, driver) = ends
                .client
                .add_connect_only_binding(bind(), BindingDeclarations::default())
                .unwrap();
            let link = ends.client_link(&binding, ends.address).await;
            watch_last_link(
                pin!(driver),
                &ends,
                link,
                panic_on_wake,
                Entry::Running(&mut running),
            );
            ends.exchange().await;
        }
    });
}

mod wrapping_udp {
    use super::*;
    use sakuya_connection::protocol::{QuicBitLink, QuicBitState};
    use sakuya_link::{ArrivalFacts, ConnectingLinkBinding, Link};

    type UdpTransport = UdpLink<TokioClock>;
    use crate::first_byte::{Explicit, Multiplexed};
    fn check<L: Link<Instant = <UdpTransport as Link>::Instant> + 'static>(
        ends: &Ends,
        link: L,
        allowed: bool,
    ) {
        use nitori_clock::MonotonicClock;
        assert_eq!(
            QuicBitState::<Parts>::check_initial(true, &link).is_ok(),
            allowed
        );
        let active = QuicBitLink::new(link.clone());
        let arrival = ArrivalFacts::new(link.clone(), TokioClock.now(), None);
        ends.client_state
            .borrow_mut()
            .operate(&KeyAddress::here(), |view| {
                let state = ViewField::<QuicBitState<Parts>>::field(&view);
                assert_eq!(state.check_capability(&active).is_ok(), allowed);
                assert_eq!(state.check_arrival(&arrival).is_ok(), allowed);
                assert_eq!(
                    state.check_capability(&QuicBitLink::admitted(link)).is_ok(),
                    allowed
                );
            })
            .unwrap()
            .unwrap();
    }

    #[test]
    fn udp_identity_does_not_grant_first_byte_permission() {
        run(async {
            let ends = Ends::start(paths()).await;
            let binding = bind();
            let link = binding.connect(ends.address).await.unwrap();
            assert!(link.allows_any_first_byte());
            check(&ends, link.clone(), true);
            check(&ends, Multiplexed(link.clone()), false);
            check(&ends, Explicit(link), false);
        });
    }
}
