use core::{
    cell::Cell,
    future::{pending, poll_fn, ready},
    net::{SocketAddrV4, SocketAddrV6},
    pin::pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll, Waker},
};
use std::{sync::Arc, task::Wake};

use nitori_hetero::sum::Sum3;

use super::{
    Attempt, MigrationStatus, PreferredAddressFamilies, SocketAddr, Unavailable, connect_beside,
    first_beyond_this_host, search, while_current,
};

fn ipv4() -> SocketAddrV4 {
    "192.0.2.4:443".parse().unwrap()
}

fn ipv6() -> SocketAddrV6 {
    "[2001:db8::6]:443".parse().unwrap()
}

fn both() -> PreferredAddressFamilies {
    PreferredAddressFamilies::Both(ipv4(), ipv6())
}

fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn uses_the_active_transport_even_when_another_has_the_same_peer_type() {
    type Peer = Sum3<SocketAddr, u32, SocketAddr>;
    let target = SocketAddr::V4(ipv4());
    assert_eq!(
        connect_beside(&Peer::V2(ipv6().into()), target, Some),
        Some(Peer::V2(target))
    );
    assert_eq!(
        connect_beside(&Peer::V1(7), target, |_| -> Option<Peer> {
            panic!("no socket address in the active alternative")
        }),
        None
    );
}

#[derive(Default)]
struct Close {
    closed: Cell<bool>,
    on_close: Cell<Option<Waker>>,
}

impl Close {
    fn wait(&self) -> impl Future<Output = ()> {
        poll_fn(|cx| {
            if self.closed.get() {
                Poll::Ready(())
            } else {
                self.on_close.set(Some(cx.waker().clone()));
                Poll::Pending
            }
        })
    }

    fn signal(&self) {
        assert!(!self.closed.replace(true));
        self.on_close
            .take()
            .expect("registered before the attempt")
            .wake();
    }
}

#[derive(Default)]
struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[test]
fn close_wakes_the_search_and_wins_even_if_the_link_is_now_ready() {
    let close = Close::default();
    let polls = Cell::new(0);
    let attempt = poll_fn(|_| {
        polls.set(polls.get() + 1);
        if polls.get() > 1 {
            Poll::Ready(Ok::<_, !>(()))
        } else {
            Poll::Pending
        }
    });
    let mut search = pin!(while_current(attempt, async {
        close.wait().await;
        Ok::<_, !>(())
    }));
    let woken = Arc::new(Woken::default());
    let waker = Waker::from(Arc::clone(&woken));
    let mut cx = Context::from_waker(&waker);
    assert!(search.as_mut().poll(&mut cx).is_pending());
    assert_eq!(polls.get(), 1);
    assert!(!woken.0.load(Ordering::Relaxed));
    close.signal();
    assert!(woken.0.load(Ordering::Relaxed));
    assert_eq!(search.as_mut().poll(&mut cx), Poll::Ready(Ok(None)));
    assert_eq!(polls.get(), 1);
}

#[test]
fn a_decline_and_a_failure_are_distinct_and_tried_in_order() {
    let mut calls = 0;
    let result = poll_once(search(
        both(),
        |cx| cx.untried().next(),
        async |address| {
            calls += 1;
            Ok::<_, !>(Attempt::<_, ()>::Unavailable(
                address.is_ipv6().then_some(address.port()),
            ))
        },
    ));
    let Poll::Ready(Ok(outcome)) = result else {
        panic!("all attempts ready")
    };
    assert_eq!(calls, 2);
    assert_eq!(outcome.status, MigrationStatus::NoSelection);
    assert_eq!(
        outcome.unavailable,
        [
            Unavailable {
                address: ipv4().into(),
                error: None
            },
            Unavailable {
                address: ipv6().into(),
                error: Some(ipv6().port())
            },
        ]
    );
}

#[test]
fn invalid_or_repeated_choices_stop_even_after_an_immediate_refusal() {
    for (address, expected) in [(ipv4().into(), 1), ("192.0.2.4:444".parse().unwrap(), 0)] {
        let result = poll_once(search(
            both(),
            |_| Some(address),
            async |_| Ok::<_, !>(Attempt::<(), ()>::Unavailable(None)),
        ));
        let Poll::Ready(Ok(outcome)) = result else {
            panic!("all attempts ready")
        };
        assert_eq!(outcome.status, MigrationStatus::NoSelection);
        assert_eq!(outcome.unavailable.len(), expected);
    }
}

#[test]
fn success_preserves_the_first_error_and_stops_searching() {
    let result = poll_once(search(
        both(),
        |cx| cx.untried().last(),
        async |address| {
            Ok::<_, !>(if address.is_ipv6() {
                Attempt::Unavailable(Some("binding unavailable"))
            } else {
                Attempt::Submitted(42)
            })
        },
    ));
    let Poll::Ready(Ok(outcome)) = result else {
        panic!("all attempts ready")
    };
    assert_eq!(
        outcome.status,
        MigrationStatus::Submitted {
            address: ipv4().into(),
            probe: 42
        }
    );
    assert_eq!(
        outcome.unavailable,
        [Unavailable {
            address: ipv6().into(),
            error: Some("binding unavailable")
        },]
    );
}

#[test]
fn cancellation_releases_the_attempt_and_a_closed_connection_never_polls_it() {
    struct Guard<'a>(&'a Cell<bool>);
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    let dropped = Cell::new(false);
    let guard = Guard(&dropped);
    assert_eq!(
        poll_once(while_current(
            async move {
                let _guard = guard;
                pending::<()>().await
            },
            pending::<Result<(), !>>(),
        )),
        Poll::Pending
    );
    assert!(dropped.get());
    assert_eq!(
        poll_once(while_current(
            poll_fn(|_| -> Poll<()> { panic!("closed") }),
            ready(Ok::<_, !>(())),
        )),
        Poll::Ready(Ok(None))
    );
}

#[test]
fn the_recommended_policy_tries_the_addresses_of_a_preferred_address_in_order_each_once() {
    let ipv4 = "192.0.2.50:4433".parse::<SocketAddr>().unwrap();
    let ipv6 = "[2001:db8::50]:4433".parse::<SocketAddr>().unwrap();
    let (SocketAddr::V4(v4), SocketAddr::V6(v6)) = (ipv4, ipv6) else {
        unreachable!("one of each family")
    };
    let choose = |offered: PreferredAddressFamilies, failed: &[SocketAddr]| {
        first_beyond_this_host(&super::PreferredAddressContext::new(&offered, failed))
    };
    let both = PreferredAddressFamilies::Both(v4, v6);
    assert_eq!(choose(both, &[]), Some(ipv4));
    assert_eq!(choose(both, &[ipv4]), Some(ipv6));
    assert_eq!(choose(both, &[ipv4, ipv6]), None);
    assert_eq!(choose(PreferredAddressFamilies::Ipv6(v6), &[]), Some(ipv6));
    assert_eq!(choose(PreferredAddressFamilies::Ipv4(v4), &[ipv4]), None);
}

#[test]
fn the_recommended_policy_skips_addresses_of_the_host_itself() {
    let v4 = |address: &str| address.parse::<SocketAddrV4>().unwrap();
    let v6 = |address: &str| address.parse::<SocketAddrV6>().unwrap();
    let choose = |offered: PreferredAddressFamilies| {
        first_beyond_this_host(&super::PreferredAddressContext::new(&offered, &[]))
    };
    for here in ["127.0.0.1:443", "127.8.9.1:443", "0.0.0.0:443"] {
        assert_eq!(
            choose(PreferredAddressFamilies::Ipv4(v4(here))),
            None,
            "{here}"
        );
        assert_eq!(
            choose(PreferredAddressFamilies::Both(v4(here), ipv6())),
            Some(ipv6().into()),
            "{here}"
        );
    }
    for here in [
        "[::1]:443",
        "[::]:443",
        "[::ffff:127.0.0.1]:443",
        "[::ffff:0.0.0.0]:443",
    ] {
        assert_eq!(
            choose(PreferredAddressFamilies::Ipv6(v6(here))),
            None,
            "{here}"
        );
        assert_eq!(
            choose(PreferredAddressFamilies::Both(ipv4(), v6(here))),
            Some(ipv4().into()),
            "{here}"
        );
    }
}
