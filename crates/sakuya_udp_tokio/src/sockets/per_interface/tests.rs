//! Bindings with a socket whose receives fail.

use core::{
    future::{Pending, pending},
    net::Ipv4Addr,
    time::Duration,
};
use std::{
    io::{self, Write},
    os::{fd::OwnedFd, unix::net::UnixDatagram},
};

use nitori_clock::MonotonicClock;
use nitori_clock_tokio::TokioClock;
use nix::{
    libc,
    sys::socket::{AddressFamily, SockFlag, SockType, socket},
};

use super::*;
use crate::{
    BindingEndedError, SocketFailedError, UdpBindingConfig, link::SystemError, network::Network,
    shared::Shared, sockets::LONGEST_REST,
};

/// A clock on which no sleep ends.
#[derive(Clone)]
struct Sleepless(TokioClock);

impl MonotonicClock for Sleepless {
    type Instant = <TokioClock as MonotonicClock>::Instant;
    type Sleep = Pending<()>;

    fn now(&self) -> Self::Instant {
        self.0.now()
    }

    fn checked_add(&self, at: Self::Instant, by: Duration) -> Option<Self::Instant> {
        self.0.checked_add(at, by)
    }

    fn sleep_until(&self, _at: Self::Instant) -> Self::Sleep {
        pending()
    }

    fn timer_granularity(&self) -> Duration {
        self.0.timer_granularity()
    }
}

/// `socket` as if it had been opened for UDP at `local`.
fn opened(socket: OwnedFd, local: SocketAddr) -> sys::Opened {
    sys::Opened {
        socket: std::net::UdpSocket::from(socket),
        local,
        limits: SendLimits {
            no_fragment_v4: true,
            no_fragment_v6: false,
            send_buffer: None,
        },
    }
}

/// What a binding shares that has `all`, the first at the address of the binding.
/// Nothing tells one that came on an interface from the others.
fn shared_with<C: MonotonicClock>(all: Vec<sys::Opened>, clock: C) -> Arc<Shared<C>> {
    let ready = Arc::<Ready>::default();
    let (bound, limits) = (all[0].local, all[0].limits);
    let by_interface = (1..).zip(all).map(|(number, opened)| {
        let socket = Socket::new(opened, &ready).unwrap();
        socket.wait_for_more().unwrap();
        (InterfaceIndex::new(number).unwrap(), socket)
    });
    let sockets = Sockets {
        bound,
        limits,
        layout: Layout::PerInterface { dual_stack: false },
        by_interface: Mutex::new(by_interface.collect()),
        ready,
        runtime: Handle::current(),
    };
    let coverage = Coverage {
        tie: Tie::Host,
        versions: IpVersions::V4,
    };
    Arc::new(Shared::new(
        sockets,
        UdpBindingConfig::default(),
        clock,
        Arc::new(Network::open().unwrap()),
        coverage,
    ))
}

const LOCAL: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 4433);

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
        .block_on(test);
}

#[test]
fn a_receive_that_fails_for_good_ends_the_binding() {
    run(async {
        // The end of a pipe can be waited for, but nothing receives from it as
        // from a socket.
        let (reader, mut writer) = io::pipe().unwrap();
        rustix::io::ioctl_fionbio(&reader, true).unwrap();
        writer.write_all(b"readable").unwrap();
        let shared = shared_with(vec![opened(reader.into(), LOCAL.into())], TokioClock);

        tokio::time::timeout(Duration::from_secs(5), shared.read(None))
            .await
            .expect("the reader gives up");

        let error = io::Error::from_raw_os_error(libc::ENOTSOCK);
        let failure = BindingEndedError::SocketFailed {
            source: SocketFailedError {
                source: SystemError::of_socket(&error),
            },
        };
        assert_eq!(shared.end.get(), Some(&failure));
    });
}

/// A stream socket that is not connected, and says so of each receive.
fn unconnected() -> sys::Opened {
    let flags = SockFlag::SOCK_NONBLOCK;
    let fails = socket(AddressFamily::Inet, SockType::Stream, flags, None).unwrap();
    opened(fails, LOCAL.into())
}

#[test]
fn a_socket_whose_receive_failed_for_now_is_not_read_until_it_has_rested() {
    run(async {
        let shared = shared_with(vec![unconnected()], TokioClock);
        shared.sockets.ready.readable().await;
        // It rests for 1, 2, 4 ms and so on, up to 100 ms.
        let read = tokio::time::timeout(Duration::from_secs(1), shared.read(None));
        assert!(read.await.is_err(), "it never has anything");
        let sockets = lock(&shared.sockets.by_interface);
        let socket = sockets.values().next().unwrap();
        assert_eq!(socket.rest_after_failure(), LONGEST_REST);
        assert!(shared.sockets.ready.take_ready().is_none());
    });
}

#[test]
fn a_socket_whose_receives_fail_for_now_does_not_hold_up_the_others() {
    run(async {
        let works = sys::open(&SocketRequest {
            address: (Ipv4Addr::LOCALHOST, 0).into(),
            dual_stack: false,
            device: None,
        })
        .unwrap();
        let to = works.local;
        let clock = Sleepless(TokioClock);
        let shared = shared_with(vec![works, unconnected()], clock);
        // The one that fails comes first.
        shared.sockets.ready.readable().await;
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.send_to(b"one", to).unwrap();

        tokio::time::timeout(Duration::from_secs(5), shared.read(None))
            .await
            .expect("the other one is read");
        assert_eq!(shared.demux().unaccepted.len(), 1);
    });
}

#[test]
fn after_a_datagram_that_is_too_large_the_next_is_received_at_once() {
    run(async {
        // UDP has none that is larger than a receive takes.
        let (reader, writer) = UnixDatagram::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let left = reader.try_clone().unwrap();
        let large = vec![0; sys::RECEIVE_SIZE + 1];
        for _ in 0..2 {
            writer.send(&large).unwrap();
        }
        let opened = opened(reader.into(), LOCAL.into());
        let shared = shared_with(vec![opened], Sleepless(TokioClock));

        let read = tokio::time::timeout(Duration::from_millis(100), shared.read(None));
        assert!(read.await.is_err(), "it waits for more");
        let error = left.recv(&mut [0]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(shared.end.get().is_none());
    });
}
