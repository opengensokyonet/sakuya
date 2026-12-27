use core::{
    future::{Future, poll_fn},
    task::Waker,
    time::Duration,
};
use std::{
    io::IoSlice,
    net::{Ipv4Addr, Ipv6Addr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Instant,
};

use nix::net::if_::if_nametoindex;
use sakuya_link::EcnCodepoint;
use tokio::time::timeout;

use super::*;

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
        .block_on(test);
}

fn loopback() -> [SocketAddr; 2] {
    [
        (Ipv4Addr::LOCALHOST, 0).into(),
        (Ipv6Addr::LOCALHOST, 0).into(),
    ]
}

/// A socket on the runtime, which knows that it has room to send, with the address
/// it is bound to and its limits.
async fn open(address: SocketAddr) -> (IoSocket, SocketAddr, SendLimits) {
    let opened = open_at(address).unwrap();
    let (local, limits) = (opened.local, opened.limits);
    let socket = IoSocket::from_std(opened.socket).unwrap();
    socket.writable().await.unwrap();
    (socket, local, limits)
}

/// Receives the next datagram; its bytes and what the kernel said of it.
async fn receive(socket: &IoSocket) -> (Vec<u8>, Received) {
    let mut buffer = vec![0; 1 << 16];
    let mut control = ControlSpace::default();
    let next = async {
        loop {
            poll_fn(|cx| socket.poll_recv_ready(cx)).await.unwrap();
            match socket.try_receive(&mut buffer, &mut control) {
                Ok(received) => return received,
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock),
            }
        }
    };
    let received = timeout(Duration::from_secs(10), next)
        .await
        .expect("a datagram arrives");
    buffer.truncate(received.len);
    (buffer, received)
}

fn send(socket: &IoSocket, peer: SocketAddr, ecn: Option<u8>, payload: &[u8]) -> io::Result<()> {
    socket.try_send(&Send {
        payloads: &[IoSlice::new(payload)],
        peer,
        ecn,
        segment: None,
    })
}

#[test]
fn each_error_code_of_a_receive_or_send_has_its_meaning_and_the_rest_pass() {
    let known = [
        (libc::EINTR, Failure::Interrupted),
        (libc::EINVAL, Failure::SendOption),
        (libc::EMSGSIZE, Failure::TooLarge),
        (libc::EADDRNOTAVAIL, Failure::AddressGone),
        (libc::EBADF, Failure::Fatal),
        (libc::ENOTSOCK, Failure::Fatal),
        (libc::EFAULT, Failure::Fatal),
        (libc::EOPNOTSUPP, Failure::Fatal),
        // These are among the rest, and must not end a binding.
        (libc::EPERM, Failure::Passing),
        (libc::EIO, Failure::Passing),
        (libc::ENXIO, Failure::Passing),
        (libc::EACCES, Failure::Passing),
        (libc::EPIPE, Failure::Passing),
        (libc::ENETDOWN, Failure::Passing),
        (libc::ENETUNREACH, Failure::Passing),
        (libc::ENOBUFS, Failure::Passing),
        (libc::EHOSTUNREACH, Failure::Passing),
    ];
    for code in 1..=libc::ELAST {
        let expected = known
            .iter()
            .find(|(of, _)| *of == code)
            .map_or(Failure::Passing, |(_, failure)| *failure);
        let error = io::Error::from_raw_os_error(code);
        assert_eq!(failure(&error), expected, "{error}");
    }
}

#[test]
fn an_error_without_a_code_does_not_end_the_socket() {
    assert_eq!(failure(&io::Error::other("no code")), Failure::Passing);
}

#[test]
fn a_socket_read_empty_waits_for_more() {
    run(async {
        for address in loopback() {
            let (socket, local, _) = open(address).await;
            let peer = std::net::UdpSocket::bind(address).unwrap();
            peer.send_to(b"one", local).unwrap();
            assert_eq!(receive(&socket).await.0, b"one");

            let mut buffer = [0; 16];
            let empty = socket.try_receive(&mut buffer, &mut ControlSpace::default());
            let error = empty.err().expect("there is no other");
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(socket.poll_recv_ready(&mut cx).is_pending());
        }
    });
}

#[test]
fn an_address_that_is_taken_and_one_that_is_not_there_are_told_apart() {
    for address in loopback() {
        let opened = open_at(address).unwrap();
        assert_ne!(opened.local.port(), 0);
        let again = open_at(opened.local);
        assert!(matches!(
            again,
            Err(BindError::PortInUse { address }) if address == opened.local
        ));
    }
    // Of ranges for documentation, which no host has.
    for absent in ["192.0.2.5:0", "[2001:db8::5]:0"] {
        let absent: SocketAddr = absent.parse().unwrap();
        assert!(matches!(
            open_at(absent),
            Err(BindError::AddressNotLocal { address }) if address == absent.ip()
        ));
    }
}

#[test]
fn a_datagram_says_where_it_came_from_and_where_it_arrived() {
    run(async {
        let interface = InterfaceIndex::new(if_nametoindex("lo0").unwrap());
        for address in loopback() {
            let (from, peer, _) = open(address).await;
            let (to, local, _) = open(address).await;
            send(&from, local, None, b"hello").unwrap();
            let (payload, received) = receive(&to).await;
            assert_eq!(payload, b"hello");
            assert_eq!(received.stride, received.len);
            assert_eq!(received.peer, peer);
            let arrival = interface.map(|interface| (local.ip(), interface));
            assert_eq!(received.arrival, arrival);
            assert!(!received.to_group);
        }
    });
}

#[test]
fn the_largest_datagram_goes_out_whole_and_a_larger_one_is_too_large() {
    run(async {
        for address in loopback() {
            let (socket, local, limits) = open(address).await;
            let largest = limits.largest_unfragmented(address.ip()).unwrap();
            let payload = vec![7; largest + 1];
            for ecn in [None, Some(0b10)] {
                send(&socket, local, ecn, &payload[..largest]).unwrap();
                let (received, _) = receive(&socket).await;
                assert_eq!(received.len(), largest);
            }
            let error = send(&socket, local, None, &payload).unwrap_err();
            assert_eq!(failure(&error), Failure::TooLarge, "{error}");
        }
    });
}

#[derive(Default)]
struct Senders {
    stop: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<io::Result<()>>>,
}

impl Senders {
    fn finish(&mut self) -> io::Result<()> {
        self.stop.store(true, Ordering::Relaxed);
        let mut result = Ok(());
        for handle in self.threads.drain(..) {
            let sent = handle
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("sender panicked")));
            result = result.and(sent);
        }
        result
    }
}

impl Drop for Senders {
    fn drop(&mut self) {
        if let Err(error) = self.finish() {
            eprintln!("sender failed during cleanup: {error}");
        }
    }
}

/// Two threads send through one socket, one with a mark and one without. The mark
/// is a setting of the socket, so one of them could send with that of the other.
#[test]
fn each_datagram_has_its_own_mark_when_two_threads_send_through_one_socket() {
    const EACH: usize = 500;

    run(async {
        for address in loopback() {
            let (from, _, _) = open(address).await;
            let from = Arc::new(from);
            let (to, local, _) = open(address).await;
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut senders = Senders::default();
            for (ecn, payload) in [(None, b"unmarked"), (Some(0b10), b"ect zero")] {
                let from = Arc::clone(&from);
                let stop = Arc::clone(&senders.stop);
                senders.threads.push(thread::spawn(move || {
                    for _ in 0..EACH {
                        loop {
                            if stop.load(Ordering::Relaxed) {
                                return Ok(());
                            }
                            if Instant::now() >= deadline {
                                return Err(io::ErrorKind::TimedOut.into());
                            }
                            match send(&from, local, ecn, payload) {
                                Ok(()) => break,
                                Err(error)
                                    if matches!(
                                        error.raw_os_error(),
                                        None | Some(libc::EAGAIN | libc::ENOBUFS)
                                    ) =>
                                {
                                    thread::yield_now()
                                }
                                Err(error) => return Err(error),
                            }
                        }
                    }
                    Ok(())
                }));
            }
            for count in 0..2 * EACH {
                let Ok((payload, received)) =
                    tokio::time::timeout_at(deadline.into(), receive(&to)).await
                else {
                    senders.finish().unwrap();
                    panic!("only {count} datagrams arrived");
                };
                let expected = match &payload[..] {
                    b"unmarked" => EcnCodepoint::NotEct,
                    b"ect zero" => EcnCodepoint::Ect0,
                    other => panic!("{other:?}"),
                };
                assert_eq!(received.ecn, Some(expected));
            }
            senders.finish().unwrap();
        }
    });
}

#[test]
fn a_datagram_larger_than_the_buffer_is_lost_and_the_next_is_received() {
    run(async {
        for address in loopback() {
            let (server, local, _) = open(address).await;
            let (client, ..) = open(address).await;
            send(&client, local, None, b"larger").unwrap();
            send(&client, local, None, b"fits").unwrap();

            let mut control = ControlSpace::default();
            let next = async {
                loop {
                    poll_fn(|cx| server.poll_recv_ready(cx)).await.unwrap();
                    match server.try_receive(&mut [0; 4], &mut control) {
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                        received => return received,
                    }
                }
            };
            let received = timeout(Duration::from_secs(10), next)
                .await
                .expect("a datagram arrives");
            let error = received.err().expect("it does not fit");
            assert_eq!(failure(&error), Failure::TooLarge);
            assert_eq!(receive(&server).await.0, b"fits");
        }
    });
}
