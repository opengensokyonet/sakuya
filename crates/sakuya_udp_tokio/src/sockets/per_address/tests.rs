//! Which addresses have a socket, as addresses come and go: with a system made
//! up for the test, and on the loopback addresses of this one.

use core::{cell::RefCell, future::Future, pin::pin};

use futures_util::{FutureExt, future::join};
use nitori_clock_tokio::TokioClock;
use sakuya_link::BindingId;

use super::*;
#[cfg(target_os = "linux")]
use crate::sys::SocketRequest;
#[cfg(not(target_os = "linux"))]
use crate::sys::open_at as open_here;
use crate::{
    demux::{Charge, new_entry},
    network::{
        Change,
        fixture::{comes, index, interfaces, leaves},
    },
    sys::{ControlSpace, SendLimits},
};

mod changes;

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
        .block_on(test);
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("finishes in time")
}

fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// What the made-up system answers for an address.
#[derive(Clone, Copy)]
enum Refusal {
    /// Another program has this port there.
    Taken(u16),
    /// The address cannot be used yet.
    NotYet,
    /// Something else is wrong.
    Broken,
}

/// A system with any address. Each socket is a real one on a loopback port that
/// stands for its address, so an address can be opened again only once the
/// socket there is closed.
#[derive(Default)]
struct System {
    refusals: HashMap<IpAddr, Refusal>,
    stand_ins: HashMap<SocketAddr, SocketAddr>,
    /// The ports the system chooses, in this order.
    choices: Vec<u16>,
    limits: HashMap<IpAddr, SendLimits>,
    asked: Vec<SocketAddr>,
}

thread_local! {
    static SYSTEM: RefCell<System> = RefCell::default();
}

const LIMITS: SendLimits = SendLimits {
    no_fragment_v4: true,
    no_fragment_v6: true,
    send_buffer: None,
};

fn open_made_up(asked: SocketAddr) -> Result<Opened, BindError> {
    SYSTEM.with_borrow_mut(|system| {
        system.asked.push(asked);
        let taken = match system.refusals.get(&asked.ip()) {
            Some(Refusal::NotYet) => {
                return Err(BindError::AddressNotLocal {
                    address: asked.ip(),
                });
            }
            Some(Refusal::Broken) => {
                return Err(BindError::Bind {
                    address: asked,
                    source: io::ErrorKind::PermissionDenied.into(),
                });
            }
            Some(Refusal::Taken(port)) => Some(*port),
            None => None,
        };
        let mut local = asked;
        if asked.port() == 0 {
            local.set_port(system.choices.remove(0));
        }
        if taken == Some(local.port()) {
            return Err(BindError::PortInUse { address: local });
        }
        let stand_in = system.stand_ins.get(&local).copied();
        let socket = std::net::UdpSocket::bind(stand_in.unwrap_or(at("127.0.0.1:0")))
            .map_err(|_| BindError::PortInUse { address: local })?;
        socket.set_nonblocking(true).unwrap();
        let stand_in = socket.local_addr().unwrap();
        system.stand_ins.insert(local, stand_in);
        let limits = system.limits.get(&local.ip()).copied();
        Ok(Opened {
            socket,
            local,
            limits: limits.unwrap_or(LIMITS),
        })
    })
}

fn refuse(address: &str, refusal: Refusal) {
    let address = address.parse().unwrap();
    SYSTEM.with_borrow_mut(|system| system.refusals.insert(address, refusal));
}

fn allow(address: &str) {
    let address: IpAddr = address.parse().unwrap();
    SYSTEM.with_borrow_mut(|system| system.refusals.remove(&address));
}

fn choose(ports: &[u16]) {
    SYSTEM.with_borrow_mut(|system| system.choices = ports.to_vec());
}

/// What was asked of the system since the last time.
fn asked() -> Vec<SocketAddr> {
    SYSTEM.with_borrow_mut(|system| core::mem::take(&mut system.asked))
}

/// Sends to the socket at `local`.
fn send_to(local: &str, payload: &[u8]) {
    let stand_in = SYSTEM.with_borrow(|system| system.stand_ins[&at(local)]);
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.send_to(payload, stand_in).unwrap();
}

fn host(versions: IpVersions) -> Coverage {
    Coverage {
        tie: Tie::Host,
        versions,
    }
}

fn one_interface(interfaces: &Interfaces, number: u32, versions: IpVersions) -> Coverage {
    Coverage {
        tie: interfaces.tie_to_interface(index(number)).unwrap(),
        versions,
    }
}

fn one_address(interfaces: &Interfaces, number: u32, address: &str) -> Coverage {
    let address = address.parse().unwrap();
    Coverage {
        tie: interfaces.tie_to_address(index(number), address).unwrap(),
        versions: IpVersions::of(address),
    }
}

fn open(coverage: &Coverage, port: u16, interfaces: &Interfaces) -> Result<Sockets, BindError> {
    let places = Places::of(coverage, interfaces);
    Sockets::open_with(coverage, port, &places, open_made_up)
}

/// Closes what is lost and opens what is missing, as after a change.
fn follow(sockets: &Sockets, coverage: &Coverage, interfaces: &Interfaces) -> Reopened {
    sockets.keep(interfaces);
    let reopened = sockets.open_missing(&Places::of(coverage, interfaces), interfaces);
    for socket in &reopened.sockets {
        sockets.start_reading(socket);
    }
    reopened
}

/// The addresses that have a socket, in order.
fn open_at(sockets: &Sockets) -> Vec<SocketAddr> {
    let table = lock(&sockets.table);
    let open = table.iter().flat_map(|table| table.open.keys().copied());
    let mut open: Vec<_> = open.collect();
    open.sort();
    open
}

fn all_at(addresses: &[&str]) -> Vec<SocketAddr> {
    let mut all: Vec<_> = addresses.iter().map(|address| at(address)).collect();
    all.sort();
    all
}

fn socket_at(sockets: &Sockets, local: &str) -> Arc<Socket> {
    let table = lock(&sockets.table);
    Arc::clone(&table.as_ref().unwrap().open[&at(local)].socket)
}

/// Two interfaces besides the loopback one.
fn three() -> Interfaces {
    interfaces(&[
        (1, &["127.0.0.1/8", "::1/128"]),
        (2, &["192.0.2.5/24", "fe80::5/64"]),
        (3, &["198.51.100.5/24", "fe80::5/64", "2001:db8:3::5/64"]),
    ])
}

/// What the reader gets until nothing is left: each datagram, and `None` for
/// each time it finds a socket empty.
fn read(sockets: &Sockets) -> Vec<Option<Vec<u8>>> {
    let mut buffer = vec![0; sys::RECEIVE_SIZE];
    let mut control = ControlSpace::default();
    let mut all = Vec::new();
    while let Some(socket) = sockets.ready.take_ready() {
        match socket.io.try_receive(&mut buffer, &mut control) {
            Ok(received) => {
                all.push(Some(buffer[..received.len].to_vec()));
                socket.put_back();
            }
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                all.push(None);
                socket.wait_for_more().unwrap();
            }
        }
    }
    all
}

/// Waits for the reader's turn, and then reads.
async fn read_next(sockets: &Sockets) -> Vec<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            sockets.ready.readable().await;
            let read: Vec<_> = read(sockets).into_iter().flatten().collect();
            if !read.is_empty() {
                return read;
            }
        }
    })
    .await
    .expect("something arrives in time")
}

fn entry(
    interfaces: &Interfaces,
    number: u32,
    local: &str,
    peer: &str,
) -> Arc<LinkEntry<<TokioClock as nitori_clock::MonotonicClock>::Instant>> {
    let attachment = interfaces.attach(index(number), at(local).ip()).unwrap();
    let id = BindingId::new();
    new_entry::<TokioClock>(at(local), at(peer), &id, attachment, Charge::Taken)
}

fn sender(
    sockets: &Sockets,
    interfaces: &Interfaces,
    entry: &LinkEntry<<TokioClock as nitori_clock::MonotonicClock>::Instant>,
) -> io::Result<Arc<Socket>> {
    sockets.sender(entry, interfaces)
}

#[test]
fn a_binding_of_the_host_has_a_socket_at_every_address_of_its_ip_versions() {
    run(async {
        let interfaces = three();
        let v4 = ["127.0.0.1:443", "192.0.2.5:443", "198.51.100.5:443"];
        let v6 = [
            "[::1]:443",
            "[fe80::5%2]:443",
            "[fe80::5%3]:443",
            "[2001:db8:3::5]:443",
        ];
        for (versions, expected, bound) in [
            (IpVersions::V4, v4.to_vec(), "0.0.0.0:443"),
            (IpVersions::V6, v6.to_vec(), "[::]:443"),
            (IpVersions::Both, [&v4[..], &v6[..]].concat(), "[::]:443"),
        ] {
            let sockets = open(&host(versions), 443, &interfaces).unwrap();
            assert_eq!(open_at(&sockets), all_at(&expected));
            assert_eq!(sockets.bound, at(bound));
        }
    });
}

#[test]
fn a_binding_of_an_interface_has_a_socket_at_every_address_of_it() {
    run(async {
        let interfaces = three();
        for (versions, expected, bound) in [
            (IpVersions::V4, vec!["198.51.100.5:443"], "0.0.0.0:443"),
            (
                IpVersions::V6,
                vec!["[fe80::5%3]:443", "[2001:db8:3::5]:443"],
                "[::]:443",
            ),
        ] {
            let coverage = one_interface(&interfaces, 3, versions);
            let sockets = open(&coverage, 443, &interfaces).unwrap();
            assert_eq!(open_at(&sockets), all_at(&expected));
            assert_eq!(sockets.bound, at(bound));
        }
    });
}

#[test]
fn a_binding_of_an_address_has_the_one_socket_and_its_address() {
    run(async {
        let interfaces = three();
        choose(&[5001, 5002]);
        for (number, address, local) in [
            (2, "192.0.2.5", "192.0.2.5:5001"),
            (3, "fe80::5", "[fe80::5%3]:5002"),
        ] {
            let coverage = one_address(&interfaces, number, address);
            let sockets = open(&coverage, 0, &interfaces).unwrap();
            assert_eq!(open_at(&sockets), [at(local)]);
            assert_eq!(sockets.bound, at(local));
        }
    });
}

#[test]
fn all_sockets_have_the_port_chosen_for_the_first() {
    run(async {
        let interfaces = three();
        choose(&[5001]);
        let sockets = open(&host(IpVersions::V4), 0, &interfaces).unwrap();
        let expected = ["127.0.0.1:5001", "192.0.2.5:5001", "198.51.100.5:5001"];
        assert_eq!(open_at(&sockets), all_at(&expected));
        assert_eq!(sockets.bound, at("0.0.0.0:5001"));
    });
}

#[test]
fn a_chosen_port_that_is_taken_elsewhere_is_given_up_before_another_is_tried() {
    run(async {
        let interfaces = three();
        refuse("198.51.100.5", Refusal::Taken(5001));
        // The first round is to have closed 127.0.0.1:5001 and 192.0.2.5:5001 when
        // the same port is chosen again.
        choose(&[5001, 5001, 5002]);
        let sockets = open(&host(IpVersions::V4), 0, &interfaces).unwrap();
        assert_eq!(sockets.bound.port(), 5002);
        let rounds = [
            "127.0.0.1:0",
            "192.0.2.5:5001",
            "198.51.100.5:5001",
            "127.0.0.1:0",
            "192.0.2.5:5001",
            "198.51.100.5:5001",
            "127.0.0.1:0",
            "192.0.2.5:5002",
            "198.51.100.5:5002",
        ];
        assert_eq!(asked(), rounds.map(at));
    });
}

#[test]
fn a_free_port_is_looked_for_only_so_often() {
    run(async {
        let interfaces = interfaces(&[(2, &["192.0.2.5/24", "192.0.2.6/24"])]);
        refuse("192.0.2.6", Refusal::Taken(5001));
        choose(&[5001; PORT_ATTEMPTS + 1]);
        let refused = open(&host(IpVersions::V4), 0, &interfaces);
        assert!(matches!(refused, Err(BindError::PortInUse { .. })));
        assert_eq!(asked().len(), 2 * PORT_ATTEMPTS);
    });
}

#[test]
fn a_port_asked_for_that_is_taken_at_one_address_fails_the_binding() {
    run(async {
        let interfaces = three();
        refuse("198.51.100.5", Refusal::Taken(443));
        for coverage in [
            host(IpVersions::V4),
            one_interface(&interfaces, 3, IpVersions::Both),
            one_address(&interfaces, 3, "198.51.100.5"),
        ] {
            match open(&coverage, 443, &interfaces) {
                Err(BindError::PortInUse { address }) => {
                    assert_eq!(address, at("198.51.100.5:443"));
                }
                _ => panic!("the port is taken"),
            }
        }
        // Each is asked once: no other port will do.
        assert_eq!(asked().iter().filter(|at| at.port() == 0).count(), 0);
    });
}

#[test]
fn an_address_that_cannot_be_used_yet_is_left_out_unless_it_is_the_only_one() {
    run(async {
        let interfaces = three();
        refuse("127.0.0.1", Refusal::NotYet);
        refuse("192.0.2.5", Refusal::NotYet);
        choose(&[5001]);
        let coverage = host(IpVersions::V4);
        let sockets = open(&coverage, 0, &interfaces).unwrap();
        assert_eq!(open_at(&sockets), [at("198.51.100.5:5001")]);

        let missing = follow(&sockets, &coverage, &interfaces);
        assert_eq!(missing.retry_after, Some(Duration::from_secs(1)));
        allow("127.0.0.1");
        allow("192.0.2.5");
        let found = follow(&sockets, &coverage, &interfaces);
        assert_eq!((found.sockets.len(), found.retry_after), (2, None));
        assert_eq!(open_at(&sockets).len(), 3);

        refuse("192.0.2.5", Refusal::NotYet);
        let one = one_address(&interfaces, 2, "192.0.2.5");
        let expected: IpAddr = "192.0.2.5".parse().unwrap();
        assert!(matches!(
            open(&one, 443, &interfaces),
            Err(BindError::AddressNotLocal { address }) if address == expected
        ));
    });
}

#[test]
fn another_error_fails_the_binding_but_not_one_that_is_there() {
    run(async {
        let interfaces = three();
        let coverage = host(IpVersions::V4);
        refuse("192.0.2.5", Refusal::Broken);
        assert!(matches!(
            open(&coverage, 443, &interfaces),
            Err(BindError::Bind { .. })
        ));

        allow("192.0.2.5");
        let mut interfaces = interfaces;
        let sockets = open(&coverage, 443, &interfaces).unwrap();
        for (refusal, after) in [
            (Refusal::Broken, 5),
            (Refusal::Taken(443), 5),
            (Refusal::NotYet, 1),
        ] {
            refuse("192.0.2.6", refusal);
            interfaces.apply(comes(2, "192.0.2.6/24"));
            let missing = follow(&sockets, &coverage, &interfaces);
            assert_eq!(missing.retry_after, Some(Duration::from_secs(after)));
            assert_eq!(open_at(&sockets).len(), 3);
        }
        // The sooner time counts, whichever comes first.
        refuse("192.0.2.7", Refusal::Broken);
        interfaces.apply(comes(2, "192.0.2.7/24"));
        let missing = follow(&sockets, &coverage, &interfaces);
        assert_eq!(missing.retry_after, Some(Duration::from_secs(1)));
    });
}

#[test]
fn a_binding_without_an_address_yet_has_a_port_all_the_same() {
    run(async {
        let mut interfaces = interfaces(&[(2, &[])]);
        choose(&[5001, 5001, 5002, 5003]);
        // Free on both loopback addresses, not on the first alone.
        refuse("::1", Refusal::Taken(5001));
        let coverage = one_interface(&interfaces, 2, IpVersions::Both);
        let sockets = open(&coverage, 0, &interfaces).unwrap();
        assert_eq!(sockets.bound, at("[::]:5002"));
        assert!(open_at(&sockets).is_empty());
        asked();
        let v6 = one_interface(&interfaces, 2, IpVersions::V6);
        assert_eq!(open(&v6, 0, &interfaces).unwrap().bound, at("[::]:5003"));
        assert_eq!(asked(), [at("[::1]:0")]);
        let known = open(&v6, 443, &interfaces).unwrap();
        assert_eq!(known.bound, at("[::]:443"));
        assert!(asked().is_empty());

        // Nothing held the port, and another program has it now.
        refuse("192.0.2.5", Refusal::Taken(5002));
        interfaces.apply(comes(2, "192.0.2.5/24"));
        let missing = follow(&sockets, &coverage, &interfaces);
        assert_eq!(missing.retry_after, Some(Duration::from_secs(5)));
        allow("192.0.2.5");
        follow(&sockets, &coverage, &interfaces);
        assert_eq!(open_at(&sockets), [at("192.0.2.5:5002")]);
    });
}

#[test]
fn a_link_sends_from_the_socket_at_its_address_which_is_opened_if_it_is_missing() {
    run(async {
        let interfaces = three();
        refuse("192.0.2.5", Refusal::NotYet);
        let sockets = open(&host(IpVersions::Both), 443, &interfaces).unwrap();
        for (number, local) in [(3, "[fe80::5%3]:443"), (2, "[fe80::5%2]:443")] {
            let link = entry(&interfaces, number, local, "[fe80::9%3]:9");
            let socket = sender(&sockets, &interfaces, &link).unwrap();
            assert_eq!(socket.local, at(local));
        }

        let link = entry(&interfaces, 2, "192.0.2.5:443", "192.0.2.77:9");
        let error = sender(&sockets, &interfaces, &link).err().unwrap();
        assert_eq!(error.raw_os_error(), Some(sys::ADDRESS_NOT_AVAILABLE));
        allow("192.0.2.5");
        let socket = sender(&sockets, &interfaces, &link).unwrap();
        assert_eq!(socket.local, at("192.0.2.5:443"));
        assert!(Arc::ptr_eq(
            &sender(&sockets, &interfaces, &link).unwrap(),
            &socket
        ));
        // It is read as well.
        send_to("192.0.2.5:443", b"answer");
        assert_eq!(read_next(&sockets).await, [b"answer"]);
    });
}

#[test]
fn a_link_has_the_size_limits_of_the_socket_at_its_address_if_there_is_one() {
    run(async {
        let mut interfaces = three();
        SYSTEM.with_borrow_mut(|system| {
            let small = SendLimits {
                send_buffer: Some(9216),
                ..LIMITS
            };
            let fragmented = SendLimits {
                no_fragment_v4: false,
                ..LIMITS
            };
            system.limits.insert("192.0.2.5".parse().unwrap(), small);
            system
                .limits
                .insert("127.0.0.1".parse().unwrap(), fragmented);
        });
        refuse("::1", Refusal::NotYet);
        let sockets = open(&host(IpVersions::Both), 443, &interfaces).unwrap();
        for (number, local, peer, largest) in [
            (2, "192.0.2.5:443", "192.0.2.77:9", Some(9216)),
            (1, "127.0.0.1:443", "127.0.0.1:9", None),
            (3, "198.51.100.5:443", "198.51.100.77:9", Some(65_507)),
            (3, "[2001:db8:3::5]:443", "[2001:db8::9]:9", Some(65_527)),
            // There is no socket.
            (1, "[::1]:443", "[::1]:9", Some(65_527)),
        ] {
            let link = entry(&interfaces, number, local, peer);
            assert_eq!(sockets.largest_unfragmented(&link), largest, "{local}");
        }

        // The limit of a socket goes with it.
        let link = entry(&interfaces, 2, "192.0.2.5:443", "192.0.2.77:9");
        interfaces.apply(leaves(2, "192.0.2.5/24"));
        sockets.keep(&interfaces);
        assert_eq!(sockets.largest_unfragmented(&link), Some(65_507));
    });
}

#[test]
fn a_socket_opened_where_one_was_missing_tells_that_the_limits_may_have_changed() {
    run(async {
        let interfaces = three();
        let coverage = host(IpVersions::V4);
        refuse("192.0.2.5", Refusal::NotYet);
        refuse("198.51.100.5", Refusal::NotYet);
        let sockets = open(&coverage, 443, &interfaces).unwrap();
        let link = entry(&interfaces, 2, "192.0.2.5:443", "192.0.2.77:9");

        // Nothing is opened yet, though it is tried.
        let mut told = pin!(sockets.limits_changed());
        assert!(sender(&sockets, &interfaces, &link).is_err());
        follow(&sockets, &coverage, &interfaces);
        assert!((&mut told).now_or_never().is_none());

        // Opened by a send, while one waits and before another begins to.
        let unpolled = sockets.limits_changed();
        allow("192.0.2.5");
        let ((), socket) = join(within(told), async {
            sender(&sockets, &interfaces, &link).unwrap()
        })
        .await;
        assert!(unpolled.now_or_never().is_some());

        // One that is there already changes nothing.
        let mut told = pin!(sockets.limits_changed());
        assert!(Arc::ptr_eq(
            &sender(&sockets, &interfaces, &link).unwrap(),
            &socket
        ));
        assert!((&mut told).now_or_never().is_none());

        // Opened as it is tried again.
        allow("198.51.100.5");
        let ((), followed) = join(within(told), async {
            tokio::task::yield_now().await;
            follow(&sockets, &coverage, &interfaces)
        })
        .await;
        assert_eq!(followed.sockets.len(), 1);
    });
}

#[test]
fn an_address_is_open_while_it_has_a_socket() {
    run(async {
        let interfaces = three();
        refuse("192.0.2.5", Refusal::NotYet);
        let sockets = open(&host(IpVersions::V4), 443, &interfaces).unwrap();
        let open: Vec<_> = interfaces
            .local_addresses()
            .filter(|address| sockets.is_open(address))
            .map(|address| address.ip.to_string())
            .collect();
        assert_eq!(open, ["127.0.0.1", "198.51.100.5"]);
    });
}

/// Opens a socket at an address of this system.
#[cfg(target_os = "linux")]
fn open_here(address: SocketAddr) -> Result<Opened, BindError> {
    sys::open(&SocketRequest {
        address,
        dual_stack: false,
        device: None,
    })
}

/// Sends to `to` from a socket of its own.
fn send_here(to: SocketAddr, payload: &[u8]) {
    let from: IpAddr = if to.is_ipv4() {
        Ipv4Addr::LOCALHOST.into()
    } else {
        Ipv6Addr::LOCALHOST.into()
    };
    let peer = std::net::UdpSocket::bind((from, 0)).unwrap();
    peer.send_to(payload, to).unwrap();
}

/// A second loopback address, which every system of this kind has: Linux takes
/// all of 127.0.0.0/8, and others may have 127.0.0.1 alone.
const SECOND: &str = if cfg!(target_os = "linux") {
    "127.0.0.2/32"
} else {
    "::1/128"
};

#[test]
fn addresses_of_this_system_are_opened_read_closed_and_opened_again() {
    run(async {
        let mut interfaces = interfaces(&[(1, &["127.0.0.1/32", SECOND])]);
        let coverage = host(IpVersions::Both);
        let places = Places::of(&coverage, &interfaces);
        let sockets = Sockets::open_with(&coverage, 0, &places, open_here).unwrap();
        let port = sockets.bound.port();
        let [first, second] = ["127.0.0.1/32", SECOND].map(|address| {
            let (address, _) = address.split_once('/').unwrap();
            SocketAddr::new(address.parse().unwrap(), port)
        });
        assert_eq!(open_at(&sockets), [first, second]);
        send_here(first, b"first");
        assert_eq!(read_next(&sockets).await, [b"first"]);
        send_here(second, b"second");
        assert_eq!(read_next(&sockets).await, [b"second"]);

        // Nobody holds it, so the port there is free at once.
        interfaces.apply(leaves(1, SECOND));
        follow(&sockets, &coverage, &interfaces);
        assert_eq!(open_at(&sockets), [first]);
        let other = std::net::UdpSocket::bind(second).unwrap();
        interfaces.apply(comes(1, SECOND));
        let missing = follow(&sockets, &coverage, &interfaces);
        assert_eq!(missing.retry_after, Some(REOPEN_AFTER));
        drop(other);
        assert_eq!(follow(&sockets, &coverage, &interfaces).sockets.len(), 1);
        send_here(second, b"again");
        assert_eq!(read_next(&sockets).await, [b"again"]);

        // A sender holds it: no other could be opened, and it is taken up again.
        let held = {
            let table = lock(&sockets.table);
            Arc::clone(&table.as_ref().unwrap().open[&second].socket)
        };
        interfaces.apply(leaves(1, SECOND));
        follow(&sockets, &coverage, &interfaces);
        assert!(std::net::UdpSocket::bind(second).is_err());
        send_here(second, b"meanwhile");
        interfaces.apply(comes(1, SECOND));
        let found = follow(&sockets, &coverage, &interfaces);
        assert!(Arc::ptr_eq(&found.sockets[0], &held));
        assert_eq!(found.retry_after, None);
        assert_eq!(read_next(&sockets).await, [b"meanwhile"]);
        send_here(second, b"held");
        assert_eq!(read_next(&sockets).await, [b"held"]);

        drop((held, found));
        sockets.close();
        assert!(std::net::UdpSocket::bind(second).is_ok());
    });
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn an_address_that_the_loopback_interface_has_by_its_prefix_has_a_socket() {
    run(async {
        let interfaces = interfaces(&[(1, &["127.0.0.1/8"])]);
        let coverage = one_address(&interfaces, 1, "127.0.0.2");
        let places = Places::of(&coverage, &interfaces);
        let sockets = Sockets::open_with(&coverage, 0, &places, open_here).unwrap();
        assert_eq!(sockets.bound.ip(), at("127.0.0.2:0").ip());
        assert!(follow(&sockets, &coverage, &interfaces).sockets.is_empty());
        send_here(sockets.bound, b"hello");
        assert_eq!(read_next(&sockets).await, [b"hello"]);
    });
}

#[test]
fn an_address_this_system_does_not_have_is_not_there_yet() {
    run(async {
        // Of a range for documentation, which no host has.
        let interfaces = interfaces(&[(2, &["192.0.2.5/24"])]);
        let coverage = one_address(&interfaces, 2, "192.0.2.5");
        let places = Places::of(&coverage, &interfaces);
        let refused = Sockets::open_with(&coverage, 0, &places, open_here);
        assert!(matches!(refused, Err(BindError::AddressNotLocal { .. })));
        let coverage = host(IpVersions::V4);
        let sockets = Sockets::open_with(&coverage, 0, &places, open_here).unwrap();
        assert_ne!(sockets.bound.port(), 0);
        let missing = follow(&sockets, &coverage, &interfaces);
        assert_eq!(missing.retry_after, Some(ADDRESS_RETRY_AFTER));
    });
}
