//! Reading the interfaces of macOS, and hearing of their changes on two sockets:
//! the routing socket tells of addresses and flags, and the kernel's event socket
//! of connections, and of addresses once more. The routing socket leaves out an
//! IPv4 address beside another of its network, and an IPv6 address that another
//! interface has too; and it tells of one that leaves while a read may still find
//! it.

use core::pin::pin;
use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    os::fd::{AsRawFd, OwnedFd},
    sync::Mutex,
};

use futures_util::future::select;
use nix::{
    errno::Errno,
    ifaddrs::getifaddrs,
    net::if_::InterfaceFlags,
    sys::socket::{
        AddressFamily, MsgFlags, SockFlag, SockType, SockaddrStorage, getsockopt, recv, setsockopt,
        socket, sockopt,
    },
};
use rustix::io::{FdFlags, fcntl_setfd, ioctl_fionbio};
use sakuya_udp_macos::{OpenNetworkEventsError, interface_mtus, open_network_events};
use tokio::io::{Interest, unix::AsyncFd};

use super::{
    backlog::Backlog,
    network_changes::{NetworkChanges, is_connected},
    network_events::{self, NetworkEvent},
    routing_socket::{self, RouteMessage, without_scope},
};
use crate::{
    network::{InterfaceAddress, InterfaceFacts, Mtu, Report, Update},
    request::InterfaceIndex,
    shared::lock,
};

/// The receive buffer each socket asks for, in bytes. The routing socket starts
/// with 8 KiB, which a few changes at once fill, and what has no room is lost
/// without a word. The kernel sets no memory aside for it.
const RECEIVE_BUFFER_REQUEST: usize = 1 << 20;

/// The MTU of an interface whose own cannot be read: every one takes the least of
/// IPv6.
const LEAST_MTU: usize = 1280;

/// The kernel's reports of the changes of interfaces and addresses.
pub(crate) struct NetworkWatch {
    routes: AsyncFd<OwnedFd>,
    /// `None` where the process may not have it, as in the App Sandbox. Then
    /// nothing tells that a connection was lost and is back.
    links: Option<AsyncFd<OwnedFd>>,
    heard: Mutex<Heard>,
}

/// What the sockets said that is not reported yet.
struct Heard {
    changes: NetworkChanges,
    routes: Backlog,
    /// Of no use without the socket.
    links: Backlog,
    /// Where messages are received into: the largest of both.
    buffer: [u8; routing_socket::ROOM.largest],
}

impl NetworkWatch {
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver on.
    pub(crate) fn open() -> io::Result<Self> {
        let (routes, routes_capacity) = watch(open_routes()?)?;
        let (links, links_capacity) = match open_links()? {
            Some(links) => {
                let (links, capacity) = watch(links)?;
                (Some(links), capacity)
            }
            None => (None, 0),
        };
        Ok(Self {
            routes,
            links,
            heard: Mutex::new(Heard {
                changes: NetworkChanges::default(),
                routes: Backlog::new(routes_capacity, routing_socket::ROOM),
                links: Backlog::new(links_capacity, network_events::ROOM),
                buffer: [0; routing_socket::ROOM.largest],
            }),
        })
    }

    /// Whether the runtime has seen reports arrive that [`take`](Self::take)
    /// has not used up.
    pub(crate) fn has_reports(&self) -> bool {
        let ready =
            |socket: &AsyncFd<OwnedFd>| socket.try_io(Interest::READABLE, |_| Ok(())).is_ok();
        ready(&self.routes) || self.links.as_ref().is_some_and(ready)
    }

    /// Waits until [`has_reports`](Self::has_reports). It never ends once the
    /// runtime shuts down.
    pub(crate) async fn readable(&self) {
        let routes = readable(&self.routes);
        match &self.links {
            Some(links) => {
                select(pin!(routes), pin!(readable(links))).await;
            }
            None => routes.await,
        }
    }

    /// The next reports, or `None` once there are no more; also `None` while
    /// the runtime has not seen any arrive.
    pub(crate) fn take(&self) -> Option<Report> {
        let mut heard = lock(&self.heard);
        // Each socket is empty afterwards, so the runtime has to see more arrive.
        let emptied = || Err::<(), _>(io::ErrorKind::WouldBlock.into());
        if let Some(links) = &self.links {
            let _ = links.try_io(Interest::READABLE, |links| {
                heard.take_links(links);
                emptied()
            });
        }
        let _ = self.routes.try_io(Interest::READABLE, |routes| {
            heard.take_routes(routes);
            emptied()
        });
        heard.changes.report()
    }

    /// The next reports, or `None` once there are no more. It asks the
    /// kernel even while the runtime has not seen any arrive.
    pub(crate) fn take_now(&self) -> Option<Report> {
        let mut heard = lock(&self.heard);
        if let Some(links) = &self.links {
            heard.take_links(links.get_ref());
        }
        heard.take_routes(self.routes.get_ref());
        heard.changes.report()
    }

    /// Reads every interface and address, the interfaces first.
    ///
    /// What changes during the read is also reported, so take the reports
    /// after it.
    pub(crate) fn read_all(&self) -> io::Result<Vec<Update>> {
        let mut found = read_interfaces(self.links.is_some())?;
        lock(&self.heard).changes.adopt(&mut found);
        Ok(found)
    }
}

impl Heard {
    fn take_links(&mut self, links: &OwnedFd) {
        let backlog = &mut self.links;
        empty(links, &mut self.buffer, |message| {
            backlog.took(message.len());
            if let Some(event) = NetworkEvent::read(message) {
                self.changes.hear_event(event);
            }
        });
        if backlog.emptied() {
            self.changes.suspect_all();
        }
    }

    fn take_routes(&mut self, routes: &OwnedFd) {
        let backlog = &mut self.routes;
        empty(routes, &mut self.buffer, |message| {
            backlog.took(message.len());
            if let Some(message) = RouteMessage::read(message) {
                self.changes.hear_route(message);
            }
        });
        if backlog.emptied() {
            self.changes.suspect_all();
        }
    }
}

/// Reads `socket` until it has no more messages.
fn empty(socket: &OwnedFd, buffer: &mut [u8], mut each: impl FnMut(&[u8])) {
    loop {
        match recv(socket.as_raw_fd(), buffer, MsgFlags::empty()) {
            Ok(length) => each(&buffer[..length]),
            Err(Errno::EINTR) => {}
            // EAGAIN; no other error is known to occur.
            Err(_) => break,
        }
    }
}

async fn readable(socket: &AsyncFd<OwnedFd>) {
    match socket.readable().await {
        Ok(mut ready) => ready.retain_ready(),
        Err(_) => core::future::pending().await,
    }
}

/// Gives `socket`, which is non-blocking, a larger receive buffer and registers it
/// with the runtime. Also gives the size the buffer has then.
fn watch(socket: OwnedFd) -> io::Result<(AsyncFd<OwnedFd>, usize)> {
    let _ = setsockopt(&socket, sockopt::RcvBuf, &RECEIVE_BUFFER_REQUEST);
    let capacity = getsockopt(&socket, sockopt::RcvBuf)?;
    #[expect(
        deprecated,
        reason = "its replacement is unsafe, for types whose descriptor can change or \
                  close; an `OwnedFd` keeps the same one open until it is dropped"
    )]
    let socket = AsyncFd::with_interest(socket, Interest::READABLE)?;
    Ok((socket, capacity))
}

/// A socket that gets the messages about routes, interfaces and addresses, of both
/// IP versions.
fn open_routes() -> io::Result<OwnedFd> {
    let routes = socket(AddressFamily::Route, SockType::Raw, SockFlag::empty(), None)?;
    fcntl_setfd(&routes, FdFlags::CLOEXEC)?;
    ioctl_fionbio(&routes, true)?;
    Ok(routes)
}

/// The socket of the kernel's network events, unless this process may not have
/// one.
fn open_links() -> io::Result<Option<OwnedFd>> {
    match open_network_events() {
        Ok(links) => Ok(Some(links)),
        Err(OpenNetworkEventsError::Create { source })
            if source.kind() == io::ErrorKind::PermissionDenied =>
        {
            Ok(None)
        }
        Err(error) => Err(io::Error::other(error)),
    }
}

fn read_interfaces(hears_links: bool) -> io::Result<Vec<Update>> {
    let mtus: HashMap<_, _> = interface_mtus()?
        .into_iter()
        .map(|found| (found.interface, found.mtu))
        .collect();
    let entries: Vec<_> = getifaddrs()?.collect();
    let mut indexes = HashMap::new();
    let mut found = Vec::new();
    for entry in &entries {
        // Each interface has one entry with its number, and one for each address.
        let index = entry
            .address
            .as_ref()
            .and_then(|address| u32::try_from(address.as_link_addr()?.ifindex()).ok())
            .and_then(InterfaceIndex::new);
        let Some(index) = index else {
            continue;
        };
        let name = entry.interface_name.clone();
        let has = |flag| entry.flags.contains(flag);
        let mtu = mtus.get(&name).and_then(|mtu| usize::try_from(*mtu).ok());
        let facts = InterfaceFacts {
            mtu: Mtu::of_both(mtu.unwrap_or(LEAST_MTU)),
            loopback: has(InterfaceFlags::IFF_LOOPBACK),
            running: is_connected(
                has(InterfaceFlags::IFF_UP),
                has(InterfaceFlags::IFF_RUNNING),
                hears_links,
            ),
            times_connected: None,
            name: name.clone(),
        };
        indexes.insert(name, index);
        found.push(Update::Interface(index, facts));
    }
    for entry in &entries {
        let interface = indexes.get(&entry.interface_name);
        let local = entry.address.as_ref().and_then(ip);
        let (Some(interface), Some(local)) = (interface, local) else {
            continue;
        };
        let point_to_point = entry.flags.contains(InterfaceFlags::IFF_POINTOPOINT);
        let other_end = entry.destination.as_ref().filter(|_| point_to_point);
        found.push(Update::Address {
            interface: *interface,
            address: InterfaceAddress {
                local,
                prefix: other_end.and_then(ip).unwrap_or(local),
                prefix_length: match entry.netmask.as_ref().and_then(ip) {
                    Some(mask) => prefix_length(mask),
                    None if local.is_ipv4() => 32,
                    None => 128,
                },
            },
            created: None,
        });
    }
    Ok(found)
}

fn ip(address: &SockaddrStorage) -> Option<IpAddr> {
    if let Some(v4) = address.as_sockaddr_in() {
        Some(v4.ip().into())
    } else {
        address
            .as_sockaddr_in6()
            .map(|v6| without_scope(v6.ip()).into())
    }
}

fn prefix_length(mask: IpAddr) -> u8 {
    let ones = match mask {
        IpAddr::V4(mask) => mask.to_bits().leading_ones(),
        IpAddr::V6(mask) => mask.to_bits().leading_ones(),
    };
    u8::try_from(ones).expect("a mask has at most 128 bits")
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use tokio::time::timeout;

    use super::*;

    fn run(test: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime builds")
            .block_on(test);
    }

    #[test]
    fn a_read_finds_the_loopback_interface_with_its_addresses() {
        run(async {
            let watch = NetworkWatch::open().unwrap();
            let found = watch.read_all().unwrap();
            let loopback = found.iter().find_map(|update| match update {
                Update::Interface(index, facts) if facts.name == "lo0" => Some((*index, facts)),
                _ => None,
            });
            let (index, facts) = loopback.expect("there is lo0");
            assert!(facts.loopback && facts.running);
            assert_eq!(facts.times_connected, Some(0));
            assert!(facts.mtu.v4 > LEAST_MTU, "{:?}", facts.mtu);
            for (address, length) in [("127.0.0.1", 8), ("::1", 128), ("fe80::1", 64)] {
                let address = address.parse().unwrap();
                let expected = Update::Address {
                    interface: index,
                    address: InterfaceAddress {
                        local: address,
                        prefix: address,
                        prefix_length: length,
                    },
                    created: None,
                };
                assert!(found.contains(&expected), "{expected:?} in {found:?}");
            }
        });
    }

    #[test]
    fn both_sockets_have_room_for_a_burst() {
        run(async {
            let watch = NetworkWatch::open().unwrap();
            let links = watch.links.as_ref().expect("the kernel tells of links");
            for socket in [&watch.routes, links] {
                let capacity = getsockopt(socket.get_ref(), sockopt::RcvBuf).unwrap();
                assert!(capacity >= 1 << 17, "{capacity}");
            }
        });
    }

    #[test]
    fn a_question_about_a_route_is_no_change() {
        run(async {
            let watch = NetworkWatch::open().unwrap();
            while watch.take_now().is_some() {}
            // Another socket asks, and the kernel tells every one of the answer.
            let asked = std::process::Command::new("/sbin/route")
                .args(["-n", "get", "127.0.0.1"])
                .output()
                .unwrap();
            assert!(asked.status.success(), "{asked:?}");
            timeout(Duration::from_secs(5), watch.readable())
                .await
                .expect("the answer is heard");
            let mut heard = lock(&watch.heard);
            let mut messages = 0;
            let mut buffer = [0; routing_socket::ROOM.largest];
            empty(watch.routes.get_ref(), &mut buffer, |message| {
                messages += 1;
                if let Some(message) = RouteMessage::read(message) {
                    heard.changes.hear_route(message);
                }
            });
            assert_ne!(messages, 0);
            assert!(heard.changes.report().is_none());
        });
    }
}
