//! The kernel's routing socket (rtnetlink): reading the interfaces and their
//! addresses, hearing of their changes, and asking for routes.

use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    sync::Mutex,
};

use nix::{
    errno::Errno,
    libc,
    sys::socket::{
        AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recvmsg,
        send, socket,
    },
};
use tokio::io::{Interest, unix::AsyncFd};

use crate::{
    network::{InterfaceAddress, InterfaceFacts, Mtu, Report, Route, Update},
    request::InterfaceIndex,
    shared::lock,
};

/// The most bytes of messages one receive takes. The kernel sends reads of
/// everything in pieces of at most 32 KiB.
const RECEIVE_SIZE: usize = 1 << 16;

/// How many times a read of everything is tried: the kernel says when changes
/// made it skip some.
const READ_ATTEMPTS: usize = 8;

const HEADER_SIZE: usize = size_of::<libc::nlmsghdr>();
const LINK_BODY_SIZE: usize = size_of::<libc::ifinfomsg>();
/// The size of the kernel's `struct ifaddrmsg`.
const ADDRESS_BODY_SIZE: usize = 8;
/// The size of the kernel's `struct rtmsg`.
const ROUTE_BODY_SIZE: usize = 12;
const ATTRIBUTE_HEADER_SIZE: usize = 4;

/// The kernel's reports of the changes of interfaces and addresses.
pub(crate) struct NetworkWatch {
    reports: AsyncFd<OwnedFd>,
    /// Where reports are received into; it is made when it is first needed.
    buffer: Mutex<Vec<u8>>,
    requests: Mutex<Requests>,
}

/// The socket on which everything is read.
struct Requests {
    socket: OwnedFd,
    sequence: u32,
    buffer: Vec<u8>,
}

impl NetworkWatch {
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver on.
    pub(crate) fn open() -> io::Result<Self> {
        let groups = libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR;
        let reports = open_socket(groups.cast_unsigned())?;
        #[expect(
            deprecated,
            reason = "its replacement is unsafe, for types whose descriptor can change or \
                      close; an `OwnedFd` keeps the same one open until it is dropped"
        )]
        let reports = AsyncFd::with_interest(reports, Interest::READABLE)?;
        Ok(Self {
            reports,
            buffer: Mutex::new(Vec::new()),
            requests: Mutex::new(Requests::open()?),
        })
    }

    /// Whether the runtime has seen reports arrive that [`take`](Self::take)
    /// has not used up.
    pub(crate) fn has_reports(&self) -> bool {
        self.reports.try_io(Interest::READABLE, |_| Ok(())).is_ok()
    }

    /// Waits until [`has_reports`](Self::has_reports). It never ends once the
    /// runtime shuts down.
    pub(crate) async fn readable(&self) {
        match self.reports.readable().await {
            Ok(mut ready) => ready.retain_ready(),
            Err(_) => core::future::pending().await,
        }
    }

    /// The next reports, or `None` once there are no more; also `None` while
    /// the runtime has not seen any arrive.
    pub(crate) fn take(&self) -> Option<Report> {
        self.reports
            .try_io(Interest::READABLE, |_| {
                self.take_now().ok_or(io::ErrorKind::WouldBlock.into())
            })
            .ok()
    }

    /// The next reports, or `None` once there are no more. It asks the
    /// kernel even while the runtime has not seen any arrive.
    pub(crate) fn take_now(&self) -> Option<Report> {
        let mut buffer = lock(&self.buffer);
        buffer.resize(RECEIVE_SIZE, 0);
        match receive(self.reports.as_fd(), &mut buffer) {
            Ok(received) => Some(Report::Updates(
                Messages(&buffer[..received])
                    .filter_map(|message| message.update())
                    .collect(),
            )),
            Err(Errno::EINTR) => Some(Report::Updates(Vec::new())),
            // The socket had no room for some report, or the buffer for this
            // one.
            Err(Errno::ENOBUFS | Errno::EMSGSIZE) => Some(Report::Missed),
            // EAGAIN; no other error is known to occur.
            Err(_) => None,
        }
    }

    /// Reads every interface and address, the interfaces first.
    ///
    /// What changes during the read is also reported, so take the reports
    /// after it. Some may be older than what was read and undo it, but then
    /// the ones that make up for it follow.
    pub(crate) fn read_all(&self) -> io::Result<Vec<Update>> {
        lock(&self.requests).read_all()
    }

    /// Where the kernel sends datagrams from `port` to `peer`, given the local
    /// address or the interface they are sent from.
    pub(crate) fn route(
        &self,
        port: u16,
        peer: SocketAddr,
        source: Option<IpAddr>,
        interface: Option<InterfaceIndex>,
    ) -> io::Result<Route> {
        lock(&self.requests).route(port, peer, source, interface)
    }

    /// Whether a route of the kernel leads from `port` to `peer` through
    /// `interface`.
    pub(crate) fn leads(
        &self,
        port: u16,
        peer: SocketAddr,
        interface: InterfaceIndex,
    ) -> io::Result<bool> {
        lock(&self.requests).leads(port, peer, interface)
    }
}

impl Requests {
    fn open() -> io::Result<Self> {
        Ok(Self {
            socket: open_socket(0)?,
            sequence: 0,
            buffer: vec![0; RECEIVE_SIZE],
        })
    }

    /// See [`NetworkWatch::read_all`].
    fn read_all(&mut self) -> io::Result<Vec<Update>> {
        for _ in 0..READ_ATTEMPTS {
            let mut found = Vec::new();
            if self.read_or_renew(libc::RTM_GETLINK, LINK_BODY_SIZE, &mut found)?
                && self.read_or_renew(libc::RTM_GETADDR, ADDRESS_BODY_SIZE, &mut found)?
            {
                return Ok(found);
            }
        }
        Err(io::Error::other(
            "the interfaces kept changing while they were read",
        ))
    }

    /// The same as [`read`](Self::read), but gets a new socket if that fails. The
    /// kernel may not be done with the list then, and refuses to start another one on
    /// the same socket until all of this one is received.
    fn read_or_renew(
        &mut self,
        kind: u16,
        body_size: usize,
        found: &mut Vec<Update>,
    ) -> io::Result<bool> {
        let read = self.read(kind, body_size, found);
        if read.is_err()
            && let Ok(socket) = open_socket(0)
        {
            self.socket = socket;
        }
        read
    }

    /// Asks for everything of one kind and puts it into `found`; `false`
    /// when it changed while the kernel listed it. The body of zeros asks for
    /// every interface and address family.
    fn read(&mut self, kind: u16, body_size: usize, found: &mut Vec<Update>) -> io::Result<bool> {
        self.ask(kind, libc::NLM_F_DUMP, &vec![0; body_size])?;
        let mut whole = true;
        loop {
            let received = self.answer()?;
            for message in Messages(&self.buffer[..received]) {
                if message.sequence != self.sequence {
                    continue;
                }
                whole &= message.flags & DUMP_INTERRUPTED == 0;
                match libc::c_int::from(message.kind) {
                    // The error that cut the list short, if one did.
                    libc::NLMSG_DONE => {
                        return message.error().map_or(Ok(whole), |error| Err(error.into()));
                    }
                    libc::NLMSG_ERROR => return Err(message.refusal().into()),
                    _ => found.extend(message.update()),
                }
            }
        }
    }

    fn route(
        &mut self,
        port: u16,
        peer: SocketAddr,
        source: Option<IpAddr>,
        interface: Option<InterfaceIndex>,
    ) -> io::Result<Route> {
        let request = route_request(port, peer, source, interface);
        let route = self.ask_route(&request, |found| found.route(source))?;
        Ok(route?.ok_or(Errno::ENETUNREACH)?)
    }

    fn leads(
        &mut self,
        port: u16,
        peer: SocketAddr,
        interface: InterfaceIndex,
    ) -> io::Result<bool> {
        let mut request = route_request(port, peer, None, Some(interface));
        if peer.is_ipv4() {
            // Without it, the kernel takes a peer that no route leads to for
            // one directly on the interface. IPv6 says that there is none.
            request[ROUTE_FLAGS].copy_from_slice(&ROUTE_AS_CONFIGURED.to_ne_bytes());
        }
        Ok(self.ask_route(&request, |_| ())?.is_ok())
    }

    /// Asks for a route and gives what `read` makes of it, or why the kernel
    /// gives none.
    fn ask_route<T>(
        &mut self,
        request: &[u8],
        read: impl FnOnce(&Message<'_>) -> T,
    ) -> io::Result<Result<T, Errno>> {
        self.ask(libc::RTM_GETROUTE, 0, request)?;
        loop {
            let received = self.answer()?;
            let mut messages = Messages(&self.buffer[..received]);
            if let Some(message) = messages.find(|message| message.sequence == self.sequence) {
                return Ok(if libc::c_int::from(message.kind) == libc::NLMSG_ERROR {
                    Err(message.refusal())
                } else {
                    Ok(read(&message))
                });
            }
        }
    }

    fn ask(&mut self, kind: u16, flags: libc::c_int, body: &[u8]) -> io::Result<()> {
        self.sequence = self.sequence.wrapping_add(1);
        let request = request(kind, libc::NLM_F_REQUEST | flags, self.sequence, body);
        send(self.socket.as_raw_fd(), &request, MsgFlags::empty())?;
        Ok(())
    }

    /// Receives the next part of an answer and gives its length. The kernel
    /// answers within the calls: there is always more to receive until the
    /// message that ends the answer.
    fn answer(&mut self) -> io::Result<usize> {
        loop {
            match receive(self.socket.as_fd(), &mut self.buffer) {
                Err(Errno::EINTR) => {}
                received => return Ok(received?),
            }
        }
    }
}

/// Where `rtm_flags` is in `struct rtmsg`.
const ROUTE_FLAGS: core::ops::Range<usize> = 8..12;

/// `RTM_F_FIB_MATCH`: give the route that matches, and none if none does.
const ROUTE_AS_CONFIGURED: u32 = 0x2000;

/// `RTA_IP_PROTO`, `RTA_SPORT` and `RTA_DPORT`: what policy rules may go by
/// besides the addresses and the interface.
const ROUTE_PROTOCOL: u16 = 27;
const ROUTE_SOURCE_PORT: u16 = 28;
const ROUTE_DESTINATION_PORT: u16 = 29;

/// `NLM_F_DUMP_INTR` as the 16 bits it has in a header.
const DUMP_INTERRUPTED: u16 = 0x10;

/// A socket that gets the messages of `groups`.
fn open_socket(groups: u32) -> Result<OwnedFd, Errno> {
    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )?;
    bind(fd.as_raw_fd(), &NetlinkAddr::new(0, groups))?;
    Ok(fd)
}

/// Receives messages of the kernel into `buffer` and gives their length.
/// Those another process sent count as none.
fn receive(fd: BorrowedFd<'_>, buffer: &mut [u8]) -> Result<usize, Errno> {
    let mut slices = [IoSliceMut::new(buffer)];
    let message = recvmsg::<NetlinkAddr>(fd.as_raw_fd(), &mut slices, None, MsgFlags::empty())?;
    if message.flags.contains(MsgFlags::MSG_TRUNC) {
        return Err(Errno::EMSGSIZE);
    }
    let from_kernel = message.address.is_some_and(|address| address.pid() == 0);
    Ok(if from_kernel { message.bytes } else { 0 })
}

fn request(kind: u16, flags: libc::c_int, sequence: u32, body: &[u8]) -> Vec<u8> {
    let length = HEADER_SIZE + body.len();
    let mut request = Vec::with_capacity(length);
    request.extend_from_slice(
        &u32::try_from(length)
            .expect("a short request")
            .to_ne_bytes(),
    );
    request.extend_from_slice(&kind.to_ne_bytes());
    request.extend_from_slice(
        &u16::try_from(flags)
            .expect("flags of 16 bits")
            .to_ne_bytes(),
    );
    request.extend_from_slice(&sequence.to_ne_bytes());
    // The port of the sender, which the kernel fills in.
    request.extend_from_slice(&[0; 4]);
    request.extend_from_slice(body);
    request
}

/// The body that asks for the route of UDP datagrams from `port` to `peer`:
/// `struct rtmsg`, with the family in byte 0 and the lengths of the two
/// addresses in bytes 1 and 2, and the attributes.
fn route_request(
    port: u16,
    peer: SocketAddr,
    source: Option<IpAddr>,
    interface: Option<InterfaceIndex>,
) -> Vec<u8> {
    let (family, bits) = match peer {
        SocketAddr::V4(_) => (libc::AF_INET, 32),
        SocketAddr::V6(_) => (libc::AF_INET6, 128),
    };
    let mut body = vec![0; ROUTE_BODY_SIZE];
    body[0] = u8::try_from(family).expect("a family of 8 bits");
    body[1] = bits;
    push_attribute(&mut body, libc::RTA_DST, &ip_bytes(peer.ip()));
    if let Some(source) = source {
        body[2] = bits;
        push_attribute(&mut body, libc::RTA_SRC, &ip_bytes(source));
    }
    if let Some(interface) = interface {
        push_attribute(&mut body, libc::RTA_OIF, &interface.get().to_ne_bytes());
    }
    let udp = u8::try_from(libc::IPPROTO_UDP).expect("a protocol of 8 bits");
    push_attribute(&mut body, ROUTE_PROTOCOL, &[udp]);
    push_attribute(&mut body, ROUTE_SOURCE_PORT, &port.to_be_bytes());
    push_attribute(
        &mut body,
        ROUTE_DESTINATION_PORT,
        &peer.port().to_be_bytes(),
    );
    body
}

fn push_attribute(body: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let length = ATTRIBUTE_HEADER_SIZE + value.len();
    body.extend_from_slice(&u16::try_from(length).expect("a short value").to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(value);
    body.resize(aligned(body.len()), 0);
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

/// The messages of one receive. What does not have the form of a message
/// ends them.
struct Messages<'a>(&'a [u8]);

struct Message<'a> {
    kind: u16,
    flags: u16,
    sequence: u32,
    body: &'a [u8],
}

impl<'a> Iterator for Messages<'a> {
    type Item = Message<'a>;

    fn next(&mut self) -> Option<Message<'a>> {
        let length = usize::try_from(read_u32(self.0, 0)?).ok()?;
        let message = Message {
            kind: read_u16(self.0, 4)?,
            flags: read_u16(self.0, 6)?,
            sequence: read_u32(self.0, 8)?,
            body: self.0.get(HEADER_SIZE..length)?,
        };
        self.0 = self.0.get(aligned(length)..).unwrap_or_default();
        Some(message)
    }
}

impl Message<'_> {
    /// The error a `NLMSG_ERROR` or `NLMSG_DONE` message carries, if it
    /// carries one.
    fn error(&self) -> Option<Errno> {
        let code = read_u32(self.body, 0)?.cast_signed();
        (code < 0).then(|| Errno::from_raw(code.wrapping_neg()))
    }

    /// The error of a `NLMSG_ERROR` message where an answer was asked for.
    fn refusal(&self) -> Errno {
        self.error().unwrap_or(Errno::UnknownErrno)
    }

    /// The change of an interface or an address this message says, if it
    /// says one the links have a use for.
    fn update(&self) -> Option<Update> {
        match self.kind {
            libc::RTM_NEWLINK | libc::RTM_DELLINK => self.link_update(),
            libc::RTM_NEWADDR | libc::RTM_DELADDR => self.address_update(),
            _ => None,
        }
    }

    /// Reads `struct ifinfomsg`: the family in byte 0, the index in bytes 4 to
    /// 7, the flags in bytes 8 to 11.
    fn link_update(&self) -> Option<Update> {
        // A bridge reports its ports in messages of its own family: one that
        // leaves the bridge is reported as removed, but is still there.
        if libc::c_int::from(*self.body.first()?) != libc::AF_UNSPEC {
            return None;
        }
        let index = InterfaceIndex::new(read_u32(self.body, 4)?)?;
        if self.kind == libc::RTM_DELLINK {
            return Some(Update::InterfaceGone(index));
        }
        let flags = read_u32(self.body, 8)?;
        let has = |flag: libc::c_int| flags & flag.cast_unsigned() != 0;
        let mut name = None;
        let mut mtu = None;
        let mut times_connected = None;
        for attribute in Attributes(self.body.get(LINK_BODY_SIZE..)?) {
            match attribute.kind {
                libc::IFLA_IFNAME => {
                    let bytes = attribute.value.split(|byte| *byte == 0).next()?;
                    name = Some(String::from_utf8_lossy(bytes).into_owned());
                }
                libc::IFLA_MTU => mtu = read_u32(attribute.value, 0),
                libc::IFLA_CARRIER_UP_COUNT => times_connected = read_u32(attribute.value, 0),
                _ => {}
            }
        }
        let facts = InterfaceFacts {
            name: name?,
            mtu: Mtu::of_both(usize::try_from(mtu?).ok()?),
            loopback: has(libc::IFF_LOOPBACK),
            running: has(libc::IFF_RUNNING),
            times_connected,
        };
        Some(Update::Interface(index, facts))
    }

    /// Reads `struct ifaddrmsg`: the family in byte 0, the prefix length in
    /// byte 1, the index in bytes 4 to 7.
    fn address_update(&self) -> Option<Update> {
        let family = libc::c_int::from(*self.body.first()?);
        let prefix_length = *self.body.get(1)?;
        let index = InterfaceIndex::new(read_u32(self.body, 4)?)?;
        let mut local = None;
        let mut prefix = None;
        let mut created = None;
        for attribute in Attributes(self.body.get(ADDRESS_BODY_SIZE..)?) {
            match attribute.kind {
                libc::IFA_LOCAL => local = ip_address(family, attribute.value),
                libc::IFA_ADDRESS => prefix = ip_address(family, attribute.value),
                // `struct ifa_cacheinfo`: two lifetimes, then the time of
                // creation.
                libc::IFA_CACHEINFO => created = read_u32(attribute.value, 8).map(i64::from),
                _ => {}
            }
        }
        // IPv4 always says the local address; IPv6 only where the other end
        // of the interface has an address of its own.
        let local = local.or(prefix)?;
        let address = InterfaceAddress {
            local,
            prefix: prefix.unwrap_or(local),
            prefix_length,
        };
        Some(if self.kind == libc::RTM_DELADDR {
            Update::AddressGone(index, address)
        } else {
            Update::Address {
                interface: index,
                address,
                created,
            }
        })
    }

    /// The route an `RTM_NEWROUTE` message says. `source` is what was asked
    /// for, which the kernel does not repeat.
    fn route(&self, source: Option<IpAddr>) -> Option<Route> {
        let family = libc::c_int::from(*self.body.first()?);
        let mut interface = None;
        let mut preferred = None;
        for attribute in Attributes(self.body.get(ROUTE_BODY_SIZE..)?) {
            match attribute.kind {
                libc::RTA_OIF => {
                    interface = read_u32(attribute.value, 0).and_then(InterfaceIndex::new);
                }
                libc::RTA_PREFSRC => preferred = ip_address(family, attribute.value),
                _ => {}
            }
        }
        Some(Route {
            interface: interface?,
            source: source.or(preferred)?,
        })
    }
}

/// The attributes that follow the body of a message.
struct Attributes<'a>(&'a [u8]);

struct Attribute<'a> {
    kind: u16,
    value: &'a [u8],
}

impl<'a> Iterator for Attributes<'a> {
    type Item = Attribute<'a>;

    fn next(&mut self) -> Option<Attribute<'a>> {
        let length = usize::from(read_u16(self.0, 0)?);
        let attribute = Attribute {
            kind: read_u16(self.0, 2)?,
            value: self.0.get(ATTRIBUTE_HEADER_SIZE..length)?,
        };
        self.0 = self.0.get(aligned(length)..).unwrap_or_default();
        Some(attribute)
    }
}

/// Messages and attributes start at multiples of 4 bytes.
fn aligned(length: usize) -> usize {
    length.next_multiple_of(4)
}

fn ip_address(family: libc::c_int, bytes: &[u8]) -> Option<IpAddr> {
    match family {
        libc::AF_INET => <[u8; 4]>::try_from(bytes)
            .ok()
            .map(|bytes| Ipv4Addr::from(bytes).into()),
        libc::AF_INET6 => <[u8; 16]>::try_from(bytes)
            .ok()
            .map(|bytes| Ipv6Addr::from(bytes).into()),
        _ => None,
    }
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let bytes = bytes.get(at..at + 2)?;
    Some(u16::from_ne_bytes(bytes.try_into().ok()?))
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..at + 4)?;
    Some(u32::from_ne_bytes(bytes.try_into().ok()?))
}

#[cfg(test)]
mod tests;
