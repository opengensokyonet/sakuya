//! The sockets of a binding where the system does not keep a socket to an
//! interface, but sends through the interface that has the address a socket is
//! bound to: one for each address the binding covers.

use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::Deref,
    time::Duration,
};
use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    io,
    sync::{Arc, Mutex, Weak},
    task::Wake,
};

use snafu::ResultExt;
use tokio::runtime::Handle;

use super::{Obtained, PORT_ATTEMPTS, REOPEN_AFTER, Ready, Reopened, Socket};
use crate::{
    BindError,
    demux::{Changes, LinkEntry},
    driver::{Coverage, RegisterSnafu},
    network::{Interfaces, LocalAddress, Tie},
    request::IpVersions,
    shared::lock,
    sys::{self, Opened},
};

/// How long after an address could not be used yet its socket is tried again.
/// The system checks a new address for duplicates first, for a second or a few,
/// and does not always report when it is done.
///
/// Also how long after the port was taken where a socket has just gone from the
/// table: that one may be closing at this moment.
const ADDRESS_RETRY_AFTER: Duration = Duration::from_secs(1);

/// Opens a socket at an address, for one the system chooses with port 0.
pub(crate) type OpenAt = fn(SocketAddr) -> Result<Opened, BindError>;

/// The addresses a binding needs sockets at, by the interfaces at one moment.
pub(crate) struct Places {
    /// Each socket address once. Of several interfaces that have it, it is with
    /// the one with the lowest number.
    wanted: Vec<LocalAddress>,
}

impl Places {
    pub(crate) fn of(coverage: &Coverage, interfaces: &Interfaces) -> Self {
        let versions = coverage.versions;
        let mut wanted: Vec<_> = match coverage.tie {
            // The binding is about to end.
            tie if !interfaces.holds(&tie) => Vec::new(),
            Tie::Address(interface, ip, appearance) => vec![LocalAddress {
                interface,
                ip,
                appearance,
            }],
            Tie::Interface(index, _) => interfaces
                .local_addresses()
                .filter(|address| address.interface == index && versions.include(address.ip))
                .collect(),
            Tie::Host => interfaces
                .local_addresses()
                .filter(|address| versions.include(address.ip))
                .collect(),
        };
        let mut seen = HashSet::new();
        wanted.retain(|address| seen.insert(address.with_port(0)));
        Self { wanted }
    }
}

/// The sockets of one binding, all on one port.
pub(crate) struct Sockets {
    /// The address of the one socket of a binding of one address; for others
    /// the unspecified one, which no socket is bound to.
    pub(crate) bound: SocketAddr,
    /// `None` once the binding has ended and nothing is opened any more.
    table: Mutex<Option<Table>>,
    pub(crate) ready: Arc<Ready>,
    /// How often a socket came into the table or may have gone from it, since
    /// either can change what [`largest_unfragmented`](Self::largest_unfragmented)
    /// gives.
    limits: Arc<Changes>,
    open_at: OpenAt,
    /// The runtime of the sockets: one for a new address is opened by whichever
    /// call takes in that the address is there.
    runtime: Handle,
}

/// The sockets by the address they are bound to, which is the local end of the
/// links they send for.
#[derive(Default)]
struct Table {
    open: HashMap<SocketAddr, Held>,
    /// Those taken out of the table, which someone may still hold: a send that
    /// waits for room, or the reader. Such a socket has the address and port, so
    /// no other can be opened there, but it works again once the address is
    /// back. So it is taken up again then.
    ///
    /// Hence an address never has two sockets at a time, and a link that has
    /// noted its socket ([`LinkEntry::sender`]) needs no word of any of this. As
    /// long as someone holds that one, it is the one in the table, or the one
    /// that will be. Once nobody does, the note leads nowhere and the link looks
    /// here again.
    closing: HashMap<SocketAddr, Weak<Socket>>,
}

struct Held {
    /// The address on the interface it was opened for. While that is there, the
    /// socket stays, whichever other interface gets the address too.
    address: LocalAddress,
    socket: Arc<Socket>,
}

impl Sockets {
    /// Opens the sockets a binding of `coverage` needs on this system, as
    /// [`open_with`](Self::open_with) says.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver enabled.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn open(coverage: &Coverage, port: u16, places: &Places) -> Result<Self, BindError> {
        Self::open_with(coverage, port, places, sys::open_at)
    }

    /// Opens the sockets a binding of `coverage` needs, in `places`, with
    /// `port`, or one the system chooses for 0. `open_at` opens each, and those
    /// that are needed later.
    ///
    /// The binding does without a socket at an address that the system does not
    /// let anyone use yet, if it covers others.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver enabled.
    pub(crate) fn open_with(
        coverage: &Coverage,
        port: u16,
        places: &Places,
        open_at: OpenAt,
    ) -> Result<Self, BindError> {
        let covers_one = matches!(coverage.tie, Tie::Address(..));
        let addresses: Vec<_> = places.wanted.iter().map(|at| at.with_port(0)).collect();
        let opened = open_on_one_port(port, &addresses, open_at)?;
        let first = opened.iter().flatten().next().map(|first| first.local);
        let bound = match first {
            Some(local) if covers_one => local,
            None if covers_one => {
                let address = coverage.socket_address(port).ip();
                return Err(BindError::AddressNotLocal { address });
            }
            Some(local) => coverage.socket_address(local.port()),
            None if port != 0 => coverage.socket_address(port),
            None => coverage.socket_address(free_port(coverage.versions, open_at)?),
        };
        let ready = Arc::<Ready>::default();
        let mut table = Table::default();
        for (address, opened) in places.wanted.iter().zip(opened) {
            let Some(opened) = opened else {
                continue;
            };
            let socket = Socket::new(opened, &ready).context(RegisterSnafu)?;
            read_from_now(&socket);
            let held = Held {
                address: *address,
                socket,
            };
            table.open.insert(address.with_port(bound.port()), held);
        }
        Ok(Self {
            bound,
            table: Mutex::new(Some(table)),
            ready,
            limits: Arc::default(),
            open_at,
            runtime: Handle::current(),
        })
    }

    /// The most bytes of a datagram that can be sent for `entry`, whatever its
    /// interface takes; `None` if it could not be kept from being fragmented.
    ///
    /// While there is no socket at its address, none sets a limit. Nothing can
    /// be sent then, so no datagram is too large for that. When one comes or
    /// goes, [`limits_changed`](Self::limits_changed) tells.
    pub(crate) fn largest_unfragmented<I>(&self, entry: &LinkEntry<I>) -> Option<usize> {
        let peer = entry.id.peer.ip();
        let table = lock(&self.table);
        let held = table
            .as_ref()
            .and_then(|table| table.open.get(&entry.id.local));
        match held {
            Some(held) => held.socket.limits.largest_unfragmented(peer),
            None => Some(sys::largest_payload(peer)),
        }
    }

    /// Waits until a socket that was missing is opened, or one may have gone,
    /// after this call and at whichever address: another limit may hold then.
    pub(crate) fn limits_changed(&self) -> impl Future<Output = ()> + use<> {
        let limits = Arc::clone(&self.limits);
        let times = limits.times();
        async move { limits.changed_from(times).await }
    }

    /// Has the waits of [`limits_changed`](Self::limits_changed) end, after
    /// [`keep`](Self::keep). It can wake a task, so none of the locks that
    /// `keep` was called under may be held.
    pub(crate) fn tell_limits_changed(&self) {
        self.limits.tell();
    }

    /// Whether there is a socket at `address`.
    pub(crate) fn is_open(&self, address: &LocalAddress) -> bool {
        let table = lock(&self.table);
        let local = address.with_port(self.bound.port());
        table
            .as_ref()
            .is_some_and(|table| table.open.contains_key(&local))
    }

    /// The socket that sends for `entry`: the one at its local address, whether
    /// or not its interface is a loopback one. One that is missing is opened if,
    /// by `interfaces`, the address has not left the interface it was on when the
    /// link was made: it may be on another now, which this binding does not cover.
    ///
    /// `interfaces` is held until the socket is in the table. So if the address
    /// leaves later, [`keep`](Self::keep) comes after that and takes it out.
    pub(crate) fn sender<I>(
        &self,
        entry: &LinkEntry<I>,
        interfaces: impl Deref<Target = Interfaces>,
    ) -> io::Result<Arc<Socket>> {
        let not_there = || io::Error::from_raw_os_error(sys::ADDRESS_NOT_AVAILABLE);
        let obtained = {
            let mut table = lock(&self.table);
            let table = table.as_mut().ok_or_else(not_there)?;
            // The link's own interface may not be the lowest with the address.
            // The socket goes when the address leaves that one, as the link does.
            let address = entry
                .attachment
                .local_address()
                .filter(|address| interfaces.still_has(address))
                .ok_or_else(not_there)?;
            self.obtain(table, entry.id.local, address)
                .map_err(BindError::into_system_error)?
        };
        drop(interfaces);
        Ok(match obtained {
            Obtained::Open(socket) => socket,
            Obtained::New(socket) => {
                self.start_reading(&socket);
                socket
            }
        })
    }

    /// Opens a socket at each of `places` that has none. They are those by
    /// `interfaces`, which are held as in [`sender`](Self::sender). The caller
    /// gives those it opened to [`start_reading`](Self::start_reading), without a lock held.
    pub(crate) fn open_missing(
        &self,
        places: &Places,
        interfaces: impl Deref<Target = Interfaces>,
    ) -> Reopened {
        let mut reopened = Reopened::default();
        for address in &places.wanted {
            let mut table = lock(&self.table);
            let Some(table) = table.as_mut() else {
                return Reopened::default();
            };
            let local = address.with_port(self.bound.port());
            let retry_after = match self.obtain(table, local, *address) {
                Ok(Obtained::Open(_)) => continue,
                Ok(Obtained::New(socket)) => {
                    reopened.sockets.push(socket);
                    continue;
                }
                Err(BindError::AddressNotLocal { .. }) => ADDRESS_RETRY_AFTER,
                // Whoever held the one that was there last may still be closing
                // it. If the port is taken the next time too, it is another's.
                Err(BindError::PortInUse { .. }) if table.closing.remove(&local).is_some() => {
                    ADDRESS_RETRY_AFTER
                }
                Err(_) => REOPEN_AFTER,
            };
            let soonest = reopened.retry_after.unwrap_or(retry_after);
            reopened.retry_after = Some(soonest.min(retry_after));
        }
        drop(interfaces);
        reopened
    }

    /// Has the reader read `socket` too, which is new in the table, and tells
    /// those who wait for [`limits_changed`](Self::limits_changed). It can wake
    /// both, so none of the locks taken to open it may be held.
    pub(crate) fn start_reading(&self, socket: &Socket) {
        read_from_now(socket);
        self.tell_limits_changed();
    }

    /// Takes out the sockets at addresses that have left the interface they were
    /// opened for, also those that have come back since. They close once nobody
    /// holds them. The caller then calls
    /// [`tell_limits_changed`](Self::tell_limits_changed).
    pub(crate) fn keep(&self, interfaces: &Interfaces) {
        let mut table = lock(&self.table);
        let Some(Table { open, closing }) = table.as_mut() else {
            return;
        };
        closing.retain(|_, socket| socket.strong_count() > 0);
        open.retain(|local, held| {
            let stays = interfaces.still_has(&held.address);
            if !stays {
                closing.insert(*local, Arc::downgrade(&held.socket));
            }
            stays
        });
    }

    /// The binding has ended because what it covers is gone: takes out all
    /// sockets, and opens none from now on. Another program, or another binding,
    /// can have the port once nobody holds them.
    pub(crate) fn close(&self) {
        let table = lock(&self.table).take();
        // Closing them takes system calls, which need not hold others up.
        drop(table);
    }

    /// The socket at `local`, which is `address` with the port. If there is
    /// none, it is the one that was there before, or else a new one.
    fn obtain(
        &self,
        table: &mut Table,
        local: SocketAddr,
        address: LocalAddress,
    ) -> Result<Obtained, BindError> {
        let Table { open, closing } = table;
        Ok(match open.entry(local) {
            Entry::Occupied(held) => Obtained::Open(Arc::clone(&held.get().socket)),
            Entry::Vacant(place) => {
                let before = closing.get(&local).and_then(Weak::upgrade);
                let socket = match before {
                    Some(socket) => socket,
                    None => self.open_one(local)?,
                };
                closing.remove(&local);
                let held = place.insert(Held { address, socket });
                Obtained::New(Arc::clone(&held.socket))
            }
        })
    }

    fn open_one(&self, local: SocketAddr) -> Result<Arc<Socket>, BindError> {
        let opened = (self.open_at)(local)?;
        let _in_runtime = self.runtime.enter();
        Socket::new(opened, &self.ready).context(RegisterSnafu)
    }
}

#[cfg(all(test, not(target_os = "linux")))]
impl Sockets {
    /// The socket of a binding with one.
    pub(crate) fn only(&self) -> Arc<Socket> {
        let table = lock(&self.table);
        let open = table.iter().flat_map(|table| table.open.values());
        match open.collect::<Vec<_>>()[..] {
            [held] => Arc::clone(&held.socket),
            ref open => panic!("the binding has {} sockets", open.len()),
        }
    }
}

/// Puts `socket` among those that may have something to read, unless it is
/// there already or the reader has it in hand.
///
/// The reader then finds out whether there is something, and is the only one to
/// call [`Socket::wait_for_more`]. So this is right for a socket in any state: a
/// new one, and one taken up again that waits, is among them, or has had
/// datagrams come meanwhile. None is there twice, and none is left out.
fn read_from_now(socket: &Socket) {
    Arc::clone(&socket.readiness).wake();
}

/// Opens a socket at each of `addresses`, whose port is 0, all on `port`, or for
/// 0 on one that the system chooses and that is free at all of them. `None`
/// stands for one that is not there, or not yet.
fn open_on_one_port(
    port: u16,
    addresses: &[SocketAddr],
    open_at: OpenAt,
) -> Result<Vec<Option<Opened>>, BindError> {
    let mut attempts = 1;
    loop {
        // One that fails has closed what it opened, so none of it is in the way
        // of the next.
        match open_all(port, addresses, open_at) {
            Err(BindError::PortInUse { .. }) if port == 0 && attempts < PORT_ATTEMPTS => {
                attempts += 1;
            }
            result => return result,
        }
    }
}

fn open_all(
    mut port: u16,
    addresses: &[SocketAddr],
    open_at: OpenAt,
) -> Result<Vec<Option<Opened>>, BindError> {
    let mut all = Vec::with_capacity(addresses.len());
    for address in addresses {
        let mut address = *address;
        address.set_port(port);
        all.push(match open_at(address) {
            Ok(opened) => {
                port = opened.local.port();
                Some(opened)
            }
            Err(BindError::AddressNotLocal { .. }) => None,
            Err(error) => return Err(error),
        });
    }
    Ok(all)
}

/// A port that is free on the loopback addresses of `versions`, for a binding
/// that has no address to open a socket at yet. Nothing holds it afterwards:
/// where another program takes it before an address comes, the binding does
/// without a socket there, as wherever one cannot be opened.
fn free_port(versions: IpVersions, open_at: OpenAt) -> Result<u16, BindError> {
    let loopback: [IpAddr; 2] = [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
    let addresses: Vec<_> = loopback
        .into_iter()
        .filter(|address| versions.include(*address))
        .map(|address| SocketAddr::new(address, 0))
        .collect();
    let opened = open_on_one_port(0, &addresses, open_at)?;
    match opened.iter().flatten().next() {
        Some(first) => Ok(first.local.port()),
        None => Err(BindError::AddressNotLocal {
            address: addresses[0].ip(),
        }),
    }
}

#[cfg(test)]
mod tests;
