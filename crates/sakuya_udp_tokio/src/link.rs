//! The link: one peer on a binding's socket, from one local address.

use core::{
    fmt,
    future::{Future, Ready},
    marker::PhantomData,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    ops::{Deref, DerefMut},
    pin::pin,
    sync::atomic::Ordering,
};
use std::{io, io::IoSlice, sync::Arc};

use futures_util::future::{Either, select};
use nitori_clock::MonotonicClock;
use sakuya_link::{
    ArrivalFacts, EcnMarking, Link, LinkId, MIN_DATAGRAM_SIZE, OutgoingDatagram, ReceivedDatagram,
    SendAcceptance,
};
use snafu::Snafu;

use crate::{
    BindingEndedError,
    demux::{Arrived, LinkEntry, QueuedPayload},
    gso::GsoProbeGuard,
    request::InterfaceIndex,
    shared::Shared,
    sys::{self, Failure},
};

/// The socket of a UDP link failed: why the link, its binding and all of
/// the binding's other links ended, when that is why
/// ([`BindingEndedError::SocketFailed`]).
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[snafu(display("the socket failed"))]
pub struct SocketFailedError {
    /// The error of the socket call that failed.
    pub(crate) source: SystemError,
}

/// An error of the system by its code, which can be cloned and compared as
/// [`io::Error`] cannot. It reads like that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("{}", io::Error::from_raw_os_error(*code)))]
pub(crate) struct SystemError {
    code: i32,
}

impl SystemError {
    /// The error that a socket failed with. One without a code, as when the
    /// runtime is shut down, is that of a bad socket.
    pub(crate) fn of_socket(error: &io::Error) -> Self {
        Self {
            code: error.raw_os_error().unwrap_or(sys::BAD_SOCKET),
        }
    }
}

/// Why [`UdpLink::send`](Link::send) gave up the first datagram it had not
/// sent.
#[derive(Debug, Snafu)]
#[non_exhaustive]
pub enum SendDatagramError {
    /// The kernel refused the datagram, for example because it is larger
    /// than the interface allows.
    #[snafu(display("the datagram was not sent"))]
    Refused {
        /// The error of `sendmsg`, or of opening the socket of the link's
        /// interface.
        source: io::Error,
    },
    /// The link has ended.
    #[snafu(display("the link has ended"), context(false))]
    Ended {
        /// Why the link ended.
        source: LinkEndedError,
    },
}

/// Why a [`UdpLink`] has ended: the error of its
/// [`recv`](Link::recv), the output of its [`ended`](Link::ended), and
/// why [`max_datagram_size`](Link::max_datagram_size) cannot be told.
///
/// The first reason is the one kept.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[non_exhaustive]
pub enum LinkEndedError {
    /// The binding of the link has ended, and every link of it with it.
    #[snafu(display("the link has ended"), context(false))]
    BindingEnded {
        /// Why the binding ended.
        source: BindingEndedError,
    },
    /// The network under the link was disconnected: its interface lost its
    /// connection, was taken down, or is gone. A link made after it is
    /// connected again is another link, also between the same two ends.
    #[snafu(display("interface number {interface} was disconnected"))]
    Disconnected {
        /// The interface.
        interface: InterfaceIndex,
    },
    /// The local address of the link left the host, while its binding covers
    /// other addresses.
    #[snafu(display("{address} is no longer an address of this host"))]
    AddressGone {
        /// The address.
        address: IpAddr,
    },
}

/// A link to one peer over a [`UdpBinding`](crate::UdpBinding)'s socket.
///
/// Its clones share the link; when the last one is dropped the link is
/// closed, and later datagrams from the peer make a new link.
///
/// The sockets of a binding are read by whichever of its receives and accepts
/// holds the reader's turn, for all of them; the others wait for their own
/// datagrams. So every task that receives on links of one binding must be
/// polled when woken: while the reader's task is not, no link of the binding
/// receives. Several receives on one link may be pending at once; each
/// datagram goes to one of them.
///
/// A link belongs to one interface, and to the connection that one had when
/// the link was made. It sends everything through that interface, wherever the
/// routes of the host lead, has its size limit from it, and ends when it is
/// disconnected or the local address is gone. What arrives for the link may
/// come on any interface.
///
/// - A link connected to belongs to the interface it was connected through:
///   from a binding of one address, the interface that has the address, also
///   when the routes to the peer lead through another one. Nothing the link
///   sends arrives then, unless a route leads there through its interface too.
/// - A link that a new peer's datagram made belongs to the interface that came
///   in on, if a route leads to the peer through it, and otherwise to the one
///   the routes lead through. On a binding of one interface it is always the
///   first. Policy rules count that go by addresses, ports or interfaces, but
///   not those that go by a firewall mark, which is unknown here: a host that
///   replies by marks needs a route of any metric through the interface in its
///   main table too.
/// - A link to an IPv6 address of this host itself, from a binding of the whole
///   host, belongs to the interface that has the address, although what it sends
///   does not leave the host.
///
/// That is settled when the link is made. When the routes, or the interface the
/// peer's datagrams come in on, change later while the first interface stays
/// connected, the link still sends through the first.
///
/// GSO fallback applies per link rather than to the whole binding: if a
/// multi-datagram GSO send is refused (`EIO`, `EINVAL` or `EMSGSIZE`) and a
/// single-datagram send succeeds, GSO is paused only on that link. Once the
/// cooldown (starting at 30 s and doubling up to 600 s on repeated probe
/// failures) and 64 successful single-datagram sends have passed, the next
/// eligible multi-datagram batch probes GSO again. ECN is per link too, but for
/// good: once a marked send is refused and an unmarked one succeeds, that link
/// marks no more.
#[must_use = "dropping the last link handle releases its receive queue"]
pub struct UdpLink<C: MonotonicClock + 'static> {
    entry: Arc<LinkEntry<C::Instant>>,
    shared: Arc<Shared<C>>,
}

impl<C: MonotonicClock + 'static> UdpLink<C> {
    /// A new clone of the link of `entry`.
    pub(crate) fn from_entry(entry: Arc<LinkEntry<C::Instant>>, shared: &Arc<Shared<C>>) -> Self {
        entry.clones.fetch_add(1, Ordering::Relaxed);
        Self {
            entry,
            shared: Arc::clone(shared),
        }
    }

    pub(crate) fn entry(&self) -> &Arc<LinkEntry<C::Instant>> {
        &self.entry
    }

    fn arrived(&self, arrived: Arrived<C::Instant>) -> ReceivedDatagram<UdpLentPayload<'_>, Self> {
        ReceivedDatagram::new(
            UdpLentPayload {
                bytes: arrived.payload,
                link: PhantomData,
            },
            ArrivalFacts::new(self.clone(), arrived.at, arrived.ecn),
        )
    }

    /// Waits for the end of the link, alone or with its binding.
    fn end_reached(&self) -> impl Future<Output = LinkEndedError> + use<C> {
        let own = Arc::clone(&self.entry.end);
        let binding = Arc::clone(&self.shared.end);
        let network = Arc::clone(&self.shared.network);
        let clock = self.shared.clock.clone();
        async move {
            let (own, binding) = (pin!(own.reached()), pin!(binding.reached()));
            match network.during(&clock, select(own, binding)).await {
                Either::Left((reason, _)) => reason.clone(),
                Either::Right((reason, _)) => reason.clone().into(),
            }
        }
    }

    /// The end of the link, or the next datagram queued; `None` when a
    /// receive has to wait.
    fn queued(&self) -> Option<Result<Arrived<C::Instant>, LinkEndedError>> {
        if let Some(end) = self.shared.link_end(&self.entry) {
            return Some(Err(end));
        }
        self.entry.pop().map(Ok)
    }

    async fn receive(&self) -> Result<ReceivedDatagram<UdpLentPayload<'_>, Self>, LinkEndedError> {
        let shared = &self.shared;
        let entry = &*self.entry;
        loop {
            // One system call can queue many datagrams; those after the first
            // are taken without a wait being set up. The permit that their
            // arrival leaves makes a later wait look once more.
            if let Some(queued) = self.queued() {
                return queued.map(|datagram| self.arrived(datagram));
            }
            let mut arrived = pin!(entry.arrived.notified());
            // In the queue before looking at the datagrams again: two that
            // arrive before the wait is first polled would leave one permit,
            // and wake one of two receives.
            arrived.as_mut().enable();
            if let Some(queued) = self.queued() {
                return queued.map(|datagram| self.arrived(datagram));
            }
            let turn = pin!(shared.reader.acquire());
            if let Either::Right((Ok(permit), _)) = select(arrived, turn).await {
                shared.read(Some(entry)).await;
                drop(permit);
            }
        }
    }

    async fn send_batch(
        shared: Arc<Shared<C>>,
        entry: Arc<LinkEntry<C::Instant>>,
        batch: &[OutgoingDatagram<'_>],
    ) -> Result<SendAcceptance<C::Instant>, SendDatagramError> {
        let peer = entry.id.peer;
        shared.network.refresh();
        // before a socket is opened for it
        if let Some(end) = shared.link_end(&entry) {
            return Err(end.into());
        }
        let socket = match shared.sender(&entry) {
            Ok(socket) => socket,
            Err(source) => {
                #[cfg(not(target_os = "linux"))]
                if sys::failure(&source) == Failure::AddressGone {
                    shared.network.read_again();
                }
                return Err(match shared.link_end(&entry) {
                    Some(end) => end.into(),
                    None => SendDatagramError::Refused { source },
                });
            }
        };
        // What this send has left out after the kernel refused it: a link
        // pauses GSO, and stops marking ECN, only once a send without it went
        // through, since the same refusal can come from the datagram or its
        // peer instead.
        let mut without = Without::Nothing;
        let mut probe_guard = None;
        // Asked once: were the mark gone from one try to the next because of
        // another send, this one would put down its refusal to GSO.
        let marks =
            batch[0].ecn != EcnMarking::NotEct && entry.may_mark_ecn.load(Ordering::Relaxed);
        loop {
            if let Some(end) = shared.link_end(&entry) {
                return Err(end.into());
            }
            let first = &batch[0];
            // A GSO batch names its datagrams' size; one too large for that
            // goes alone.
            let size = u16::try_from(first.payload.len()).ok();
            let max_gso_count = size.map_or(1, |_| gso_prefix(batch));
            let can_gso_multi = max_gso_count > 1;
            let use_gso = if without == Without::Nothing {
                if probe_guard.is_some() {
                    can_gso_multi
                } else {
                    let (allow_gso, guard) = entry.begin_gso_attempt(&shared.clock, can_gso_multi);
                    probe_guard = guard;
                    allow_gso
                }
            } else {
                false
            };
            let count = if use_gso { max_gso_count } else { 1 };
            let segment = size.filter(|_| count > 1);
            let ecn = (marks && without != Without::Ecn).then(|| ecn_bits(first.ecn));
            let slices: Vec<IoSlice<'_>> = batch[..count]
                .iter()
                .map(|d| IoSlice::new(d.payload))
                .collect();
            let send = sys::Send {
                payloads: &slices,
                peer,
                ecn,
                #[cfg(target_os = "linux")]
                local_ip: entry.id.local.ip(),
                #[cfg(target_os = "linux")]
                interface: entry.attachment.interface,
                segment,
                #[cfg(target_os = "linux")]
                ipv6_socket: socket.local.is_ipv6(),
            };
            let generation = shared.network.generation();
            let error = match socket.io.try_send(&send) {
                Ok(()) => {
                    let at = shared.clock.now();
                    settle_send_gso_outcome(
                        &entry,
                        &shared.clock,
                        at,
                        without,
                        segment.is_some(),
                        &mut probe_guard,
                    );
                    let count = NonZeroUsize::new(count).expect("a batch is not empty");
                    return Ok(SendAcceptance { count, at });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    // The end of the binding stops the wait; the loop then
                    // gives it as the error.
                    if let Some(Err(error)) = shared
                        .unless_ended(Some(&entry), socket.io.writable())
                        .await
                    {
                        shared.fail(&error);
                    }
                    continue;
                }
                Err(error) => error,
            };
            let failure = sys::failure(&error);
            // The system may no longer have the address without having told. Nor
            // does Windows tell of every change of an MTU: if this one is another
            // now, this refusal does not count against the new one. That of a
            // single datagram tried after a batch does, as it was tried under it.
            #[cfg(not(target_os = "linux"))]
            if failure == Failure::AddressGone || cfg!(windows) && failure == Failure::TooLarge {
                shared.network.read_again();
                if let Some(end) = shared.link_end(&entry) {
                    return Err(end.into());
                }
            }
            match after_failure(failure, segment.is_some(), ecn.is_some()) {
                AfterFailure::TryAgain => {}
                AfterFailure::TryWithout(left_out) => without = left_out,
                AfterFailure::EndBinding => shared.fail(&error),
                AfterFailure::GiveUp { too_large } => {
                    if too_large {
                        let size = first.payload.len();
                        entry.size_refused(&shared.network, generation, size);
                    }
                    return Err(SendDatagramError::Refused { source: error });
                }
            }
        }
    }
}

/// Updates what is known of GSO and ECN after a kernel `send` succeeds.
fn settle_send_gso_outcome<C: MonotonicClock>(
    entry: &LinkEntry<C::Instant>,
    clock: &C,
    at: C::Instant,
    without: Without,
    used_gso: bool,
    probe_guard: &mut Option<GsoProbeGuard<C::Instant>>,
) {
    match without {
        Without::Nothing if used_gso => {
            if let Some(guard) = probe_guard.take() {
                guard.confirm_enabled();
            }
        }
        Without::Nothing => {
            if probe_guard.is_none() {
                entry.record_single_send();
            }
        }
        Without::Gso => {
            if let Some(guard) = probe_guard.take() {
                guard.record_failure(clock, at);
            } else {
                entry.record_gso_fallback(clock, at);
            }
        }
        Without::Ecn => {
            entry.may_mark_ecn.store(false, Ordering::Relaxed);
            if probe_guard.is_none() {
                entry.record_single_send();
            }
            // Leaving an armed `probe_guard` in place lets its `Drop` restore
            // `Paused`, since ECN caused the refusal rather than GSO.
        }
    }
}

/// What one send leaves out after the kernel refused it, to learn whether
/// the socket cannot do it. Leaving out ECN leaves out GSO too: a refusal
/// is put down to ECN only after a send without GSO was refused as well.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Without {
    Nothing,
    Gso,
    Ecn,
}

/// What a send does after a system call for it failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AfterFailure {
    /// The same call again.
    TryAgain,
    /// Once more without this.
    TryWithout(Without),
    /// The socket is of no more use, and the binding ends.
    EndBinding,
    /// The first datagram is given up, because it is too large or for another
    /// reason.
    GiveUp { too_large: bool },
}

/// What follows `failure` of a system call that sent a GSO batch if `segmented`,
/// and marked ECN if `marked`.
fn after_failure(failure: Failure, segmented: bool, marked: bool) -> AfterFailure {
    match failure {
        Failure::Interrupted => AfterFailure::TryAgain,
        // A kernel or driver that cannot segment refuses GSO with this or the
        // next: try once without it.
        #[cfg(target_os = "linux")]
        Failure::Segmentation if segmented => AfterFailure::TryWithout(Without::Gso),
        Failure::SendOption if segmented => AfterFailure::TryWithout(Without::Gso),
        // Either the first datagram is too large, or only the batch: the first
        // alone tells.
        Failure::TooLarge if segmented => AfterFailure::TryWithout(Without::Gso),
        // One that refuses the ECN control message: try once unmarked, and
        // without GSO, which was ruled out or not used.
        Failure::SendOption if marked => AfterFailure::TryWithout(Without::Ecn),
        Failure::Fatal => AfterFailure::EndBinding,
        Failure::TooLarge => AfterFailure::GiveUp { too_large: true },
        #[cfg(target_os = "linux")]
        Failure::Segmentation => AfterFailure::GiveUp { too_large: false },
        #[cfg(not(target_os = "linux"))]
        Failure::AddressGone => AfterFailure::GiveUp { too_large: false },
        Failure::SendOption | Failure::Passing => AfterFailure::GiveUp { too_large: false },
    }
}

/// How many datagrams from the start of `batch` one GSO send carries:
/// those of the first one's size and ECN marking, the last of them possibly
/// shorter, within the kernel's limits.
fn gso_prefix(batch: &[OutgoingDatagram<'_>]) -> usize {
    let first = &batch[0];
    let size = first.payload.len();
    if size == 0 {
        return 1;
    }
    let mut count = 1;
    let mut total = size;
    for datagram in &batch[1..] {
        let len = datagram.payload.len();
        if count == sys::MAX_GSO_SEGMENTS
            || datagram.ecn != first.ecn
            || len > size
            || len == 0
            || total + len > sys::MAX_GSO_BYTES
        {
            break;
        }
        count += 1;
        total += len;
        if len < size {
            break;
        }
    }
    count
}

/// The payload a [`UdpLink`] lends: the bytes of one datagram it received.
///
/// The datagram left the link's queue when the receive gave it, and is used
/// up when this is dropped. For a link that was accepted or connected to, it
/// is a slice of the buffer the socket was read into, which the binding
/// reads into again once no slice of it is left, so a receiver drops it as
/// soon as it has the bytes; a datagram that arrived before its link was
/// accepted is a copy of its own.
pub struct UdpLentPayload<'a> {
    bytes: QueuedPayload,
    link: PhantomData<&'a ()>,
}

impl Deref for UdpLentPayload<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.bytes.bytes()
    }
}

impl DerefMut for UdpLentPayload<'_> {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.bytes.bytes_mut()
    }
}

impl fmt::Debug for UdpLentPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("UdpLentPayload").field(&&**self).finish()
    }
}

fn ecn_bits(marking: EcnMarking) -> u8 {
    match marking {
        EcnMarking::NotEct => 0b00,
        EcnMarking::Ect1 => 0b01,
        EcnMarking::Ect0 => 0b10,
    }
}

impl<C: MonotonicClock + 'static> Clone for UdpLink<C> {
    fn clone(&self) -> Self {
        Self::from_entry(Arc::clone(&self.entry), &self.shared)
    }
}

impl<C: MonotonicClock + 'static> Drop for UdpLink<C> {
    fn drop(&mut self) {
        if self.entry.clones.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        // The last clone: close the link, unless a connect found it alive
        // in the table and made a clone in the meantime. From the moment
        // the count is zero, no datagram goes to it and no connect gives
        // it, even before the entry is taken out here.
        let mut demux = self.shared.demux();
        if self.entry.clones.load(Ordering::Acquire) == 0 {
            let key = self.entry.key();
            if demux
                .links
                .get(&key)
                .is_some_and(|entry| Arc::ptr_eq(entry, &self.entry))
            {
                demux.links.remove(&key);
            }
        }
    }
}

impl<C: MonotonicClock + 'static> fmt::Debug for UdpLink<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpLink")
            .field("id", &self.entry.id)
            .field("local", &self.entry.id.local)
            .field("peer", &self.entry.id.peer)
            .finish()
    }
}

impl<C: MonotonicClock + 'static> Link for UdpLink<C> {
    fn allows_any_first_byte(&self) -> bool {
        true
    }

    // Only the address: the socket the link belongs to is named by
    // `LinkId::binding`.
    type Local = SocketAddr;
    type Peer = SocketAddr;
    type LentPayload<'a>
        = UdpLentPayload<'a>
    where
        Self: 'a;
    type Instant = C::Instant;
    type RecvError = LinkEndedError;
    type Recv<'a>
        = impl Future<Output = Result<ReceivedDatagram<UdpLentPayload<'a>, Self>, LinkEndedError>>
        + 'a
    where
        Self: 'a;
    type Ended = impl Future<Output = LinkEndedError>;
    type MaxDatagramSizeError = LinkEndedError;
    type SendError = SendDatagramError;
    type Send<'a> =
        impl Future<Output = Result<SendAcceptance<C::Instant>, SendDatagramError>> + 'a;
    type MaxDatagramSizeChanged = impl Future<Output = ()>;
    type ConnectBeside = Ready<Result<Self, !>>;

    fn id(&self) -> &LinkId<SocketAddr, SocketAddr> {
        &self.entry.id
    }

    fn may_mark_ecn(&self) -> bool {
        self.entry.may_mark_ecn.load(Ordering::Relaxed)
    }

    /// The MTU of the link's interface, on Windows that for the peer's IP
    /// version, less the IP and UDP headers, at most
    /// what one UDP datagram carries, or [`MIN_DATAGRAM_SIZE`] when the
    /// socket could not be kept from fragmenting this peer's IP version.
    /// Once the link ends, it gives the reason.
    ///
    /// It is less where the system has refused a datagram within that as too
    /// large, as it does when IPsec adds to what the link sends: below the
    /// smallest one refused, but for that not below [`MIN_DATAGRAM_SIZE`]. It
    /// stays so until an interface or address of this host changes, also when
    /// what was in the way is gone before.
    ///
    /// Each call takes in what the runtime has seen the system report, so it
    /// follows a change of the MTU without waiting for anything. Windows does not
    /// report every such change ([there](crate#windows)).
    fn max_datagram_size(&self) -> Result<usize, LinkEndedError> {
        let Self { entry, shared } = self;
        shared.network.refresh();
        if let Some(end) = shared.link_end(entry) {
            return Err(end);
        }
        let peer = entry.id.peer.ip();
        let headers = if peer.is_ipv4() { 28 } else { 48 };
        let Some(largest) = shared.sockets.largest_unfragmented(entry) else {
            return Ok(MIN_DATAGRAM_SIZE);
        };
        // Another call has just taken in that the interface is gone, and is
        // about to end the link.
        let known = entry.known_size(&shared.network);
        let mtu = known.mtu.and_then(|known| known.mtu);
        let mtu = mtu.ok_or(LinkEndedError::Disconnected {
            interface: entry.attachment.interface,
        })?;
        let limit = mtu.saturating_sub(headers).min(largest);
        Ok(known
            .lowered
            .map_or(limit, |lowered| limit.min(lowered.size)))
    }

    fn recv(&self) -> Self::Recv<'_> {
        self.receive()
    }

    /// Ready when the link has ended, alone or with its binding. This wait
    /// does not keep the socket open.
    fn ended(&self) -> Self::Ended {
        self.end_reached()
    }

    fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        Self::send_batch(Arc::clone(&self.shared), Arc::clone(&self.entry), batch)
    }

    /// Ready when an interface of this host or an address has changed, when a
    /// refused send has lowered the limit, or when the link has ended. Where each
    /// address has a socket of its own, on macOS and Windows, also when the
    /// binding has opened one that it was without, or may have lost one. A wait made after the end
    /// never ends. It does not keep the socket open.
    fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged {
        // Take the snapshot now: what changes before the first poll counts.
        let network = Arc::clone(&self.shared.network);
        let clock = self.shared.clock.clone();
        network.refresh();
        let seen = network.generation();
        let lowered = Arc::clone(&self.entry.lowered);
        let times = lowered.times();
        let opened = self.shared.sockets.limits_changed();
        let ended = self
            .shared
            .link_end(&self.entry)
            .is_none()
            .then(|| self.end_reached());
        async move {
            match ended {
                Some(ended) => {
                    let changed = pin!(network.changed_from(&clock, seen));
                    let lowered = pin!(lowered.changed_from(times));
                    let opened = pin!(opened);
                    let limits = select(lowered, opened);
                    select(pin!(ended), select(changed, limits)).await;
                }
                None => core::future::pending().await,
            }
        }
    }

    /// The link to `peer` from this link's local address, on the same
    /// binding; ready at once. An IPv4 address mapped into IPv6 is taken as
    /// the IPv4 address it is.
    ///
    /// It is on this link's interface, except beside a link on the loopback
    /// interface to this host itself, where the routes of the host say which
    /// interface leads to `peer`.
    ///
    /// `None` once the link has ended, and for a peer the local address
    /// cannot reach: one of the other IP version, or a link-local one on
    /// another interface.
    fn connect_beside(&self, peer: SocketAddr) -> Option<Self::ConnectBeside> {
        let Self { entry, shared } = self;
        shared.network.refresh();
        if shared.link_end(entry).is_some() {
            return None;
        }
        let peer = sys::canonical(peer);
        let local = entry.id.local.ip();
        if local.is_ipv4() != peer.is_ipv4() {
            return None;
        }
        let link = shared.connect_from(local, entry.attachment.interface, peer);
        Some(core::future::ready(Ok(link.ok()?)))
    }

    fn datagram_size_conclusion(&self) -> usize {
        self.entry.conclusion.load(Ordering::Relaxed)
    }

    fn record_datagram_size_confirmed(&self, size: usize) {
        self.entry.conclusion.fetch_max(size, Ordering::Relaxed);
    }

    fn record_datagram_size_lowered(&self, size: usize) {
        self.entry
            .conclusion
            .fetch_min(size.max(MIN_DATAGRAM_SIZE), Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests;
