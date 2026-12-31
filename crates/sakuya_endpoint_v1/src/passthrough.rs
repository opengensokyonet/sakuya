//! What an incoming connection hands off for passthrough forwarding: the
//! server sends no reply and forwards the client's datagrams to another
//! server as they are.
//!
//! A server that may hand connections off reads each first ClientHello
//! before deciding, with a layout of the first flight kept
//! ([`keep_first_flight_layout`](crate::incoming::InitialReceiveSettings::keep_first_flight_layout)).
//! Reading opens the Initial packets in place, so the datagrams read are not
//! kept: [`PassthroughHandoff`] gives what it takes to build them again
//! instead, and the receiver that takes the client's later datagrams as
//! they arrive. Building them, and forwarding, are the host's.

use alloc::{sync::Arc, vec::Vec};
use core::{fmt, future::poll_fn, task::Poll};

use kasen_handshake::server::hello::FirstClientHello;
use nitori_sync::{SharedState as _, Synchronization as _};
use sakuya_connection::v1::{
    first_flight::FirstFlightLayout, input::LogicalPathDatagramReceiver as _,
};
use sakuya_datagram_routing_v1::route::association::MatchAssociation;
use sakuya_link::{Link as _, LinkId};
use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::{ConnectionId, NonEmptyCid};
use sakuya_wire_v1::header::codec::read_long_header_identity_with;
use smallvec::SmallVec;

use crate::{
    choices::{
        ConnectionDatagramReceiver, DatagramOf, EndpointChoices, LinkOf, LocalOf, PeerOf,
        ReceivePosterOf, RegistrationOf, SharedStateOf, SynchronizationOf, claim_copied,
    },
    domain::Domain,
};

/// The identity of a link of an endpoint of the choices `E`.
type LinkIdOf<E> = LinkId<LocalOf<E>, PeerOf<E>>;

/// What an incoming connection hands off for passthrough forwarding, from
/// [`PrereadInput::into_passthrough_handoff`](crate::incoming::PrereadInput::into_passthrough_handoff).
///
/// The first flight was read: its Initial packets are given as the
/// [`layout`](Self::layout), with the first ClientHello their CRYPTO data
/// was, and its 0-RTT packets as they arrived. With the connection IDs and
/// the version, and the Initial keys derived from the client's first
/// destination connection ID (RFC 9001 §5.2), each Initial packet can be
/// built again with the same packet number, size and CRYPTO data.
pub struct PassthroughHandoff<E: EndpointChoices> {
    /// The link the first datagram arrived on, to the client.
    pub link: LinkOf<E>,
    /// The version of the first packet.
    pub version: Version,
    /// The Destination Connection ID of the client's first Initial packet.
    pub client_dcid: ConnectionId,
    /// The client's Source Connection ID.
    pub client_scid: ConnectionId,
    /// The first ClientHello.
    pub client_hello: FirstClientHello,
    /// The layout of the first flight.
    pub layout: FirstFlightLayout,
    /// The 0-RTT packets of the first flight, as they arrived, each in an
    /// allocation of exactly its size, in the order the layout gives their
    /// indices in.
    pub zero_rtt: Vec<Box<[u8]>>,
    /// The receiver of the client's later datagrams.
    pub receiver: PassthroughReceiver<E>,
}

impl<E: EndpointChoices> fmt::Debug for PassthroughHandoff<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassthroughHandoff")
            .field("version", &self.version)
            .field("client_dcid", &self.client_dcid)
            .field("client_scid", &self.client_scid)
            .field("layout", &self.layout)
            .field("zero_rtt", &self.zero_rtt.len())
            .finish_non_exhaustive()
    }
}

/// The receiver of the datagrams of a connection handed off for passthrough
/// forwarding.
///
/// It keeps the registration under the client's first destination
/// connection ID, and those its [`PassthroughRegistrar`] adds; dropping it
/// revokes them all.
#[must_use = "dropping the receiver releases its routing registrations"]
pub struct PassthroughReceiver<E: EndpointChoices> {
    receiver: ConnectionDatagramReceiver<E>,
    /// The registration under the client's first destination connection ID,
    /// kept until the receiver is dropped.
    _initial: Option<RegistrationOf<E>>,
    client: LinkIdOf<E>,
    client_scid: ConnectionId,
    registrar: PassthroughRegistrar<E>,
}

impl<E: EndpointChoices> PassthroughReceiver<E> {
    /// The receiver of the client's datagrams over `client`, whose source
    /// connection ID is `client_scid`, with the registration `initial` under
    /// the client's first destination connection ID.
    pub(crate) fn new(
        domain: Arc<Domain<E>>,
        receiver: ConnectionDatagramReceiver<E>,
        initial: Option<RegistrationOf<E>>,
        client: LinkIdOf<E>,
        client_scid: ConnectionId,
        versions: SmallVec<[Version; 2]>,
    ) -> Self {
        let registrar = PassthroughRegistrar {
            domain,
            accepts_clear: receiver.accepts_clear,
            poster: receiver.poster(),
            versions,
            registrations: SynchronizationOf::<E>::share(Some(Vec::new())),
        };
        Self {
            receiver,
            _initial: initial,
            client,
            client_scid,
            registrar,
        }
    }

    /// What registers more connection IDs for this receiver, while it is
    /// there.
    pub fn registrar(&self) -> PassthroughRegistrar<E> {
        self.registrar.clone()
    }

    /// The next datagram of the connection.
    ///
    /// A datagram found by the client's first destination connection ID is
    /// taken only when it came over the client's link and its first packet is
    /// a long header with the client's source connection ID, as the client's
    /// later Initial and 0-RTT packets are; others are not wanted, and are
    /// left to a new connection. That holds for an empty one too, which a
    /// client may have after a Retry and which any client may send to. A
    /// datagram found by a connection ID the [`registrar`](Self::registrar)
    /// registered is taken as it is.
    ///
    /// The receiver judges each datagram without waiting, so dropping the
    /// future loses none. Registering more connection IDs goes through the
    /// [`registrar`](Self::registrar), apart from the receiver, so it need
    /// not stop a receive.
    pub async fn recv(&mut self) -> DatagramOf<E> {
        let (client, scid) = (&self.client, self.client_scid);
        poll_fn(|cx| {
            loop {
                let mut area = self.receiver.lock();
                let Some(delivery) = area.front() else {
                    match area.poll_ready(cx) {
                        Poll::Ready(()) => continue,
                        Poll::Pending => return Poll::Pending,
                    }
                };
                let wanted = match delivery.route_match().association() {
                    // Only the first registration can be without a
                    // connection ID: the registrar takes none that is empty.
                    MatchAssociation::InitialDcid(_) | MatchAssociation::ZeroCid(_) => {
                        delivery.arrival().link().id() == client
                            && long_header_scid::<E>(
                                delivery.bytes(),
                                delivery.arrival().allows_any_first_byte(),
                            ) == Some(scid)
                    }
                    MatchAssociation::LocalCid(_) => true,
                };
                let datagram = wanted.then(|| claim_copied::<E>(delivery));
                let discarded = area.discard_front();
                // it goes outside the receive area: dropping a candidate not
                // claimed may hand the datagram off, and dropping the last
                // use of its link may wake a task
                drop(area);
                drop(discarded);
                if let Some(datagram) = datagram {
                    return Poll::Ready(datagram);
                }
            }
        })
        .await
    }
}

impl<E: EndpointChoices> Drop for PassthroughReceiver<E> {
    fn drop(&mut self) {
        let registrations = self.registrar.registrations.with(Option::take);
        drop(registrations);
    }
}

impl<E: EndpointChoices> fmt::Debug for PassthroughReceiver<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassthroughReceiver")
            .field("client_scid", &self.client_scid)
            .finish_non_exhaustive()
    }
}

/// What registers connection IDs for a [`PassthroughReceiver`], apart from
/// it, so that registering does not wait for a datagram being received.
pub struct PassthroughRegistrar<E: EndpointChoices> {
    domain: Arc<Domain<E>>,
    accepts_clear: bool,
    poster: ReceivePosterOf<E>,
    versions: SmallVec<[Version; 2]>,
    /// The registrations, `None` once the receiver was dropped, in the
    /// wrapper the host chose.
    registrations: SharedStateOf<E, Option<Vec<RegistrationOf<E>>>>,
}

impl<E: EndpointChoices> PassthroughRegistrar<E> {
    /// Registers `cid` as a local connection ID for the receiver: the
    /// datagrams sent to it come there, until the receiver is dropped. Once
    /// it was, this does nothing.
    pub fn register(&self, cid: NonEmptyCid) {
        // Registered within the borrow, so that the receiver cannot be
        // dropped in between; the index is apart from the wrapper.
        self.registrations.with(|registrations| {
            if let Some(registrations) = registrations.as_mut() {
                registrations.push(self.domain.register_forwarding(
                    MatchAssociation::LocalCid(cid),
                    self.poster.clone(),
                    self.accepts_clear,
                    self.versions.iter().copied(),
                ));
            }
        });
    }
}

impl<E: EndpointChoices> Clone for PassthroughRegistrar<E> {
    fn clone(&self) -> Self {
        Self {
            domain: Arc::clone(&self.domain),
            accepts_clear: self.accepts_clear,
            poster: self.poster.clone(),
            versions: self.versions.clone(),
            registrations: self.registrations.clone(),
        }
    }
}

impl<E: EndpointChoices> fmt::Debug for PassthroughRegistrar<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassthroughRegistrar")
            .finish_non_exhaustive()
    }
}

/// The source connection ID of the first packet of the datagram `bytes`
/// when it is a long header recognized by `E::VersionRecognizer`.
fn long_header_scid<E: EndpointChoices>(bytes: &[u8], clear: bool) -> Option<ConnectionId> {
    read_long_header_identity_with(bytes, &E::VersionRecognizer::default(), clear.into())
        .map(|identity| identity.scid())
}
