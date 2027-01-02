//! Each connection chooses a role independently of its routing domain.
//!
//! [Ready inputs](crate::incoming::registered::ReadyInput) use an
//! [accepting server](AcceptingServer) and
//! [outgoing links](crate::outgoing::OutgoingLink) a
//! [connecting client](ConnectingClient).

use alloc::sync::Arc;
use core::{fmt, marker::PhantomData};

use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionComposition, PartsKeep},
    protocol::{Empty, PacketVersionSpec, Protocol, ProtocolFold, ProtocolList},
    share::InitialLogicalPathKey,
    start::PartStarts,
    v1::{
        self, ClientSide, ServerSide,
        common_choices::{ClientHandshakeTypes, ServerHandshakeTypes},
    },
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire_v1::header::VersionRecognizer;

use crate::{
    address_token::{AddressTokens, DatedNewTokenIssuer},
    choices::{ConnectionDatagramReceiver, EndpointChoices, LinkOf, PeerOf, ResetTokensOf},
    client_token::{AddressTokenStore, KeyedAddressTokenSink},
    issuer::EndpointConnectionIdIssuer,
    part::{ConnectionPartsOf, EndpointMarkers, EndpointRootConfig, PartConfigs},
};

mod sealed {
    /// Limits endpoint roles to the client and server adapters.
    pub trait Sealed {}
}

/// Supertrait chain asserting that a [`PacketVersionSpec`] uses recognizer `R`
/// and wire tag `R::Version`.
pub trait VersionSpecIs<R: VersionRecognizer>:
    PacketVersionSpec<Recognizer = R, Version = R::Version>
{
}

impl<S, R> VersionSpecIs<R> for S
where
    R: VersionRecognizer,
    S: PacketVersionSpec<Recognizer = R, Version = R::Version>,
{
}

/// Supertrait chain asserting that a [`Protocol`] uses recognizer `R` and wire
/// tag `R::Version`.
pub trait ProtocolVersionIs<R: VersionRecognizer>: Protocol<Version: VersionSpecIs<R>> {}

impl<P, R> ProtocolVersionIs<R> for P
where
    R: VersionRecognizer,
    P: Protocol<Version: VersionSpecIs<R>>,
{
}

/// Supertrait chain asserting that a [`ProtocolList`] uses recognizer `R` and
/// wire tag `R::Version`.
pub trait ConnectionPartsVersionIs<R: VersionRecognizer>:
    ProtocolList + ProtocolFold<Empty, Output: ProtocolVersionIs<R>>
{
}

impl<L, R> ConnectionPartsVersionIs<R> for L
where
    R: VersionRecognizer,
    L: ProtocolList,
    L::Output: ProtocolVersionIs<R>,
{
}

/// The server composition and token issuer for one admitted attempt.
pub trait AcceptingServerRole<E: EndpointChoices>: Sized + sealed::Sealed {
    /// The choices of the role's connections:
    /// [`ServerConnectionChoices`] of the host's choices. Each connection
    /// takes the tokens of its NEW_TOKEN frames from an issuer the role's
    /// address validation tokens give ([`AddressTokens::new_token_issuer`]),
    /// dated by the endpoint's calendar clock ([`DatedNewTokenIssuer`]).
    type Choices: EndpointConnectionChoices<
            E,
            Side: ServerSide<NewTokenIssuer = DatedIssuerOf<E, IssuerOf<E, Self::Tokens>>>,
        >;
    /// The list of parts of the endpoint the role makes its connections
    /// with; they are connections of the list it stands for
    /// ([`ConnectionPartsOf`]).
    type Parts: EndpointPartList<Self::Choices>
        + EndpointMarkers<Connection: ConnectionPartsVersionIs<E::VersionRecognizer>>;
    /// The address validation tokens.
    type Tokens: AddressTokens<PeerOf<E>>;
    /// The composition that makes and drives the role's connections.
    type Composition: ConnectionComposition<Choices = Self::Choices, Protocol = ConnectionPartsOf<Self::Parts>>;
}

/// The issuer of the NEW_TOKEN tokens that the address validation tokens
/// `Tk` of an endpoint of the choices `E` give its server connections.
type IssuerOf<E, Tk> = <Tk as AddressTokens<PeerOf<E>>>::NewTokenIssuer;

/// The issuer `Ti`, dated by the calendar clock of an endpoint of the
/// choices `E`.
type DatedIssuerOf<E, Ti> = DatedNewTokenIssuer<Ti, Arc<<E as EndpointChoices>::WallClock>>;

/// The client composition, token store and Retry policy for one outgoing link.
pub trait ConnectingClientRole<E: EndpointChoices>: Sized + sealed::Sealed {
    /// The choices of the role's connections:
    /// [`ClientConnectionChoices`] of the host's choices. Each connection
    /// puts the tokens its server gives into the store, under the server
    /// name it was made for ([`KeyedAddressTokenSink`]).
    type Choices: EndpointConnectionChoices<
            E,
            Side: ClientSide<
                TokenSink = KeyedAddressTokenSink<Self::AddressTokens>,
                RetryPolicy = Self::RetryPolicy,
            >,
        >;
    /// The list of parts of the endpoint the role makes its connections
    /// with; they are connections of the list it stands for
    /// ([`ConnectionPartsOf`]).
    type Parts: EndpointPartList<Self::Choices>
        + EndpointMarkers<Connection: ConnectionPartsVersionIs<E::VersionRecognizer>>;
    /// Where the address validation tokens servers give are kept.
    type AddressTokens: AddressTokenStore + Clone + 'static;
    /// What decides whether a connection goes on after a valid Retry.
    type RetryPolicy: v1::retry::ClientRetryPolicy + Clone + 'static;
    /// The composition that makes and drives the role's connections.
    type Composition: ConnectionComposition<Choices = Self::Choices, Protocol = ConnectionPartsOf<Self::Parts>>;
}

// ---- the choices of the roles' connections ----

/// The choices of the connections of an endpoint of the choices `E`: what
/// the endpoint fixes of version 1's choices, all but the side. Both roles'
/// connection choices give it ([`ServerConnectionChoices`],
/// [`ClientConnectionChoices`]).
pub trait EndpointConnectionChoices<E: EndpointChoices>:
    v1::Choices<
        Clock = E::Clock,
        Link = LinkOf<E>,
        Crypto = E::Crypto,
        Receiver = ConnectionDatagramReceiver<E>,
        ResetTokenRegistry = ResetTokensOf<E>,
        ConnectionIdIssuer = EndpointConnectionIdIssuer<E>,
    >
{
}

impl<E: EndpointChoices, T> EndpointConnectionChoices<E> for T where
    T: v1::Choices<
            Clock = E::Clock,
            Link = LinkOf<E>,
            Crypto = E::Crypto,
            Receiver = ConnectionDatagramReceiver<E>,
            ResetTokenRegistry = ResetTokensOf<E>,
            ConnectionIdIssuer = EndpointConnectionIdIssuer<E>,
        >
{
}

/// A list of parts of an endpoint that it makes connections of the choices
/// `T` with: each part has its configuration, each part of the connection
/// it stands for its share of the connection node
/// ([`ConnectionPartsOf`]), and the connection has an initial logical path key.
pub trait EndpointPartList<T: v1::Choices>:
    Sized
    + EndpointMarkers<Connection: ConnectionPartList<T, Self>>
    + PartConfigs<T, ConnectionPartsOf<Self>>
    + EndpointRootConfig<T, ConnectionPartsOf<Self>>
    + 'static
{
}

impl<T: v1::Choices, L> EndpointPartList<T> for L where
    L: EndpointMarkers<Connection: ConnectionPartList<T, L>>
        + PartConfigs<T, ConnectionPartsOf<L>>
        + EndpointRootConfig<T, ConnectionPartsOf<L>>
        + 'static
{
}

/// The list of parts of the connections of the choices `T` an endpoint
/// with the list of parts `EL` makes: each part has the share of the
/// connection node that `EL` makes the start values of, and the connection
/// has an initial logical path key.
pub trait ConnectionPartList<T: v1::Choices, EL: PartConfigs<T, Self>>:
    Sized
    + ProtocolList
    + ProtocolFold<
        Empty,
        Output: Protocol<Version: PacketVersionSpec<Version: VersionProtection<T::Crypto>>>,
    > + PartStarts<T, Self, Inputs = <EL as PartConfigs<T, Self>>::Args>
    + InitialLogicalPathKey
    + PartsKeep<T, Self>
    + 'static
{
}

impl<T: v1::Choices, EL: PartConfigs<T, L>, L> ConnectionPartList<T, EL> for L where
    L: ProtocolList
        + ProtocolFold<
            Empty,
            Output: Protocol<Version: PacketVersionSpec<Version: VersionProtection<T::Crypto>>>,
        > + PartStarts<T, L, Inputs = <EL as PartConfigs<T, L>>::Args>
        + InitialLogicalPathKey
        + PartsKeep<T, L>
        + 'static
{
}

/// The choices of the connections of a server role of an endpoint of the
/// choices `E`: the host's choices are `U`, which also names the types of
/// the handshake ([`ServerHandshakeTypes`]), the NEW_TOKEN tokens come from
/// the issuer `Ti`, and the endpoint fixes the rest.
pub struct ServerConnectionChoices<E, U, Ti>(Marker<(E, U, Ti)>);

impl<E, U, Ti> fmt::Debug for ServerConnectionChoices<E, U, Ti> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerConnectionChoices")
    }
}

impl<E, U, Ti> ConnectionChoices for ServerConnectionChoices<E, U, Ti>
where
    E: EndpointChoices,
    U: 'static,
    Ti: 'static,
{
    type Clock = E::Clock;
    type Link = LinkOf<E>;
}

impl<E, U, Ti> v1::common_choices::V1Choices for ServerConnectionChoices<E, U, Ti>
where
    E: EndpointChoices,
    U: v1::common_choices::CommonHostChoices<Self>
        + ServerHandshakeTypes<AlertError: 'static, Target: 'static>,
    Ti: 'static,
{
    type Side = v1::Server<U, DatedIssuerOf<E, Ti>>;
    type Host = U;
}
impl<E, U, Ti> v1::state_choices::StateMakerChoices for ServerConnectionChoices<E, U, Ti>
where
    E: EndpointChoices,
    U: 'static,
    Ti: 'static,
{
    type Crypto = E::Crypto;
    type ResetTokenRegistry = ResetTokensOf<E>;
    type ConnectionIdIssuer = EndpointConnectionIdIssuer<E>;
}
impl<E, U, Ti> v1::MakerChoices for ServerConnectionChoices<E, U, Ti>
where
    E: EndpointChoices,
    U: 'static,
    Ti: 'static,
{
    type Receiver = ConnectionDatagramReceiver<E>;
    type PathDelivery = crate::issuer::PosterPathDelivery<E>;
}

/// The choices of the connections of a client role of an endpoint of the
/// choices `E`: the host's choices are `U`, which also names the types of
/// the handshake ([`ClientHandshakeTypes`]), with the store `St` of address
/// validation tokens and the Retry policy `Rp`, and the endpoint fixes the
/// rest.
pub struct ClientConnectionChoices<E, U, St, Rp>(Marker<(E, U, St, Rp)>);

impl<E, U, St, Rp> fmt::Debug for ClientConnectionChoices<E, U, St, Rp> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientConnectionChoices")
    }
}

impl<E, U, St, Rp> ConnectionChoices for ClientConnectionChoices<E, U, St, Rp>
where
    E: EndpointChoices,
    U: 'static,
    St: 'static,
    Rp: 'static,
{
    type Clock = E::Clock;
    type Link = LinkOf<E>;
}

impl<E, U, St, Rp> v1::common_choices::V1Choices for ClientConnectionChoices<E, U, St, Rp>
where
    E: EndpointChoices,
    U: v1::common_choices::CommonHostChoices<Self> + ClientHandshakeTypes<AlertError: 'static>,
    St: AddressTokenStore + Clone + 'static,
    Rp: v1::retry::ClientRetryPolicy + Clone + 'static,
{
    type Side = v1::Client<U, KeyedAddressTokenSink<St>, Rp>;
    type Host = U;
}
impl<E, U, St, Rp> v1::state_choices::StateMakerChoices for ClientConnectionChoices<E, U, St, Rp>
where
    E: EndpointChoices,
    U: 'static,
    St: AddressTokenStore + Clone + 'static,
    Rp: v1::retry::ClientRetryPolicy + Clone + 'static,
{
    type Crypto = E::Crypto;
    type ResetTokenRegistry = ResetTokensOf<E>;
    type ConnectionIdIssuer = EndpointConnectionIdIssuer<E>;
}
impl<E, U, St, Rp> v1::MakerChoices for ClientConnectionChoices<E, U, St, Rp>
where
    E: EndpointChoices,
    U: 'static,
    St: AddressTokenStore + Clone + 'static,
    Rp: v1::retry::ClientRetryPolicy + Clone + 'static,
{
    type Receiver = ConnectionDatagramReceiver<E>;
    type PathDelivery = crate::issuer::PosterPathDelivery<E>;
}

/// The server role for connections of the composition `C`, of the
/// endpoint's list of parts `L`, with the address validation tokens `Tk`.
/// Its connections' choices are `C::Choices`.
pub struct AcceptingServer<C, L, Tk>(Marker<(C, L, Tk)>);

/// What a role type holds of its parameters: nothing.
type Marker<T> = PhantomData<fn() -> T>;

impl<C, L, Tk> fmt::Debug for AcceptingServer<C, L, Tk> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AcceptingServer")
    }
}

impl<C, L, Tk> sealed::Sealed for AcceptingServer<C, L, Tk> {}

impl<E, C, L, Tk> AcceptingServerRole<E> for AcceptingServer<C, L, Tk>
where
    E: EndpointChoices,
    C: ConnectionComposition<Protocol = ConnectionPartsOf<L>>,
    C::Choices: EndpointConnectionChoices<
            E,
            Side: ServerSide<NewTokenIssuer = DatedIssuerOf<E, IssuerOf<E, Tk>>>,
        >,
    L: EndpointPartList<C::Choices>
        + EndpointMarkers<Connection: ConnectionPartsVersionIs<E::VersionRecognizer>>,
    Tk: AddressTokens<PeerOf<E>> + 'static,
{
    type Choices = C::Choices;
    type Parts = L;
    type Tokens = Tk;
    type Composition = C;
}

/// The client role for connections of the composition `C`, of the
/// endpoint's list of parts `L`, with the store `St` of address validation
/// tokens and the Retry policy `Rp`. Its connections' choices are
/// `C::Choices`.
pub struct ConnectingClient<C, L, St, Rp>(Marker<(C, L, St, Rp)>);

impl<C, L, St, Rp> fmt::Debug for ConnectingClient<C, L, St, Rp> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectingClient")
    }
}

impl<C, L, St, Rp> sealed::Sealed for ConnectingClient<C, L, St, Rp> {}

impl<E, C, L, St, Rp> ConnectingClientRole<E> for ConnectingClient<C, L, St, Rp>
where
    E: EndpointChoices,
    C: ConnectionComposition<Protocol = ConnectionPartsOf<L>>,
    C::Choices: EndpointConnectionChoices<
            E,
            Side: ClientSide<TokenSink = KeyedAddressTokenSink<St>, RetryPolicy = Rp>,
        >,
    L: EndpointPartList<C::Choices>
        + EndpointMarkers<Connection: ConnectionPartsVersionIs<E::VersionRecognizer>>,
    St: AddressTokenStore + Clone + 'static,
    Rp: v1::retry::ClientRetryPolicy + Clone + 'static,
{
    type Choices = C::Choices;
    type Parts = L;
    type AddressTokens = St;
    type RetryPolicy = Rp;
    type Composition = C;
}
