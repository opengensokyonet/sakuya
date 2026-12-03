//! The calls of the native version 1 connection.

use bytes::Bytes;
use kasen_handshake::{
    client::engine::ClientHandshakeSteps,
    server::engine::{ReadFirstClientHelloError, ServerHandshakeSteps},
};

use crate::{
    start::FindPartStart,
    v1::{
        Choices, Client, EventsOf, Part, Server, Side,
        address_token::{AddressTokenSink, ConnectionNewTokenIssuer},
        advancing::{client_driver::RunClientHandshake, server_driver::RunServerHandshake},
        application_handles::connection::{ClientHandshakeFacts, ServerHandshakeFacts},
        common_choices::CommonSide,
        connection_ids::PeerOf,
        events::PacketEvents,
        handshake_done::HandshakeDoneSource,
        keys::{ZeroRttReceiving, ZeroRttSending},
        new_token::NewTokenSource,
        retry::ClientRetryPolicy,
        state_choices::StateSide,
    },
};
use kasen_handshake::{
    extension::alpn::ProtocolName, schedule::Exporter, server::targets::SelectedTarget,
};

use crate::clock::InstantOf;
use sakuya_wire::parts::{In, List, Next};

type Parts = sakuya_wire::parts::List![Part];

// The slots are in v1's transport parameter list, ordered by parameter ID.
type MaxUdpPayloadSize = Next<In<0>>;
type MaxAckDelay = Next<Next<In<1>>>;
/// The disable_active_migration slot within version 1’s transport parameters.
#[doc(hidden)]
pub type DisableActiveMigrationIndex = Next<Next<In<2>>>;
type ActiveConnectionIdLimit = Next<Next<In<4>>>;
type InitialSourceConnectionId = Next<Next<In<5>>>;
type RetrySourceConnectionId = Next<Next<In<6>>>;
type InitialMaxData = Next<In<1>>;
type InitialMaxStreamDataBidiLocal = Next<In<2>>;
type InitialMaxStreamDataBidiRemote = Next<In<3>>;
type InitialMaxStreamDataUni = Next<In<4>>;
type InitialMaxStreamsBidi = Next<In<5>>;
type InitialMaxStreamsUni = Next<In<6>>;
type CheckAcceptedZeroRtt = List![((
    ActiveConnectionIdLimit,
    InitialMaxData,
    InitialMaxStreamDataBidiLocal,
    InitialMaxStreamDataBidiRemote,
    InitialMaxStreamDataUni,
    InitialMaxStreamsBidi,
    InitialMaxStreamsUni,
),)];

/// Selects the root call matching the side's engine.
pub trait HandshakeCall<T> {
    /// The root's handshake call.
    type Call;
}

impl<T, Tls, Tk, Rp, Lc> HandshakeCall<T> for Client<Tls, Tk, Rp, Lc>
where
    T: Choices<Side = Self>,
    Tls: ClientHandshakeSteps<Crypto: 'static> + 'static,
    Tls::AlertError: 'static,
    Tk: AddressTokenSink + 'static,
    Rp: ClientRetryPolicy + 'static,
    Lc: 'static,
    T::Side: Side<Tls = Tls>
        + CommonSide<
            AlertError = Tls::AlertError,
            LayerSelection = Option<ProtocolName<Bytes>>,
            HandshakeFacts = ClientHandshakeFacts,
            Exporter = Exporter<Tls::Crypto>,
        > + StateSide<OwnZeroRttKeys<T::Crypto, InstantOf<T>> = ZeroRttSending<T::Crypto>>,
    Parts: FindPartStart<Part, T, Parts>,
    EventsOf<T, Parts>: PacketEvents<InstantOf<T>, Parts> + 'static,
{
    type Call = RunClientHandshake<
        T,
        Parts,
        In<0>,
        InitialSourceConnectionId,
        In<0>,
        RetrySourceConnectionId,
        MaxUdpPayloadSize,
        MaxAckDelay,
        CheckAcceptedZeroRtt,
    >;
}

impl<T, Tls, Ti> HandshakeCall<T> for Server<Tls, Ti>
where
    T: Choices<Side = Self>,
    Tls: ServerHandshakeSteps<Crypto: 'static> + 'static,
    Tls::AlertError: From<ReadFirstClientHelloError> + 'static,
    Tls::Target: 'static,
    Ti: ConnectionNewTokenIssuer<PeerOf<T>> + 'static,
    T::Side: Side<Tls = Tls, Own = HandshakeDoneSource>
        + StateSide<
            NewTokens = NewTokenSource<Ti>,
            OwnZeroRttKeys<T::Crypto, InstantOf<T>> = ZeroRttReceiving<T::Crypto, InstantOf<T>>,
        > + CommonSide<
            AlertError = Tls::AlertError,
            LayerSelection = SelectedTarget<Tls::Target>,
            HandshakeFacts = ServerHandshakeFacts<Tls::Target>,
            Exporter = Exporter<Tls::Crypto>,
        >,
    Parts: FindPartStart<Part, T, Parts>,
    EventsOf<T, Parts>: PacketEvents<InstantOf<T>, Parts> + 'static,
{
    type Call = RunServerHandshake<
        T,
        Parts,
        In<0>,
        InitialSourceConnectionId,
        Ti,
        MaxUdpPayloadSize,
        MaxAckDelay,
    >;
}
