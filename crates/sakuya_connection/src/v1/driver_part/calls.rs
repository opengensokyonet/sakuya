//! The calls of the native version 1 connection.

use bytes::Bytes;
use frunk_core::{
    HList,
    hlist::{HCons, HNil},
    indices::{Here, There},
};
use kasen_handshake::{
    client::engine::ClientHandshakeSteps,
    server::engine::{ReadFirstClientHelloError, ServerHandshakeSteps},
};

use crate::{
    send_strategy::InHead,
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
        input::driver::ReceiveLogicalPath,
        new_token::NewTokenSource,
        preferred_address::driver::PreferredAddressMigrationCall,
        recovery::{CongestionPartOf, LossStateOf, OthersOf, RecoveryFactoryOf, SentStateOf},
        retry::ClientRetryPolicy,
        sending::send_path::SendLinkPath,
        state_choices::StateSide,
    },
};
use kasen_handshake::{
    extension::alpn::ProtocolName, schedule::Exporter, server::targets::SelectedTarget,
};
use sakuya_recovery_v1::factory::LendCongestion;

use crate::clock::InstantOf;

type Parts = HList![Part];

/// The v1 calls available in a protocol list.
pub trait V1Calls<T> {
    /// The call advancing the root's handshake.
    type Handshake;
    /// The calls of a logical path: receiving, and migrating to the
    /// peer's preferred address.
    type Receive;
    /// The call sending on a link path.
    type Send;
}

impl<T> V1Calls<T> for Parts
where
    T: Choices,
    T::Side: HandshakeCall<T>,
    RecoveryFactoryOf<T, Parts>: LendCongestion<InstantOf<T>, OthersOf<'static, T, Parts>, Part = CongestionPartOf<T, Parts>>,
{
    type Handshake = HList![<T::Side as HandshakeCall<T>>::Call];
    type Receive = HList![
        ReceiveLogicalPath<T, Parts, Here, Here, DisableActiveMigration>,
        PreferredAddressMigrationCall<T, Parts>,
    ];
    type Send = HList![
        SendLinkPath<T, Parts, SentStateOf<T, Parts>, LossStateOf<T, Parts>, InHead<Here>, Here>
    ];
}

// The extended compositions still assemble their protocol calls separately.
impl<T, Head, Second, Tail> V1Calls<T> for HCons<Head, HCons<Second, Tail>> {
    type Handshake = HNil;
    type Receive = HNil;
    type Send = HNil;
}

type Next2<I> = There<There<I>>;
type Next4<I> = Next2<Next2<I>>;
type Next8<I> = Next4<Next4<I>>;
// The slots are in v1's transport parameter list, ordered by parameter ID.
type MaxUdpPayloadSize = Next2<There<Here>>;
type MaxAckDelay = Next8<MaxUdpPayloadSize>;
type DisableActiveMigration = There<MaxAckDelay>;
type ActiveConnectionIdLimit = Next2<DisableActiveMigration>;
type InitialSourceConnectionId = There<ActiveConnectionIdLimit>;
type RetrySourceConnectionId = There<InitialSourceConnectionId>;
type InitialMaxData = There<MaxUdpPayloadSize>;
type InitialMaxStreamDataBidiLocal = There<InitialMaxData>;
type InitialMaxStreamDataBidiRemote = There<InitialMaxStreamDataBidiLocal>;
type InitialMaxStreamDataUni = There<InitialMaxStreamDataBidiRemote>;
type InitialMaxStreamsBidi = There<InitialMaxStreamDataUni>;
type InitialMaxStreamsUni = There<InitialMaxStreamsBidi>;
type CheckAcceptedZeroRtt = HList![((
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
        >,
    Parts: FindPartStart<Part, T, Parts>,
    EventsOf<T, Parts>: PacketEvents<InstantOf<T>, Parts> + 'static,
{
    type Call = RunClientHandshake<
        T,
        Parts,
        Here,
        InitialSourceConnectionId,
        Here,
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
        + StateSide<NewTokens = NewTokenSource<Ti>>
        + CommonSide<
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
        Here,
        InitialSourceConnectionId,
        Ti,
        MaxUdpPayloadSize,
        MaxAckDelay,
    >;
}
