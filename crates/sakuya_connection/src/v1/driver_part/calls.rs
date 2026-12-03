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
        input::driver::ReceiveLogicalPath,
        keys::{ZeroRttReceiving, ZeroRttSending},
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
use sakuya_wire::parts::{In, List, Next};

type Parts = sakuya_wire::parts::List![Part];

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

// Collect the native calls by node kind.
macro_rules! with_native_call_roster {
    ($callback:ident, [$($t:tt)+], [$($p:tt)+], $handshake:tt) => {
        $callback! {
            $handshake
            [
                ReceiveLogicalPath<$($t)+, $($p)+, In<0>, In<0>, DisableActiveMigrationIndex>,
                PreferredAddressMigrationCall<$($t)+, $($p)+>,
            ]
            [
                SendLinkPath<$($t)+, $($p)+, SentStateOf<$($t)+, $($p)+>, LossStateOf<$($t)+, $($p)+>, (In<0>, In<0>), In<0>>,
            ]
        }
    };
}

macro_rules! associated_calls {
    ([$($handshake:tt)*] [$($receive:tt)*] [$($send:tt)*]) => {
        type Handshake = List![$($handshake)*];
        type Receive = List![$($receive)*];
        type Send = List![$($send)*];
    };
}

impl<T> V1Calls<T> for Parts
where
    T: Choices,
    T::Side: HandshakeCall<T>,
    RecoveryFactoryOf<T, Parts>: LendCongestion<InstantOf<T>, OthersOf<'static, T, Parts>, Part = CongestionPartOf<T, Parts>>,
{
    with_native_call_roster!(
        associated_calls,
        [T],
        [Parts],
        [<T::Side as HandshakeCall<T>>::Call]
    );
}

// The extended compositions still assemble their protocol calls separately.
macro_rules! extended_calls {
    (empty $list:path) => {};
    (segment $root:tt::list::$list:ident; $rest:ident $tail:ident; ($a:ident $first:ident)) => {
        impl<T, $a, B, C, D, E, F, G, H, R: sakuya_wire::parts::FullList> V1Calls<T>
            for $root::list::$list<$a, sakuya_wire::parts::List7<B, C, D, E, F, G, H, R>>
        {
            type Handshake = List![];
            type Receive = List![];
            type Send = List![];
        }
    };
    (segment $root:tt::list::$list:ident; $rest:ident $tail:ident; $(($part:ident $value:ident))+) => {
        impl<T, $($part,)+ R: sakuya_wire::parts::FullList> V1Calls<T> for $root::list::$list<$($part,)+ R> {
            type Handshake = List![];
            type Receive = List![];
            type Send = List![];
        }
    };
}

sakuya_wire::parts::for_list_shapes!(extended_calls);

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
