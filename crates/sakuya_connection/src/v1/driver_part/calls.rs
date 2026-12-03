//! The calls of the native version 1 connection.

use bytes::Bytes;
use kasen_handshake::client::engine::ClientHandshakeSteps;

use crate::{
    start::FindPartStart,
    v1::{
        Choices, Client, EventsOf, Part, Side,
        address_token::AddressTokenSink,
        advancing::{
            client_driver::RunClientHandshake,
            parameters::{
                InitialSourceConnectionIdIndex, MaxAckDelayIndex, MaxUdpPayloadSizeIndex,
            },
        },
        application_handles::connection::ClientHandshakeFacts,
        common_choices::CommonSide,
        events::PacketEvents,
        keys::ZeroRttSending,
        retry::ClientRetryPolicy,
        state_choices::StateSide,
    },
};
use kasen_handshake::{extension::alpn::ProtocolName, schedule::Exporter};

use crate::clock::InstantOf;
use sakuya_wire::parts::{In, List, Next};

type Parts = sakuya_wire::parts::List![Part];

// The slots are in v1's transport parameter list, ordered by parameter ID.
/// The disable_active_migration slot within version 1’s transport parameters.
#[doc(hidden)]
pub type DisableActiveMigrationIndex = Next<Next<In<2>>>;
type ActiveConnectionIdLimit = Next<Next<In<4>>>;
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

/// Selects the default client handshake for a v1-only protocol list.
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
        InitialSourceConnectionIdIndex<Parts>,
        In<0>,
        RetrySourceConnectionId,
        MaxUdpPayloadSizeIndex<Parts>,
        MaxAckDelayIndex<Parts>,
        CheckAcceptedZeroRtt,
    >;
}
