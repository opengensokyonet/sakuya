//! The configuration and one-time values that version 1 gives the driver.

use core::num::NonZeroUsize;

use kasen_handshake::server::handshake::FirstMessage;
use nitori_hetero::list::{At, FullList, NonEmpty};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire::{parts::for_list_shapes, version::Version};
use sakuya_wire_v1::{connection_id::ConnectionId, header::V1};
use smallvec::SmallVec;

use crate::{
    clock::InstantOf,
    connection_id::local::ConnectionIdIssuer,
    protocol::{InitialKeysOf, Protocol, ProtocolList, ProtocolOf, VersionOf},
    share::LogicalPathKeys,
    start::{IntoDriverInputs, NodeStarts, PartStart, PartStarts},
};

use super::{
    Choices, ConnectionArgs, ImmediateClosePolicyOf, Part, Side,
    advancing::cancel_driver::HandshakeCancellationStart,
    common_args::CommonConnectionArgs,
    connection_ids::LocalConnectionIdIssuer,
    crypto::CryptoReceiver,
    first_flight::{FirstFlightInputs, FirstFlightStart, InitialInput},
    input::InitialPathReceiver,
    keys::InitialKeys,
    link::FirstLinkStart,
    state_args::{StateConnectionArgs, StateConnectionConfig},
    state_choices::CryptoReceiveBufferOf,
};

/// Version 1's one-time inputs, grouped by the node that takes them.
pub type ConnectionStart<T, V = V1> = NodeStarts<
    RootStart<T, V>,
    OpenStart<T>,
    InitialPathStart<T, V>,
    Option<ConnectionId>,
    FirstLinkStart,
>;

/// Inputs for the connection root, including the keys of a pre-read Initial.
pub struct RootStart<T: Choices, V: VersionProtection<T::Crypto> = V1> {
    /// Initial keys derived before accepting the connection, if any.
    pub initial_keys: Option<InitialKeys<T::Crypto, V>>,
    /// The registration under the client's first destination connection ID,
    /// for a server.
    pub initial_destination_registration:
        Option<<T::ConnectionIdIssuer as ConnectionIdIssuer>::Registration>,
    /// What the components specific to this side start with.
    pub side: <T::Side as Side>::Start,
}

/// Inputs for the open node and the external handshake.
pub struct OpenStart<T: Choices> {
    /// The issuer with the first local connection ID's routing registration.
    pub local_connection_id_issuer: LocalConnectionIdIssuer<T::ConnectionIdIssuer>,
    /// The CRYPTO receiver with what was read before accepting.
    pub crypto_receiver: Option<CryptoReceiver<CryptoReceiveBufferOf<T>>>,
    pub(crate) handshake_cancellation: HandshakeCancellationStart,
    pub(super) last_processed_at: Option<InstantOf<T>>,
    /// Where a server's first ClientHello is, for the handshake owner.
    pub first_message: FirstMessage,
}

/// Inputs supplied only when building the initial path.
pub struct InitialPathStart<T: Choices, V: VersionProtection<T::Crypto> = V1> {
    pub(super) first_flight: FirstFlightStart<T, V>,
    pub(super) initial_receiver: InitialPathReceiver<T::Receiver>,
}

impl<T: Choices, P: LogicalPathKeys> PartStart<T, P> for Part {
    type Input = ConnectionArgs<T, P>;
    type Start = ConnectionStart<T>;
    type RootStart = RootStart<T>;
    type OpenStart = OpenStart<T>;
    type InitialPathStart = InitialPathStart<T>;
    type InitialSendSideStart = Option<ConnectionId>;
    type InitialLinkStart = FirstLinkStart;
    type DriverArgs = DriverConnectionArgs<T, P>;
}

/// What a connection knows of its QUIC versions as it starts, for
/// [`version_information`](super::events::ConnectionEvents::version_information).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartVersions {
    /// The composition has one version, that of the client's first Initial
    /// packet: the connection gives it at its first poll.
    Fixed,
    /// A client that negotiates its version: the versions it offers, given at
    /// its first poll with the version of its first Initial packet.
    Offered(SmallVec<[Version; 4]>),
    /// A server that negotiates its version: nothing is given at the first
    /// poll, and its [version exchange](super::handshake::version) gives it.
    AtExchange,
}

/// The version 1 construction arguments that the driver keeps.
pub struct DriverConnectionArgs<T: Choices, P: LogicalPathKeys> {
    /// Configuration shared by version 1's components.
    pub common: CommonConnectionArgs<T, P>,
    /// What the connection's events hear of its versions as it starts.
    pub start_versions: StartVersions,
    /// Configuration of the connection's state and recovery.
    pub state: StateConnectionConfig<T, P>,
    /// The maximum number of inputs handled in one receiving poll.
    pub max_datagrams_per_poll: NonZeroUsize,
    /// Admission limit for inputs waiting for keys. Inputs already held
    /// in the first flight count against this limit and are never evicted.
    pub max_held_inputs: usize,
    /// Byte limit for admitting inputs waiting for keys, including those
    /// held in the first flight.
    pub max_held_input_bytes: usize,
    /// The maximum number of datagrams in one send to a link.
    pub max_datagrams_per_send: NonZeroUsize,
    /// What adjusts the close the connection sends at each encryption level.
    pub immediate_close_policy: ImmediateClosePolicyOf<T>,
}

impl<T: Choices, P: LogicalPathKeys, V: VersionProtection<T::Crypto>> ConnectionArgs<T, P, V> {
    /// Divide the connection inputs between the nodes' starts and the
    /// arguments kept by the driver.
    pub fn into_driver_inputs(self) -> (ConnectionStart<T, V>, DriverConnectionArgs<T, P>) {
        let Self {
            common,
            state,
            side,
            first_flight,
            initial_receiver,
            initial_destination_registration,
            max_datagrams_per_poll,
            max_held_inputs,
            max_held_input_bytes,
            max_datagrams_per_send,
            immediate_close_policy,
        } = self;
        let StateConnectionArgs {
            crypto,
            recovery,
            loss_thresholds,
            max_ack_ranges,
            key_update,
            mut crypto_receive,
            connection_id_factory,
            reset_token_registry,
            first_local_connection_id,
            local_connection_id_issuer,
        } = state;
        let dcid_len = common.client_dcid.length();
        let FirstFlightInputs { mut path, read } =
            first_flight.into_inputs(dcid_len, &mut crypto_receive);
        let (initial_keys, crypto_receiver, first_message) = match read {
            Some(InitialInput {
                keys,
                crypto,
                first,
            }) => (Some(InitialKeys::Live(keys)), Some(crypto), first),
            None => (None, None, FirstMessage::NotRead),
        };
        let start = NodeStarts {
            initial_send_side: path.take_handshake_connection_id(),
            initial_link: FirstLinkStart::from_first_flight(
                common.first_link,
                path.take_received_bytes(),
            ),
            root: RootStart {
                initial_keys,
                initial_destination_registration,
                side,
            },
            open: OpenStart {
                local_connection_id_issuer,
                crypto_receiver,
                handshake_cancellation: HandshakeCancellationStart::new(),
                last_processed_at: path.last_processed_at.take(),
                first_message,
            },
            initial_path: InitialPathStart {
                first_flight: path,
                initial_receiver,
            },
        };
        let args = DriverConnectionArgs {
            common,
            start_versions: StartVersions::Fixed,
            state: StateConnectionConfig {
                crypto,
                recovery,
                loss_thresholds,
                max_ack_ranges,
                key_update,
                crypto_receive,
                connection_id_factory,
                reset_token_registry,
                first_local_connection_id,
            },
            max_datagrams_per_poll,
            max_held_inputs,
            max_held_input_bytes,
            max_datagrams_per_send,
            immediate_close_policy,
        };
        (start, args)
    }
}

impl<T: Choices, P: LogicalPathKeys, V: VersionProtection<T::Crypto>>
    IntoDriverInputs<ConnectionStart<T, V>, DriverConnectionArgs<T, P>>
    for ConnectionArgs<T, P, V>
{
    fn into_driver_inputs(self) -> (ConnectionStart<T, V>, DriverConnectionArgs<T, P>) {
        Self::into_driver_inputs(self)
    }
}

/// The base protocol part lends each node its version 1 inputs and
/// constructs the Initial key store for the selected protocol.
pub trait HasBaseStart<T: Choices, P: ProtocolList>: PartStart<T, P>
where
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    /// Version 1's root inputs.
    fn root_start_mut(start: &mut Self::RootStart) -> &mut RootStart<T, VersionOf<P>>;

    /// Version 1's open node inputs.
    fn open_start_mut(start: &mut Self::OpenStart) -> &mut OpenStart<T>;

    /// The version settings used by the external handshake.
    fn handshake_parameters(
        start: &mut Self::OpenStart,
    ) -> super::handshake::version::VersionParameters<P>;

    /// Version 1's initial path inputs.
    fn initial_path_start_mut(
        start: &mut Self::InitialPathStart,
    ) -> &mut InitialPathStart<T, VersionOf<P>>;

    /// The peer's handshake ID learned before the first send side was built.
    fn initial_send_side_start_mut(
        start: &mut Self::InitialSendSideStart,
    ) -> &mut Option<ConnectionId>;

    /// The first link's validation and received bytes.
    fn initial_link_start_mut(start: &mut Self::InitialLinkStart) -> &mut FirstLinkStart;

    /// Construct the connection's Initial key store.
    fn build_initial_keys(
        start: &mut Self::RootStart,
        own: &DriverConnectionArgs<T, P>,
    ) -> InitialKeysOf<T::Crypto, P>;
}

/// A protocol list whose first part supplies version 1's inputs.
pub trait BaseConnectionStart<T: Choices, P: ProtocolList>: PartStarts<T, P>
where
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    /// Version 1's root inputs.
    fn root_start_mut(start: &mut Self::RootStarts) -> &mut RootStart<T, VersionOf<P>>;

    /// Version 1's open node inputs.
    fn open_start_mut(start: &mut Self::OpenStarts) -> &mut OpenStart<T>;

    /// The version settings used by the external handshake.
    fn handshake_parameters(
        start: &mut Self::OpenStarts,
    ) -> super::handshake::version::VersionParameters<P>;

    /// Version 1's initial path inputs.
    fn initial_path_start_mut(
        start: &mut Self::InitialPathStarts,
    ) -> &mut InitialPathStart<T, VersionOf<P>>;

    /// The peer's handshake ID learned before the first send side was built.
    fn initial_send_side_start_mut(
        start: &mut Self::InitialSendSideStarts,
    ) -> &mut Option<ConnectionId>;

    /// The first link's validation and received bytes.
    fn initial_link_start_mut(start: &mut Self::InitialLinkStarts) -> &mut FirstLinkStart;

    /// Construct the connection's Initial key store.
    fn build_initial_keys(
        start: &mut Self::RootStarts,
        own: &DriverConnectionArgs<T, P>,
    ) -> InitialKeysOf<T::Crypto, P>;
}

impl<T, P> HasBaseStart<T, P> for Part
where
    T: Choices,
    P: ProtocolList,
    ProtocolOf<P>: Protocol<Version = super::V1VersionSpec>,
{
    fn root_start_mut(start: &mut RootStart<T>) -> &mut RootStart<T> {
        start
    }

    fn handshake_parameters(_: &mut OpenStart<T>) {}

    fn open_start_mut(start: &mut OpenStart<T>) -> &mut OpenStart<T> {
        start
    }

    fn initial_path_start_mut(start: &mut InitialPathStart<T>) -> &mut InitialPathStart<T> {
        start
    }

    fn initial_send_side_start_mut(start: &mut Option<ConnectionId>) -> &mut Option<ConnectionId> {
        start
    }

    fn initial_link_start_mut(start: &mut FirstLinkStart) -> &mut FirstLinkStart {
        start
    }

    fn build_initial_keys(
        start: &mut RootStart<T>,
        own: &DriverConnectionArgs<T, P>,
    ) -> InitialKeysOf<T::Crypto, P> {
        start.initial_keys.take().unwrap_or_else(|| {
            super::keys::initial_keys::<T>(&own.state.crypto, &own.common.client_dcid)
        })
    }
}

macro_rules! base_connection_start {
    (empty $empty:path) => {};
    (segment $klist:ident::list::$list:ident; $r:ident $tail:ident; $(($ty:ident $slot:ident))+) => {
        impl<T, P, $($ty,)+ $r: FullList> BaseConnectionStart<T, P>
            for $klist::list::$list<$($ty,)+ $r>
        where
            T: Choices,
            P: ProtocolList,
            VersionOf<P>: VersionProtection<T::Crypto>,
            Self: PartStarts<T, P> + NonEmpty<Head: HasBaseStart<T, P>>,
            Self::RootStarts: At<
                    nitori_hetero::position::In<0>,
                    Item = <<Self as NonEmpty>::Head as PartStart<T, P>>::RootStart,
                >,
            Self::OpenStarts: At<
                    nitori_hetero::position::In<0>,
                    Item = <<Self as NonEmpty>::Head as PartStart<T, P>>::OpenStart,
                >,
            Self::InitialPathStarts: At<
                    nitori_hetero::position::In<0>,
                    Item = <<Self as NonEmpty>::Head as PartStart<T, P>>::InitialPathStart,
                >,
            Self::InitialSendSideStarts: At<nitori_hetero::position::In<0>, Item = <<Self as NonEmpty>::Head as PartStart<T, P>>::InitialSendSideStart>,
            Self::InitialLinkStarts: At<nitori_hetero::position::In<0>, Item = <<Self as NonEmpty>::Head as PartStart<T, P>>::InitialLinkStart>,
        {
            fn root_start_mut(start: &mut Self::RootStarts) -> &mut RootStart<T, VersionOf<P>> {
                <<Self as NonEmpty>::Head as HasBaseStart<T, P>>::root_start_mut(start.at_mut())
            }

            fn handshake_parameters(start: &mut Self::OpenStarts) -> super::handshake::version::VersionParameters<P> {
                <<Self as NonEmpty>::Head as HasBaseStart<T, P>>::handshake_parameters(start.at_mut())
            }

            fn open_start_mut(start: &mut Self::OpenStarts) -> &mut OpenStart<T> {
                <<Self as NonEmpty>::Head as HasBaseStart<T, P>>::open_start_mut(start.at_mut())
            }

            fn initial_path_start_mut(start: &mut Self::InitialPathStarts) -> &mut InitialPathStart<T, VersionOf<P>> {
                <<Self as NonEmpty>::Head as HasBaseStart<T, P>>::initial_path_start_mut(start.at_mut())
            }

            fn initial_send_side_start_mut(start: &mut Self::InitialSendSideStarts) -> &mut Option<ConnectionId> {
                <<Self as NonEmpty>::Head as HasBaseStart<T, P>>::initial_send_side_start_mut(start.at_mut())
            }

            fn initial_link_start_mut(start: &mut Self::InitialLinkStarts) -> &mut FirstLinkStart {
                <<Self as NonEmpty>::Head as HasBaseStart<T, P>>::initial_link_start_mut(start.at_mut())
            }

            fn build_initial_keys(
                start: &mut Self::RootStarts,
                own: &DriverConnectionArgs<T, P>,
            ) -> InitialKeysOf<T::Crypto, P> {
                <<Self as NonEmpty>::Head as HasBaseStart<T, P>>::build_initial_keys(
                    start.at_mut(),
                    own,
                )
            }
        }
    };
}

for_list_shapes!(base_connection_start);
