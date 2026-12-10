//! The configuration and one-time values that version 1 gives the driver.

use core::num::NonZeroUsize;

use kasen_handshake::server::engine::FirstClientHello;
use nitori_driver::{call::Composition, driver::Driver};

use crate::{
    connection_driver::{PartKeeps, RetainPart},
    share::LogicalPathKeys,
    start::{IntoDriverInputs, PartStart},
};

use super::{
    Choices, ConnectionArgs, ImmediateClosePolicyOf, Part, Side,
    advancing::{HandshakeStart, cancel_driver::HandshakeCancellationStart},
    common_args::CommonConnectionArgs,
    first_flight::FirstFlightStart,
    input::InitialPathReceiver,
    state_args::{StateConnectionArgs, StateConnectionConfig, StateConnectionStart},
};

/// Version 1's portion of the driver's connection start.
pub struct ConnectionStart<T: Choices> {
    /// What the state components take.
    pub state: StateConnectionStart<T>,
    /// What the advancing call starts its handshake with.
    pub handshake: HandshakeStart<<T::Side as Side>::Tls>,
    pub(super) handshake_cancellation: HandshakeCancellationStart,
    /// What the components specific to this side start with.
    pub side: <T::Side as Side>::Start,
    /// The first ClientHello if it was read before the connection was made.
    pub first_client_hello: Option<FirstClientHello>,
    pub(super) first_flight: Option<FirstFlightStart<T>>,
    pub(super) initial_receiver: InitialPathReceiver<T::Receiver>,
}

impl<T: Choices, P: LogicalPathKeys> PartStart<T, P> for Part {
    type Input = ConnectionArgs<T, P>;
    type Start = ConnectionStart<T>;
    type DriverArgs = DriverConnectionArgs<T, P>;
}

/// Version 1 keeps nothing outside the tree of its own: the connection's
/// driver holds the connection handle's records itself.
impl<T, P> PartKeeps<T, P> for Part {
    type Kept = ();
}

impl<T, P, Q: Composition> RetainPart<T, P, Q> for Part {
    fn retain(_: &mut Driver<Q>) {}
}

/// The version 1 construction arguments that the driver keeps.
pub struct DriverConnectionArgs<T: Choices, P: LogicalPathKeys> {
    /// Configuration shared by version 1's components.
    pub common: CommonConnectionArgs<T, P>,
    /// Configuration of the connection's state and recovery.
    pub state: StateConnectionConfig<T, P>,
    /// The maximum number of inputs handled in one receiving poll.
    pub max_datagrams_per_poll: NonZeroUsize,
    /// The maximum number of inputs held until their keys arrive.
    pub max_held_inputs: usize,
    /// The maximum number of bytes of inputs held until their keys arrive.
    pub max_held_input_bytes: usize,
    /// The maximum number of datagrams in one send to a link.
    pub max_datagrams_per_send: NonZeroUsize,
    /// What adjusts the close the connection sends at each encryption level.
    pub immediate_close_policy: ImmediateClosePolicyOf<T>,
}

impl<T: Choices, P: LogicalPathKeys> ConnectionArgs<T, P> {
    /// Divide the connection inputs between the root's start and the
    /// arguments kept by the driver.
    pub fn into_driver_inputs(self) -> (ConnectionStart<T>, DriverConnectionArgs<T, P>) {
        let Self {
            common,
            state,
            handshake,
            side,
            mut first_flight,
            initial_receiver,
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
            crypto_receive,
            destination_connection_ids,
            reset_token_registry,
            first_local_connection_id,
            local_connection_id_issuer,
        } = state;
        let dcid_len = common.client_dcid.length();
        let start = ConnectionStart {
            state: StateConnectionStart {
                initial_keys: first_flight.take_initial_keys(),
                crypto_receiver: first_flight.take_crypto_receiver(),
                local_connection_id_issuer,
            },
            handshake,
            handshake_cancellation: HandshakeCancellationStart::new(),
            side,
            first_client_hello: first_flight.take_first_client_hello(),
            first_flight: Some(first_flight.take_start(dcid_len)),
            initial_receiver,
        };
        let args = DriverConnectionArgs {
            common,
            state: StateConnectionConfig {
                crypto,
                recovery,
                loss_thresholds,
                max_ack_ranges,
                key_update,
                crypto_receive,
                destination_connection_ids,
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

impl<T: Choices, P: LogicalPathKeys>
    IntoDriverInputs<ConnectionStart<T>, DriverConnectionArgs<T, P>> for ConnectionArgs<T, P>
{
    fn into_driver_inputs(self) -> (ConnectionStart<T>, DriverConnectionArgs<T, P>) {
        Self::into_driver_inputs(self)
    }
}
