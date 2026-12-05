//! Shared handshake fixtures and protocol parts for the integration tests.

#[macro_use]
#[path = "handshake_native.rs"]
mod native;

pub(crate) use native::*;

include!("choices.rs");

#[allow(
    dead_code,
    reason = "some handshake targets only use the construction fixtures"
)]
#[path = "handshake_watch.rs"]
pub(crate) mod watch;

/// Version 1's server arguments for a test of the driver shares.
#[allow(
    unused_macros,
    reason = "some targets use only the common handshake arguments"
)]
macro_rules! server_driver_args {
    ($parts:ty) => {{
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        args::<ServerChoices, $parts>(
            HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
            v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        )
    }};
}
