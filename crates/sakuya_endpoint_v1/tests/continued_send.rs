//! Compile-time thread bounds for a UDP server choosing streams at handoff.

#![cfg(target_os = "linux")]
#![recursion_limit = "1024"]

use std::sync::{Arc, Mutex};

use nitori_clock_tokio::TokioClock;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_hetero::sum::Sum;
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    shared::SharedConnectionDriver,
    v1::{
        self,
        continuation::{Running, UseStreams},
        streams::{
            access::InDriver,
            owned::OwnedStreamSetFamily,
            owner::{DeferredStreams, HeldStream},
        },
    },
};
use sakuya_datagram_routing_v1::route::recognizer::{
    ConnectionIdLengths, ConnectionIdOccupancy, LeastOccupiedConnectionIds,
};
use sakuya_endpoint_v1::{
    address_token::AeadNewTokenIssuer, choices::EndpointChoices,
    issuer::generator::DeduplicatingConnectionIdGenerator, role::ServerConnectionChoices,
};
use sakuya_test_support::tls;
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode, connection_id::NonEmptyCid, stream_id::Directionality,
};

#[derive(Clone)]
struct Udp;
impl ConnectionIdOccupancy for Udp {
    fn occupancy(&self, _: &NonEmptyCid) -> usize {
        0
    }
}
impl EndpointChoices for Udp {
    type Links = Sum![sakuya_udp_tokio::UdpLink<TokioClock>];
    type Clock = TokioClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = kasen_handshake::clock::SystemClock;
    type ConnectionIds =
        DeduplicatingConnectionIdGenerator<LeastOccupiedConnectionIds<Self, fn(&mut [u8])>>;
    type Recognizer = ConnectionIdLengths;
    type Synchronization = sakuya_sync_std::endpoint::LockingEndpointSynchronization;
}

#[derive(Debug, snafu::Snafu)]
struct DoneError;
impl v1::close::ApplicationClose for DoneError {
    fn code(&self) -> ApplicationErrorCode {
        ApplicationErrorCode::new(sakuya_var_int::VarInt::ZERO)
    }
}

struct Host;
sakuya_test_support::handshake_types!(Host, server tls::KasenServerConfiguration);
impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T> for Host {
    type ApplicationError = DoneError;
    type Streams = DeferredStreams;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Host {}

type Choices = ServerConnectionChoices<Udp, Host, AeadNewTokenIssuer<AwsLcBackend>>;
struct Server;
sakuya_connection::composition!(impl Send for Server: server Choices, [v1::Part]);

// Type-check the actual selection and sharing operations without starting a task.
const _: () = {
    fn movable<T: Send + 'static>(_: &T) {}
    fn task<T: Future + Send + 'static>(_: &T) {}
    fn shared<T: Send + Sync + 'static>(_: &T) {}

    type Transport = SharedConnectionDriver<Arc<Mutex<ConnectionDriver<Server>>>>;
    fn check(owner: Running<Transport>) {
        movable(&owner);
        let selected = owner
            .select(
                UseStreams::<OwnedStreamSetFamily>::new(Default::default()),
                InDriver,
            )
            .unwrap();
        movable(&selected);
        let app = selected
            .share_established(|slot| Arc::new(Mutex::new(slot)))
            .unwrap();
        task(&app.driver);
        shared(&app.handle);
        let stream = app
            .handle
            .with_stream_access(|access| access.open_held(Directionality::Unidirectional, None));
        if let Some(Ok(HeldStream::Sending(writer))) = stream {
            movable(&writer);
        }
    }

    let _ = check;
};
