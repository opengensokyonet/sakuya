//! Direct observations of DATAGRAM and v1 driver fields and capabilities.
#![recursion_limit = "1024"]

#[path = "../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[path = "../../sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms};
use fixtures::*;
use kasen_handshake::message::MessageLimits;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    clock::ConnectionChoices,
    v1::{
        self,
        advancing::HandshakeStart,
        amplification::AddressValidation,
        first_flight::{FirstFlight, FirstFlightReadState, read_first_flight},
        handshake_done::ClientOnlyStart,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_datagram::{
    self as datagram, DatagramChoices, DatagramConnectionArgs,
    locked::{LockedDatagramQueuesConfig, LockedDatagramQueuesFamily},
};
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, Sum, list};
use sakuya_wire_v1::{role::Role, transport_parameters::TransportParameters};
use std::task::Poll;

include!("../../sakuya_connection/tests/common/choices.rs");

type DatagramEventSink = common::events::RecordingEvents<Sum![datagram::DatagramEvent]>;
choices!(pub ServerChoices, v1::Server<ServerEngine, common::TestNewTokenIssuer>, DatagramEventSink);
impl DatagramChoices for ServerChoices {
    type DatagramQueues = LockedDatagramQueuesFamily;
}
choices!(ClientChoices, v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>, DatagramEventSink);
impl DatagramChoices for ClientChoices {
    type DatagramQueues = LockedDatagramQueuesFamily;
}
choices!(pub OwnedServerChoices, v1::Server<ServerEngine, common::TestNewTokenIssuer>, DatagramEventSink);
impl DatagramChoices for OwnedServerChoices {}

struct ClientHost;
sakuya_connection::composition!(impl for ClientHost: client ClientChoices, [v1::Part, datagram::Part]);

fn make_server_args<P: sakuya_connection::share::LogicalPathKeys>(
    clock: &std::sync::Arc<kasen_handshake::clock::ManualClock<TlsSynchronization>>,
    receiver: TestReceiver,
    routing: &Routing,
    flight: FirstFlight<ServerChoices>,
) -> v1::ConnectionArgs<ServerChoices, P>
where
    v1::recovery::RecoveryConfigOf<ServerChoices, P>: Default,
{
    args::<ServerChoices, P>(
        HandshakeStart::new(server_engine(clock), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        flight,
        receiver,
        routing,
        first_local(&SERVER_CID, 0x5e),
    )
}

macro_rules! empty_server_args {
    ($parts:ty) => {{
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        args::<ServerChoices, $parts>(
            HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        )
    }};
}

macro_rules! preread_server_args {
    ($parts:ty) => {{
        use sakuya_connection::{connection_driver::NativeComposition, share::SoleLogicalPath};
        common::reset_links();
        advance_to(ms(0));
        let clock = tls_clock();
        let dcid = cid(&CLIENT_DCID);
        let (client_routing, client_receiver) = Routing::new(&[dcid]);
        let client_args = args::<ClientChoices, List![v1::Part, datagram::Part]>(
            HandshakeStart::new(client_engine(&clock, 1), MessageLimits::default()),
            ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
            AddressValidation::Validated,
            client_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            client_receiver,
            &client_routing,
            first_local(&CLIENT_CID, 0xc1),
        );
        let mut client = <ClientHost as NativeComposition<
            ClientChoices,
            List![v1::Part, datagram::Part],
        >>::connection(
            TestClock,
            list![client_args, datagram_args()],
            SoleLogicalPath,
            TestLink(link()),
        );
        assert!(Outer::new().poll(&mut client).is_pending());
        let sent = common::take_sent();
        assert!(!sent.is_empty(), "the client sends its first flight");

        let server_link = link();
        let (routing, mut receiver) = Routing::new(&[dcid, cid(&SERVER_CID)]);
        let mut read = FirstFlightReadState::<ServerChoices>::new(
            &AwsLcBackend,
            &dcid,
            &server_capacities(),
            MaxAckRanges::DEFAULT,
            16,
            64 << 10,
        );
        let datagrams = sent
            .into_iter()
            .map(|(_, payload)| arrived(payload, &server_link));
        assert!(matches!(
            poll_now(read_first_flight::<ServerChoices, $parts, _, _, _, _>(
                &mut read,
                datagrams,
                &mut receiver,
                MessageLimits::default(),
            )),
            Poll::Ready(Ok(()))
        ));
        make_server_args::<$parts>(&clock, receiver, &routing, FirstFlight::Read(read))
    }};
}

#[macro_use]
#[path = "handshake/native_composition.rs"]
mod native_composition;
#[allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "the composition generates the constructors and concrete loan types"
)]
#[path = "handshake/native_feedback.rs"]
mod native_feedback;
#[path = "handshake/native_queues.rs"]
mod native_queues;
#[path = "handshake/native_receive.rs"]
mod native_receive;
#[allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "the composition generates the constructors and concrete loan types"
)]
#[path = "handshake/native_sending.rs"]
mod native_sending;

fn datagram_args() -> DatagramConnectionArgs<LockedDatagramQueuesConfig> {
    DatagramConnectionArgs::default()
}

macro_rules! assert_datagram_handshake_limit {
    ($driver:expr, $root:ty, $parts:ty, $maximum:expr) => {{
        use nitori_driver::{driver::ViewField, request::NodeRequest, structure::KeyAddress};
        use sakuya_connection::kind::ConnectionRequest;
        use sakuya_connection::v1::{
            close::CloseReasonRecord, parameters::LocalTransportParameters,
        };

        let root = KeyAddress::<$root, $root>::here();
        $driver
            .operate(&root, |view| {
                view.requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLogicalPath(sakuya_connection::share::SoleLogicalPath),
                ));
                assert!(
                    ViewField::<LocalTransportParameters<datagram::Part>>::into_field(view)
                        .sent()
                        .is_none()
                );
            })
            .unwrap()
            .unwrap();
        assert!(Outer::new().poll(&mut $driver).is_pending());
        $driver
            .operate(&root, |view| {
                let nitori_driver::nitori_hetero::list_pat![local, closed] = view
                    .into_fields::<List![
                        LocalTransportParameters<datagram::Part>,
                        CloseReasonRecord<v1::CloseCauseOf<ServerChoices, $parts>>,
                    ]>();
                assert!(!closed.is_written(), "server closed: {:?}", closed.reason());
                assert_eq!(local.sent(), Some(&list![Some($maximum)]));
            })
            .unwrap()
            .unwrap();
    }};
}
use assert_datagram_handshake_limit;

type DatagramFirst = List![datagram::Part, v1::Part];

#[allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "composition! generates the constructors and concrete loan types"
)]
#[path = "handshake/driver_frames.rs"]
mod driver_frames;
