//! The real client used for handshakes and for the server's pre-read first flight.

use bytes::Bytes;
use kasen_handshake::{clock::ManualClock, message::MessageLimits};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionDriver, NativeComposition},
    share::SoleLogicalPath,
    v1::{
        self, advancing::HandshakeStart, amplification::AddressValidation,
        first_flight::FirstFlight, handshake_done::ClientOnlyStart, retry::ContinueOnRetry,
    },
};
use sakuya_connection_reset_stream_at::{self as reset_stream_at, ResetStreamAtChoices};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_wire::parts::{List, list};

use crate::{
    common::{self, TestClock, TestLink, TestReceiver},
    fixtures::{
        CLIENT_CID, Routing, TlsSynchronization, args, client_capacities, client_engine,
        first_local,
    },
};

choices!(
    pub ClientChoices,
    v1::Client<crate::fixtures::ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>
);
impl ResetStreamAtChoices for ClientChoices {}

pub(super) type Parts = List![v1::Part, reset_stream_at::Part];

pub(super) struct Mine;
sakuya_connection::composition!(impl for Mine: client ClientChoices, [v1::Part, reset_stream_at::Part]);

pub(super) type ClientDriver = <Mine as NativeComposition<ClientChoices, Parts>>::Composition;

pub(super) fn start(
    announces: bool,
    clock: &std::sync::Arc<ManualClock<TlsSynchronization>>,
    link: TestLink,
    receiver: TestReceiver,
    routing: &Routing,
) -> ConnectionDriver<ClientDriver> {
    <Mine as NativeComposition<ClientChoices, Parts>>::connection(
        TestClock,
        list![
            args(
                HandshakeStart::new(client_engine(clock, 1), MessageLimits::default()),
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
                AddressValidation::Validated,
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                receiver,
                routing,
                first_local(&CLIENT_CID, 0xc1),
            ),
            crate::extension_args(announces),
        ],
        SoleLogicalPath,
        link,
    )
}
