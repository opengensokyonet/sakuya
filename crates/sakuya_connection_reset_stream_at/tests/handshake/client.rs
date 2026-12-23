//! The real client used for handshakes and for the server's pre-read first flight.

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionComposition,
    share::SoleLogicalPath,
    v1::{
        self, amplification::AddressValidation, first_flight::FirstFlight,
        handshake_done::ClientOnlyStart, retry::ContinueOnRetry,
    },
};
use sakuya_connection_reset_stream_at::{self as reset_stream_at, ResetStreamAtChoices};
use sakuya_wire::parts::{List, list};

use crate::{
    common::{self, TestClock, TestLink, TestReceiver},
    fixtures::{CLIENT_CID, Routing, args, client_capacities, first_local},
};

choices!(
    pub ClientChoices,
    v1::Client<crate::fixtures::ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>
);
impl ResetStreamAtChoices for ClientChoices {}

pub(super) type Parts = List![v1::Part, reset_stream_at::Part];

pub(super) struct Mine;
sakuya_connection::composition!(impl for Mine: client ClientChoices, [v1::Part, reset_stream_at::Part]);

pub(super) type ClientDriver = Mine;

pub(super) fn start(
    announces: bool,
    link: TestLink,
    receiver: TestReceiver,
    routing: &Routing,
) -> sakuya_connection::v1::handshake::Started<ClientDriver> {
    <Mine as ConnectionComposition>::connection(
        TestClock,
        list![
            args(
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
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
