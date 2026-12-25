#[path = "../../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[path = "../../../sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;

use common::{TestClock, TestLink, TestReceiver};
use fixtures::{ClientConfiguration, ServerConfiguration};
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionComposition,
    share::SoleLogicalPath,
    v1::{self, retry::ContinueOnRetry},
};
use sakuya_connection_datagram::{self as datagram, DatagramConnectionArgs};
use sakuya_wire::parts::{Sum, list};

include!("../../../sakuya_connection/tests/common/choices.rs");

type DatagramEventSink = common::events::RecordingEvents<Sum![datagram::DatagramEvent]>;
choices!(pub ClientChoices, v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    DatagramEventSink, ClientStrategy<I>);
choices!(pub ServerChoices, v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    DatagramEventSink);

sakuya_connection_defaults::extension_choices!(impl for ClientChoices {
    datagram {
        type DatagramQueues = QueueFamily;
    }
});
sakuya_connection_defaults::extension_choices!(impl for ServerChoices {
    datagram {
        type DatagramQueues = QueueFamily;
    }
});

macro_rules! pair {
    ([$($module:ident::$part:ident),+]; |$v1:ident, $datagram:ident| $args:expr; $client:ident) => {
        type Parts = sakuya_wire::parts::List![$($module::$part),+];
        struct ServerHost;
        pair!(@client $client [$($module::$part),+]);
        sakuya_connection::composition!(impl for ServerHost: server ServerChoices, [$($module::$part),+]);
        type ServerDriver = ServerHost;

        fn new_client(
            $v1: v1::ConnectionArgs<ClientChoices, Parts>,
            $datagram: DatagramConnectionArgs<QueueConfig>,
            link: TestLink,
        ) -> sakuya_connection::v1::handshake::Started<ClientDriver> {
            pair!(@new $client $v1, $datagram, link; $args)
        }

        fn new_server(
            $v1: v1::ConnectionArgs<ServerChoices, Parts>,
            $datagram: DatagramConnectionArgs<QueueConfig>,
            link: TestLink,
        ) -> sakuya_connection::v1::handshake::Started<ServerDriver> {
            <ServerHost as ConnectionComposition>::connection(
                TestClock, $args, SoleLogicalPath, link,
            )
        }
    };
    (@client ordinary [$($module:ident::$part:ident),+]) => {
        struct ClientHost;
        sakuya_connection::composition!(impl for ClientHost: client ClientChoices, [$($module::$part),+]);
        type ClientDriver = ClientHost;
    };
    (@client role_change [$($module:ident::$part:ident),+]) => {
        type ClientDriver = client_role::Q;
    };
    (@new ordinary $v1:ident, $datagram:ident, $link:ident; $args:expr) => {
        <ClientHost as ConnectionComposition>::connection(
            TestClock, $args, SoleLogicalPath, $link,
        )
    };
    (@new role_change $v1:ident, $datagram:ident, $link:ident; $args:expr) => {{
        let (start, args) = $v1.into_driver_inputs();
        sakuya_connection::connection_driver::ConnectionDriver::<ClientDriver>::start(
            TestClock,
            nitori_driver::nitori_hetero::list![start, ()],
            nitori_driver::nitori_hetero::list![args, $datagram, ()],
            SoleLogicalPath, $link,
        )
    }};
}

#[path = "loopback.rs"]
mod loopback;

/// The next datagram `reader` has now, or the layer's end: a datagram reader
/// never ends with `None`.
fn poll_datagram<R>(
    reader: &mut R,
) -> std::task::Poll<Result<sakuya_connection_datagram::DatagramItem<R::Metadata>, R::Error>>
where
    R: nitori_call::Receiver<Family = R> + nitori_io::ReceiveItem<Item = bytes::Bytes> + Unpin,
{
    use nitori_io::ReceiveItemHostExt as _;

    fixtures::poll_now(reader.receive_item_unpin())
        .map(|received| received.map(|item| item.expect("a datagram reader never ends")))
}
