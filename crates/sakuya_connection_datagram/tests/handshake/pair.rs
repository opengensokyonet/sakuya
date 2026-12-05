#[path = "../../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[path = "../../../sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;

use common::{TestClock, TestLink, TestReceiver};
use fixtures::{ClientEngine, ServerEngine};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionDriver, NativeComposition},
    share::SoleLogicalPath,
    v1::{self, retry::ContinueOnRetry},
};
use sakuya_connection_datagram::{self as datagram, DatagramChoices, DatagramConnectionArgs};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_wire::parts::{Sum, list};

include!("../../../sakuya_connection/tests/common/choices.rs");

type DatagramEventSink = common::events::RecordingEvents<Sum![datagram::DatagramEvent]>;
choices!(pub ClientChoices, v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    DatagramEventSink, ClientStrategy<I>);
choices!(pub ServerChoices, v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    DatagramEventSink);

impl DatagramChoices for ClientChoices {
    type DatagramQueues = QueueFamily;
}
impl DatagramChoices for ServerChoices {
    type DatagramQueues = QueueFamily;
}

macro_rules! pair {
    ([$($module:ident::$part:ident),+]; |$v1:ident, $datagram:ident| $args:expr; $client:ident) => {
        type Parts = sakuya_wire::parts::List![$($module::$part),+];
        struct Mine;
        pair!(@client $client [$($module::$part),+]);
        sakuya_connection::composition!(impl for Mine: server ServerChoices, [$($module::$part),+]);
        type ServerDriver = <Mine as NativeComposition<ServerChoices, Parts>>::Composition;

        fn new_client(
            $v1: v1::ConnectionArgs<ClientChoices, Parts>,
            $datagram: DatagramConnectionArgs<QueueConfig>,
            link: TestLink,
        ) -> ConnectionDriver<ClientDriver> {
            pair!(@new $client $v1, $datagram, link; $args)
        }

        fn new_server(
            $v1: v1::ConnectionArgs<ServerChoices, Parts>,
            $datagram: DatagramConnectionArgs<QueueConfig>,
            link: TestLink,
        ) -> ConnectionDriver<ServerDriver> {
            <Mine as NativeComposition<ServerChoices, Parts>>::connection(
                TestClock, $args, SoleLogicalPath, link,
            )
        }
    };
    (@client ordinary [$($module:ident::$part:ident),+]) => {
        sakuya_connection::composition!(impl for Mine: client ClientChoices, [$($module::$part),+]);
        type ClientDriver = <Mine as NativeComposition<ClientChoices, Parts>>::Composition;
    };
    (@client role_change [$($module:ident::$part:ident),+]) => {
        type ClientDriver = client_role::Q;
    };
    (@new ordinary $v1:ident, $datagram:ident, $link:ident; $args:expr) => {
        <Mine as NativeComposition<ClientChoices, Parts>>::connection(
            TestClock, $args, SoleLogicalPath, $link,
        )
    };
    (@new role_change $v1:ident, $datagram:ident, $link:ident; $args:expr) => {{
        let (start, args) = $v1.into_driver_inputs();
        ConnectionDriver::<ClientDriver>::new(
            TestClock,
            nitori_driver::nitori_hetero::list![start, ()],
            nitori_driver::nitori_hetero::list![args, $datagram, ()],
            SoleLogicalPath, $link,
        )
    }};
}

#[path = "loopback.rs"]
mod loopback;
