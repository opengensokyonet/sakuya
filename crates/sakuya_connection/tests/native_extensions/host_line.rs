//! The host's line composes both roles from the parts it lists, with
//! version 1 between the extensions; the drivers it makes negotiate both
//! extensions over the link and exchange datagrams.
#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domains run on one thread"
)]
#![allow(
    unused_macros,
    reason = "the host's line replaces the fixtures' composition macros"
)]

include!("fixtures.rs");

type Protocol = sakuya_wire::parts::List![reset::Part, v1::Part, datagram::Part];

/// The host, whose line composes its connections.
struct Mine;

sakuya_connection::composition!(impl for Mine: server super::ServerChoices, [reset::Part, v1::Part, datagram::Part]);
mod client_host {
    use super::{ClientChoices, Mine, datagram, reset, v1};

    type Choices = ClientChoices;

    sakuya_connection::composition!(impl for Mine: client Choices, [reset::Part, v1::Part, datagram::Part]);
}

macro_rules! host_side {
    ($module:ident, $choices:ident) => {
        mod $module {
            use sakuya_connection::connection_driver::{ConnectionDriver, NativeComposition};

            use super::{Mine, Protocol, SoleLogicalPath, TestClock, TestLink, TestLinkId, v1};

            type Choices = super::$choices;

            pub type Q = <Mine as NativeComposition<Choices, Protocol>>::Composition;

            pub(super) fn new_driver(
                args: v1::ConnectionArgs<Choices, Protocol>,
                link: &TestLinkId,
            ) -> ConnectionDriver<Q> {
                <Mine as NativeComposition<Choices, Protocol>>::connection(
                    TestClock,
                    ::nitori_driver::nitori_hetero::list![
                        extension_args!(reset),
                        args,
                        extension_args!(datagram),
                    ],
                    SoleLogicalPath,
                    TestLink(link.clone()),
                )
            }
        }
    };
}

host_side!(client, ClientChoices);
host_side!(server, ServerChoices);

mod datagram_handles;
mod link;
