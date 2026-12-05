//! The sender replans when the shortest pending ACK changes size.

use common::strategy::{self, take_strategy_events};
use sakuya_connection::{
    clock::ConnectionChoices, v1::advancing::cancel_driver::HandshakeCancellation,
};

use super::*;

choices!(
    pub RecordingServer,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents,
    strategy::EventLoggingSendStrategy<I>
);

#[allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "the composition generates constructors and concrete loan types"
)]
mod driver {
    use nitori_driver::{
        capability::Capability,
        need::{EmptyPos, Members as _},
        nitori_hetero::list_pat,
    };
    use sakuya_connection::v1::{driver_declarations::*, new_token::NewTokenSource};

    use super::{KeyAddress, Parts as Protocol, TestClock, TestLinkId, common};

    pub struct Q;
    type Choices = super::RecordingServer;

    sakuya_connection::__v1_native_calls! {
        for [Q, Choices, Protocol, TestClock, TestLinkId];
        side server [NewTokenSource<common::TestNewTokenIssuer>];
        extra_parts [];
        scoped {}
    }
}

const INITIAL_ACK_5: &str =
    "path 0: content AckIntent { space: Initial, shortest: 5, piggyback: false }";
const INITIAL_ACK_5_GONE: &str =
    "path 0: gone AckIntent { space: Initial, shortest: 5, piggyback: false }";
const INITIAL_ACK_6: &str =
    "path 0: content AckIntent { space: Initial, shortest: 6, piggyback: false }";

struct Server {
    driver: ConnectionDriver<driver::Q>,
    routing: Routing,
    link: TestLinkId,
    outer: Outer,
}

impl Server {
    fn new() -> Self {
        common::reset_links();
        events::reset();
        advance_to(ms(0));
        strategy::plan_nothing();
        let link = link();
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let (start, args) = args::<RecordingServer, Parts>(
            HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::Validated,
            server_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        )
        .into_driver_inputs();
        let mut driver = ConnectionDriver::<driver::Q>::new(
            TestClock,
            list![start],
            list![args, ()],
            SoleLogicalPath,
            TestLink(link.clone()),
        );
        // Keep the fixture focused on ACKs for the injected Initials.
        type Root = Connection<RecordingServer, Parts>;
        driver
            .operate(&KeyAddress::<Root, Root>::here(), |mut view| {
                ViewField::<HandshakeCancellation>::field_mut(&mut view).cancel()
            })
            .unwrap()
            .unwrap();

        let outer = Outer::new();
        advance_to(ms(1));
        assert!(outer.poll(&mut driver).is_pending());
        take_strategy_events();
        strategy::take_plans_asked(0);
        Self {
            driver,
            routing,
            link,
            outer,
        }
    }

    fn receive_ping(&mut self, at_ms: u64, number: u32) {
        advance_to(ms(at_ms));
        self.routing
            .deliver(close::client_initial(number, &[0x01]), &self.link);
        assert!(self.outer.poll(&mut self.driver).is_pending());
    }
}

#[test]
fn unchanged_ack_intents_do_not_wake_the_sender_and_larger_ones_do() {
    let mut server = Server::new();

    server.receive_ping(5, 0);
    assert_eq!(strategy::take_plans_asked(0), 1);
    assert_eq!(take_strategy_events(), [INITIAL_ACK_5]);

    server.receive_ping(7, 1);
    assert_eq!(strategy::take_plans_asked(0), 0);
    assert!(take_strategy_events().is_empty());

    // Largest Acknowledged now takes two bytes.
    server.receive_ping(9, 100);
    assert_eq!(strategy::take_plans_asked(0), 1);
    assert_eq!(take_strategy_events(), [INITIAL_ACK_6, INITIAL_ACK_5_GONE]);
}

#[test]
fn the_acknowledgment_keeps_its_new_intent_while_the_shortest_frame_stays_wider() {
    let mut server = Server::new();

    server.receive_ping(5, 0);
    assert_eq!(strategy::take_plans_asked(0), 1);
    assert_eq!(take_strategy_events(), [INITIAL_ACK_5]);

    server.receive_ping(6, 100);
    assert_eq!(strategy::take_plans_asked(0), 1);
    assert_eq!(take_strategy_events(), [INITIAL_ACK_6, INITIAL_ACK_5_GONE]);

    server.receive_ping(7, 101);
    assert_eq!(strategy::take_plans_asked(0), 0);
    assert!(take_strategy_events().is_empty());
}
