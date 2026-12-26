//! Complete a client and server handshake using the native v1 parts and a routed in-memory link.

#![recursion_limit = "1024"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domains run on one thread"
)]

use kasen_handshake::server::handshake::FirstMessage;
use sakuya_test_support::common;
#[macro_use]
#[allow(unused_macros, reason = "only the construction fixtures are needed")]
#[path = "common/handshake.rs"]
mod fixtures;
#[macro_use]
#[path = "common/native_link.rs"]
mod native_link;

#[cfg(feature = "test-util")]
#[path = "common/protected_initial.rs"]
mod protected_initial;
#[cfg(feature = "test-util")]
#[path = "native_handshake/send.rs"]
mod send;

#[path = "native_handshake/migration.rs"]
mod migration;

#[path = "native_handshake/ack_planning.rs"]
mod ack_planning;

#[path = "native_handshake/close.rs"]
mod close;

#[path = "native_handshake/connection_driver.rs"]
mod connection_driver;
#[path = "native_handshake/connection_events.rs"]
mod connection_events;
#[path = "native_handshake/connection_ids.rs"]
mod connection_ids;
#[path = "native_handshake/datagram_room.rs"]
mod datagram_room;
#[path = "native_handshake/handles.rs"]
mod handles;
#[path = "native_handshake/idle.rs"]
mod idle;
#[cfg(feature = "test-util")]
#[path = "native_handshake/retransmit.rs"]
mod retransmit;

use std::{num::NonZeroUsize, task::Poll};

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, events, ms};
use fixtures::*;
use kasen_handshake::message::MessageLimits;
use native_link::poll_and_deliver;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use nitori_hetero::{List, list, list_pat};
use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    kind::{Connection, ConnectionPriority, Established, LinkPath, LogicalPath},
    share::SoleLogicalPath,
    shared::{SharedConnection, SharedConnectionDriver},
    v1::{
        self, Side,
        advancing::ConnectionExporter,
        amplification::{AddressValidation, AntiAmplificationFactor},
        application_handles::connection::{ConnectionHandleStateOf, ExporterOf},
        close::CloseReasonRecord,
        confirmation::HandshakeConfirmation,
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        first_flight::{FirstFlight, FirstFlightReadState},
        handshake_done::ClientOnlyStart,
        idle::IdleTimeout,
        input::InitialPathReceiver,
        keys::OneRttKeys,
        link::LinkFacts,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_handshake::first_flight::read_first_flight;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_test_support::connection_driver::{
    ClientChoices, ClientDriver, ServerChoices, ServerDriver, ended,
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    role::Role,
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
    },
};

handshake_args!();

type Parts = sakuya_wire::parts::List![v1::Part];
type ClientRoot = Connection<ClientChoices, Parts>;
type ServerRoot = Connection<ServerChoices, Parts>;

#[test]
fn both_native_connections_complete_a_handshake_over_the_link() {
    with_native_handshake(|_, _, _, _| ());
}

#[test]
fn both_native_connections_complete_a_handshake_without_server_preread() {
    with_native_handshake_drivers_with_first_flight(
        ServerFirstFlight::Datagrams,
        |_, _, _, _, _, _, _, _| (),
    );
}

macro_rules! assert_idle_timeout_closes {
    ($driver:expr, $outer:expr, $choices:ty, $role:expr) => {{
        use std::sync::Arc;

        use sakuya_connection::v1::events::{CloseTrigger, EventInitiator};
        use sakuya_stream_v1::connection::CloseReason;

        // Consume any final handshake datagrams before waiting for the idle timeout.
        assert!($outer.poll($driver).is_pending());
        let (armed, deadline, exporter, retained) = $driver
            .operate(
                &sakuya_connection::kind::Open::<$choices, Parts>::at(),
                |view| {
                    let idle_waker = ViewField::<IdleTimeout<std::time::Duration>>::waker(&view);
                    let list_pat![idle, timers, connection_exporter, handle_state] = view.into_fields::<List![
                        IdleTimeout<std::time::Duration>,
                        nitori_driver_timer::TimerTable<TestClock, ConnectionPriority>,
                        ConnectionExporter<ExporterOf<$choices>>,
                        ConnectionHandleStateOf<$choices, Parts>,
                    ]>();
                    let held = connection_exporter.exporter().expect("handshake exporter");
                    // The exporter component and the application handle each hold a reference.
                    assert_eq!(Arc::strong_count(held), 2);
                    (
                        timers.get(&idle_waker).expect("armed idle timer"),
                        idle.deadline(std::time::Duration::checked_add).expect("idle deadline"),
                        Arc::downgrade(held),
                        handle_state.retain_after_end(),
                    )
                },
            )
            .unwrap()
            .expect("the connection is open");

        events::on_close($role, move || {
            // Both close reactions must release their references before the event, while
            // the components are still alive.
            assert_eq!(exporter.strong_count(), 0);
        });
        // A last handshake datagram can move the deadline without moving
        // an already armed, earlier timer. That wake must not close the connection.
        assert!(armed <= deadline);
        if armed < deadline {
            advance_to(armed);
            assert!($outer.poll($driver).is_pending());
            assert!(retained.closed().is_none());
        }
        advance_to(deadline);
        assert!($outer.poll($driver).is_ready());
        assert!(matches!(retained.closed(), Some(CloseReason::IdleTimeout)));
        assert!(events::recorded($role).contains(&events::Recorded::Closed {
            initiator: EventInitiator::Local,
            trigger: CloseTrigger::IdleTimeout,
        }));
    }};
}

#[test]
fn idle_timeout_notifies_handles_and_releases_the_exporter_before_ending() {
    with_native_handshake(|server, _, _, outer| {
        assert_idle_timeout_closes!(server, outer, ServerChoices, Role::Server);
    });
}

#[test]
fn client_idle_timeout_notifies_the_shared_close_observer() {
    use sakuya_test_support::connection_driver::receive::{
        count_idle_closes, take_idle_close_count,
    };

    with_native_handshake_drivers(|client, outer, _, _, _, _, _, _| {
        count_idle_closes();
        assert_idle_timeout_closes!(client, outer, ClientChoices, Role::Client);
        assert_eq!(take_idle_close_count(), Some(1));
    });
}

#[test]
fn ending_the_last_link_records_its_reason_and_ends_the_connection() {
    use sakuya_connection::v1::{
        close::LocalCloseCause,
        events::{CloseTrigger, EventInitiator},
    };
    use sakuya_stream_v1::connection::CloseReason;

    with_native_handshake(|server, _, link, outer| {
        let retained = server
            .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
                ViewField::<ConnectionHandleStateOf<ServerChoices, Parts>>::into_field(view)
                    .retain_after_end()
            })
            .unwrap()
            .expect("the connected server has a live root");
        common::end_link(link);

        assert!(outer.poll(server).is_ready());
        assert!(matches!(
            retained.closed(),
            Some(CloseReason::Local(cause)) if matches!(*cause, LocalCloseCause::LinkEnded(()))
        ));
        assert!(
            events::recorded(Role::Server).contains(&events::Recorded::Closed {
                initiator: EventInitiator::Local,
                trigger: CloseTrigger::LinkEnded,
            })
        );
        assert!(common::take_sent().is_empty());
    });
}

fn with_native_handshake(
    after_handshake: impl FnOnce(&mut ConnectionDriver<ServerDriver>, &Routing, &TestLinkId, &Outer),
) {
    with_native_handshake_drivers(|_, _, _, _, server, routing, link, outer| {
        after_handshake(server, routing, link, outer);
    });
}

fn with_native_handshake_drivers(
    after_handshake: impl FnOnce(
        &mut ConnectionDriver<ClientDriver>,
        &Outer,
        &Routing,
        &TestLinkId,
        &mut ConnectionDriver<ServerDriver>,
        &Routing,
        &TestLinkId,
        &Outer,
    ),
) {
    with_native_handshake_drivers_with_first_flight(ServerFirstFlight::Read, after_handshake);
}

enum ServerFirstFlight {
    Read,
    ReadThenWait(std::time::Duration),
    Datagrams,
}

fn with_native_handshake_drivers_with_first_flight(
    server_first_flight: ServerFirstFlight,
    after_handshake: impl FnOnce(
        &mut ConnectionDriver<ClientDriver>,
        &Outer,
        &Routing,
        &TestLinkId,
        &mut ConnectionDriver<ServerDriver>,
        &Routing,
        &TestLinkId,
        &Outer,
    ),
) {
    with_native_drivers(
        server_first_flight,
        1,
        |client,
         client_outer,
         client_routing,
         client_link,
         server,
         server_routing,
         server_link,
         server_outer| {
            run_native_handshake(
                client,
                client_outer,
                client_routing,
                client_link,
                server,
                server_routing,
                server_link,
                server_outer,
            );
            after_handshake(
                client,
                client_outer,
                client_routing,
                client_link,
                server,
                server_routing,
                server_link,
                server_outer,
            );
        },
    );
}

/// Both drivers, with the client's first flight sent and the server given it, before
/// either is polled again. The client's verifier trusts the root of `client_root_seed`;
/// seed 1 is the one the server's certificate chains to.
fn with_native_drivers(
    server_first_flight: ServerFirstFlight,
    client_root_seed: u8,
    body: impl FnOnce(
        &mut sakuya_test_support::driving::Direct<ClientDriver>,
        &Outer,
        &Routing,
        &TestLinkId,
        &mut sakuya_test_support::driving::Direct<ServerDriver>,
        &Routing,
        &TestLinkId,
        &Outer,
    ),
) {
    with_native_drivers_with_idle_timeouts(server_first_flight, client_root_seed, None, body);
}

fn with_native_drivers_with_idle_timeouts(
    server_first_flight: ServerFirstFlight,
    client_root_seed: u8,
    idle_timeouts: Option<[u32; 2]>,
    body: impl FnOnce(
        &mut sakuya_test_support::driving::Direct<ClientDriver>,
        &Outer,
        &Routing,
        &TestLinkId,
        &mut sakuya_test_support::driving::Direct<ServerDriver>,
        &Routing,
        &TestLinkId,
        &Outer,
    ),
) {
    let clock = tls_clock();
    with_native_drivers_with_configurations(
        server_first_flight,
        client_configuration(&clock, client_root_seed),
        server_configuration(&clock),
        idle_timeouts,
        body,
    );
}

fn with_native_drivers_with_configurations(
    server_first_flight: ServerFirstFlight,
    client_tls: ClientConfiguration,
    server_tls: ServerConfiguration,
    idle_timeouts: Option<[u32; 2]>,
    body: impl FnOnce(
        &mut sakuya_test_support::driving::Direct<ClientDriver>,
        &Outer,
        &Routing,
        &TestLinkId,
        &mut sakuya_test_support::driving::Direct<ServerDriver>,
        &Routing,
        &TestLinkId,
        &Outer,
    ),
) {
    let mut drivers = native_drivers(server_first_flight, client_tls, server_tls, idle_timeouts);
    body(
        &mut drivers.client,
        &drivers.client_outer,
        &drivers.client_routing,
        &drivers.client_link,
        &mut drivers.server,
        &drivers.server_routing,
        &drivers.server_link,
        &drivers.server_outer,
    );
}

/// The two drivers of the fixture and what drives each.
struct NativeDrivers {
    client: sakuya_test_support::driving::Direct<ClientDriver>,
    client_outer: Outer,
    client_routing: Routing,
    client_link: TestLinkId,
    server: sakuya_test_support::driving::Direct<ServerDriver>,
    server_routing: Routing,
    server_link: TestLinkId,
    server_outer: Outer,
}

impl NativeDrivers {
    /// Poll both sides until their handshakes complete.
    fn run_handshake(&mut self) {
        run_native_handshake(
            &mut self.client,
            &self.client_outer,
            &self.client_routing,
            &self.client_link,
            &mut self.server,
            &self.server_routing,
            &self.server_link,
            &self.server_outer,
        );
    }
}

/// The drivers [`with_native_drivers_with_configurations`] lends, for a test that
/// shares them with handles.
fn native_drivers(
    server_first_flight: ServerFirstFlight,
    client_tls: ClientConfiguration,
    server_tls: ServerConfiguration,
    idle_timeouts: Option<[u32; 2]>,
) -> NativeDrivers {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let limits = MessageLimits::default();
    let client_dcid = cid(&CLIENT_DCID);
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let mut client_args = args::<ClientChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        client_receiver,
        &client_routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    if let Some([client_idle_timeout, _]) = idle_timeouts {
        *Lookup::<Option<MaxIdleTimeout>, _>::get_mut(
            &mut client_args.common.transport_parameters,
        ) = Some(MaxIdleTimeout::new(VarInt::from_u32(client_idle_timeout)));
    }
    let (client_start, client_args) = client_args.into_driver_inputs();
    let mut client = sakuya_test_support::driving::Direct::new(
        ConnectionDriver::<ClientDriver>::start(
            TestClock,
            list![client_start],
            list![client_args, (), ()],
            SoleLogicalPath,
            TestLink(client_link.clone()),
        ),
        client_tls,
    );
    let client_outer = Outer::new();
    assert!(client_outer.poll(&mut client).is_pending());

    let first_flight = common::take_sent();
    assert!(!first_flight.is_empty(), "the client sent its first flight");
    assert!(first_flight[0].1.len() >= MIN_DATAGRAM_SIZE);
    let (server_routing, mut server_receiver) = Routing::new(&[client_dcid, cid(&SERVER_CID)]);
    let datagrams = first_flight
        .into_iter()
        .map(|(_, payload)| arrived(payload, &server_link));
    let first_flight = match server_first_flight {
        ServerFirstFlight::Read | ServerFirstFlight::ReadThenWait(_) => {
            let mut read = FirstFlightReadState::<ServerChoices>::new(
                &AwsLcBackend,
                &client_dcid,
                &server_capacities(),
                MaxAckRanges::DEFAULT,
                16,
                64 << 10,
            );
            assert!(matches!(
                poll_now(read_first_flight::<ServerChoices, Parts, _, _>(
                    &mut read,
                    datagrams,
                    &mut server_receiver,
                    limits,
                )),
                Poll::Ready(Ok(()))
            ));
            if let ServerFirstFlight::ReadThenWait(delay) = server_first_flight {
                advance_to(common::now() + delay);
            }
            FirstFlight::Read(read)
        }
        ServerFirstFlight::Datagrams => FirstFlight::Datagrams(datagrams.collect()),
    };
    let mut server_args = args::<ServerChoices, Parts>(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        first_flight,
        server_receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    );
    if let Some([_, server_idle_timeout]) = idle_timeouts {
        *Lookup::<Option<MaxIdleTimeout>, _>::get_mut(
            &mut server_args.common.transport_parameters,
        ) = Some(MaxIdleTimeout::new(VarInt::from_u32(server_idle_timeout)));
    }
    let (server_start, server_args) = server_args.into_driver_inputs();
    assert_eq!(
        matches!(server_start.open.first_message, FirstMessage::Read(_)),
        !matches!(server_first_flight, ServerFirstFlight::Datagrams),
    );
    let server = sakuya_test_support::driving::Direct::new(
        ConnectionDriver::<ServerDriver>::start(
            TestClock,
            list![server_start],
            list![server_args, false, ()],
            SoleLogicalPath,
            TestLink(server_link.clone()),
        ),
        server_tls,
    );

    let server_outer = Outer::new();
    NativeDrivers {
        client,
        client_outer,
        client_routing,
        client_link,
        server,
        server_routing,
        server_link,
        server_outer,
    }
}

/// Poll both sides until their handshakes complete.
#[allow(clippy::too_many_arguments, reason = "the fixture's eight parts")]
fn run_native_handshake(
    client: &mut sakuya_test_support::driving::Direct<ClientDriver>,
    client_outer: &Outer,
    client_routing: &Routing,
    client_link: &TestLinkId,
    server: &mut sakuya_test_support::driving::Direct<ServerDriver>,
    server_routing: &Routing,
    server_link: &TestLinkId,
    server_outer: &Outer,
) {
    // Drain each side's accepted datagrams before polling the other side.
    // Their TestLinks share the same thread-local send log.
    let deadline = ms(100);
    for tick in 0..=100 {
        advance_to(ms(tick));
        poll_and_deliver(server_outer, server, client_routing, client_link);
        poll_and_deliver(client_outer, client, server_routing, server_link);

        let client_done =
            handshake_complete!(*client, ClientRoot, ClientChoices, Parts, Role::Client);
        let server_done =
            handshake_complete!(*server, ServerRoot, ServerChoices, Parts, Role::Server);
        if client_done && server_done {
            let client_layer = Established::<ClientChoices, Parts>::at();
            let server_layer = Established::<ServerChoices, Parts>::at();
            assert_eq!(client.operate(&client_layer, |_| ()), Ok(Some(())));
            assert_eq!(server.operate(&server_layer, |_| ()), Ok(Some(())));
            for role in [Role::Client, Role::Server] {
                let packets = events::recorded(role);
                assert!(
                    packets.iter().any(|event| matches!(
                        event,
                        events::Recorded::Sent {
                            level: EncryptionLevel::Handshake,
                            ..
                        }
                    )),
                    "{role:?} sent a Handshake packet: {packets:?}"
                );
                assert!(
                    packets.iter().any(|event| matches!(
                        event,
                        events::Recorded::Received {
                            level: EncryptionLevel::Handshake,
                            whole: true,
                            ..
                        }
                    )),
                    "{role:?} opened a Handshake packet: {packets:?}"
                );
            }
            return;
        }
    }
    panic!(
        "handshake did not complete by {deadline:?}: client {:?}; server {:?}",
        events::recorded(Role::Client),
        events::recorded(Role::Server)
    );
}

fn drop_driving<C: ConnectionComposition>(driver: &mut ConnectionDriver<C>) {
    use std::{cell::RefCell, rc::Rc};

    struct Borrowed<'a, C: ConnectionComposition>(Rc<RefCell<&'a mut ConnectionDriver<C>>>);

    impl<C: ConnectionComposition> Clone for Borrowed<'_, C> {
        fn clone(&self) -> Self {
            Self(Rc::clone(&self.0))
        }
    }

    impl<C: ConnectionComposition> SharedConnection for Borrowed<'_, C> {
        type Composition = C;

        fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<C>) -> R) -> R {
            op(&mut self.0.borrow_mut())
        }
    }

    drop(SharedConnectionDriver::new(Borrowed(Rc::new(
        RefCell::new(driver),
    ))));
}
