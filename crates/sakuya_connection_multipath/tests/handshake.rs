//! Negotiate multipath with the client and server drivers over in-memory routed links.
#![recursion_limit = "1024"]

#[path = "../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[path = "../../sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;
include!("../../sakuya_connection/tests/common/choices.rs");
#[path = "handshake/client.rs"]
mod client;
#[path = "support/ext_fixture.rs"]
mod ext_fixture;
#[allow(unused_macros, reason = "only the routed-link driver is needed")]
#[path = "../../sakuya_connection/tests/common/native_link.rs"]
mod native_link;

use std::{cell::RefCell, num::NonZeroU64, rc::Rc};

use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{Connection as Transport, ConnectionComposition},
    kind::{Connection, LocalAbandon, LogicalPath, PathEntry, Retention, SendSide},
    prelude::*,
    v1::{
        self,
        amplification::AddressValidation,
        application_handles::{connection::ConnectionHandle, established_layer::OpenStreams},
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        confirmation::HandshakeConfirmation,
        first_flight::FirstFlight,
        new_token::ServerOnlyStart,
    },
};
use sakuya_connection_multipath::{
    self as multipath, MultipathChoices, MultipathConnectionArgs,
    blocked::MultipathLocalConnectionIdStrategy,
    paths::{
        MultipathConnectionIdFactory, State,
        budget::{OnePathAtATime, PathBudget},
    },
    preparation::PathTableOf,
};
use sakuya_test_support::driving::{self, Direct, SharedStart};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, list};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::role::Role;
use sakuya_wire_v1::transport_parameters::preferred_address::PreferredAddress;

use client::ClientChoices;
use common::{Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, ms};
use fixtures::{
    CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, ServerConfiguration, args, arrived, cid,
    client_configuration, first_local, link, ready, server_capacities, server_configuration,
    tls_clock,
};

choices!(
    pub ServerChoices,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);
impl MultipathChoices for ServerChoices {}

struct Mine;
sakuya_connection::composition!(impl for Mine: server ServerChoices, [v1::Part, multipath::Part]);

type Parts = List![v1::Part, multipath::Part];

thread_local! {
    static LAST_PREPARATION: std::cell::Cell<Option<PathId>> = const { std::cell::Cell::new(None) };
}

impl MultipathConnectionIdFactory for common::TestConnectionIdFactory {
    fn prepare_up_to(&mut self, peer_max: PathId, local_max: PathId, confirmed: bool) -> PathId {
        let limit = if confirmed {
            peer_max.min(local_max)
        } else {
            PathId::ZERO
        };
        LAST_PREPARATION.set(Some(limit));
        limit
    }
}

impl MultipathLocalConnectionIdStrategy<()> for common::TestLocalConnectionIds {
    fn next_sequence_number(&self) -> Option<VarInt> {
        common::TestLocalConnectionIds::next_sequence_number(self)
    }
}

fn multipath_args(maximum: Option<PathId>) -> MultipathConnectionArgs {
    MultipathConnectionArgs {
        budget: maximum.map(|id| {
            let capacity = NonZeroU64::new(u64::from(id.get()) + 1).expect("includes path zero");
            PathBudget::new(capacity, None).expect("the budget supports the initial limit")
        }),
        policy: OnePathAtATime,
    }
}

const ADDITIONAL_PATH: PathId = PathId::new(1);

macro_rules! confirmed {
    ($driver:ident, $choices:ty, $role:expr) => {{
        $driver
            .operate(
                &KeyAddress::<Connection<$choices, Parts>, _>::here(),
                |view| {
                    let close =
                        ViewField::<CloseReasonRecord<v1::CloseCauseOf<$choices, Parts>>>::field(
                            &view,
                        );
                    assert!(
                        !close.is_written(),
                        "{:?} closed: {:?}",
                        $role,
                        close.reason()
                    );
                },
            )
            .unwrap()
            .expect("the connection root exists");
        $driver.lend::<Connection<$choices, Parts>, sakuya_connection::v1::driver_declarations::Cap<
            sakuya_connection::v1::confirmation::HandshakeConfirmation,
        >, _>(&KeyAddress::here(), |state| state)
            == Ok(Some(HandshakeConfirmation::Confirmed))
    }};
}

macro_rules! link_role {
    ($driver:expr, $choices:ty, $path:expr, $link:expr) => {{
        use sakuya_connection::{
            kind::{BeforeDraining, LinkPath, LogicalPath, Open, Recovery, SendSide},
            role::{ActiveLinkPath, derive_link_path_role, driver::LinkPathExpiry},
        };
        let path_id = $path;
        let link_id = $link;
        let link_at = LogicalPath::<$choices, Parts>::below(
            path_id,
            KeyAddress::child::<LinkPath<$choices, Parts>, _>(link_id.clone()),
        );
        let is_settling = $driver
            .operate(&link_at, |view| {
                ViewField::<LinkPathExpiry<core::time::Duration>>::field(&view).is_settling()
            })
            .unwrap();
        is_settling.map(|is_settling| {
            let recovery_at = LogicalPath::<$choices, Parts>::below(
                path_id,
                KeyAddress::below::<LinkPath<$choices, Parts>, _, _>(
                    link_id.clone(),
                    KeyAddress::<LinkPath<$choices, Parts>, LinkPath<$choices, Parts>>::child::<
                        Recovery<$choices, Parts>,
                        _,
                    >(()),
                ),
            );
            let has_recovery = $driver.operate(&recovery_at, |_| ()).unwrap().is_some();
            let active_link = $driver
                .operate(&SendSide::<$choices, Parts>::at(path_id), |view| {
                    ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                        .link()
                        .cloned()
                })
                .unwrap();
            let has_send_side = active_link.is_some();
            let active_link = active_link.flatten();
            let open_alive = $driver
                .operate(&Open::<$choices, Parts>::at(), |_| ())
                .unwrap()
                .is_some();
            let before_draining_alive = $driver
                .operate(
                    &KeyAddress::<Connection<$choices, Parts>, _>::child::<
                        BeforeDraining<$choices, Parts>,
                        _,
                    >(()),
                    |_| (),
                )
                .unwrap()
                .is_some();
            derive_link_path_role(
                link_id,
                active_link.as_ref(),
                has_send_side,
                has_recovery,
                is_settling,
                open_alive,
                before_draining_alive,
            )
        })
    }};
}

macro_rules! assert_paths {
    ($driver:ident, $choices:ty, $expected:expr, $role:expr) => {{
        type Root = Connection<$choices, Parts>;
        type Entry = PathEntry<$choices, Parts>;
        type Path = LogicalPath<$choices, Parts>;

        let has_additional_path = $expected == Some(ADDITIONAL_PATH);
        let actual = $driver
            .operate(
                &sakuya_connection::kind::Open::<$choices, Parts>::at(),
                |view| {
                    let table = ViewField::<PathTableOf<$choices>>::into_field(view);
                    if let Some(paths) = table.paths() {
                        assert_eq!(paths.state(PathId::ZERO), Some(State::Open));
                        assert_eq!(
                            paths.state(ADDITIONAL_PATH),
                            has_additional_path.then_some(State::Prepared)
                        );
                        Some(if has_additional_path {
                            ADDITIONAL_PATH
                        } else {
                            PathId::ZERO
                        })
                    } else if table.is_single_path() {
                        None
                    } else {
                        panic!("{:?} did not finish negotiation", $role)
                    }
                },
            )
            .unwrap()
            .expect("the open node exists");
        assert_eq!(actual, $expected, "{:?} multipath negotiation", $role);

        for (id, present) in [(PathId::ZERO, true), (ADDITIONAL_PATH, has_additional_path)] {
            let entry = KeyAddress::<Root, _>::child::<Entry, _>(id);
            assert_eq!(
                $driver.operate(&entry, |_| ()).unwrap().is_some(),
                present,
                "{:?} path entry {id}",
                $role
            );
            assert_eq!(
                $driver.operate(&Path::at(id), |_| ()).unwrap().is_some(),
                present,
                "{:?} logical path {id}",
                $role
            );
        }

        let SharedStart { connection, driver } = $driver.into_shared();
        let handle = ConnectionHandle::new(connection).unwrap();
        let layer = ready(handle.established()).expect("the handshake completed");
        let _ = layer.try_open_bi().expect("the peer grants streams");
        (handle, driver)
    }};
}

#[path = "handshake/claim_cap.rs"]
mod claim_cap;
#[path = "handshake/datagram_room.rs"]
mod datagram_room;
#[path = "handshake/early_ids.rs"]
mod early_ids;
#[path = "handshake/initial_destination.rs"]
mod initial_destination;
#[path = "handshake/path_status.rs"]
mod path_status;
#[path = "handshake/shared_link.rs"]
mod shared_link;

type DriverTask<C> = RefCell<driving::Shared<Rc<RefCell<Transport<C>>>>>;

type ServerDriver = Mine;

struct Connected {
    client: Direct<client::ClientDriver>,
    server: Direct<ServerDriver>,
    client_routing: Routing,
    server_routing: Routing,
    client_link: TestLinkId,
    server_link: TestLinkId,
    client_outer: Outer,
    server_outer: Outer,
}

fn run_handshake(client_max: Option<PathId>, server_max: Option<PathId>, expected: Option<PathId>) {
    let Connected {
        mut client,
        mut server,
        ..
    } = connect(multipath_args(client_max), multipath_args(server_max));
    let _ = assert_paths!(client, ClientChoices, expected, Role::Client);
    let _ = assert_paths!(server, ServerChoices, expected, Role::Server);
}

fn connect(
    client_args: MultipathConnectionArgs,
    server_args: MultipathConnectionArgs,
) -> Connected {
    connect_with_offer(client_args, server_args, None)
}

fn connect_with_offer(
    client_args: MultipathConnectionArgs,
    server_args: MultipathConnectionArgs,
    offer: Option<PreferredAddress>,
) -> Connected {
    let mut pair = start_with_offer(client_args, server_args, offer);
    confirm(&mut pair);
    pair
}

/// Runs both sides until they confirmed the handshake.
fn confirm(pair: &mut Connected) {
    let Connected {
        client,
        server,
        client_routing,
        server_routing,
        client_link,
        server_link,
        client_outer,
        server_outer,
    } = pair;
    for tick in 0..3000 {
        advance_to(ms(tick));
        native_link::poll_and_deliver(server_outer, server, client_routing, client_link);
        native_link::poll_and_deliver(client_outer, client, server_routing, server_link);
        if confirmed!(client, ClientChoices, Role::Client)
            && confirmed!(server, ServerChoices, Role::Server)
        {
            return;
        }
    }
    panic!(
        "handshake did not confirm by 3s: client {:?}; server {:?}",
        common::events::recorded(Role::Client),
        common::events::recorded(Role::Server)
    );
}

fn start_with_offer(
    client_args: MultipathConnectionArgs,
    server_args: MultipathConnectionArgs,
    offer: Option<PreferredAddress>,
) -> Connected {
    common::events::reset();
    common::reset_links();
    client::answer_path_loss(client::PathLossAnswer::Close);
    client::answer_unanswered_abandon(client::UnansweredAnswer::Retain);
    advance_to(ms(0));
    let clock = tls_clock();
    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let started = client::start(
        client_args,
        TestLink(client_link.clone()),
        client_receiver,
        &client_routing,
    );
    let mut client = Direct::new(started, client_configuration(&clock, 1));
    let client_outer = Outer::new();
    assert!(client_outer.poll(&mut client).is_pending());
    let first_flight: Vec<_> = common::take_sent()
        .into_iter()
        .map(|(_, datagram)| arrived(datagram, &server_link))
        .collect();
    assert!(!first_flight.is_empty(), "the client sent its first flight");

    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut transport = args::<ServerChoices, Parts>(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(first_flight),
        server_receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    );
    *sakuya_wire::parts::Lookup::<Option<PreferredAddress>, _>::get_mut(
        &mut transport.common.transport_parameters,
    ) = offer;
    transport.initial_destination_registration = Some(());
    let started = <Mine as ConnectionComposition>::connection(
        TestClock,
        list![transport, server_args],
        PathId::ZERO,
        TestLink(server_link.clone()),
    );

    let server = Direct::new(started, server_configuration(&clock));
    let server_outer = Outer::new();
    Connected {
        client,
        server,
        client_routing,
        server_routing,
        client_link,
        server_link,
        client_outer,
        server_outer,
    }
}

#[test]
fn an_external_search_uses_only_the_initial_path() {
    use sakuya_wire_v1::{
        connection_id::{NonEmptyCid, StatelessResetToken},
        transport_parameters::preferred_address::PreferredAddressFamilies,
    };

    let offer = PreferredAddress {
        addresses: PreferredAddressFamilies::Ipv4("192.0.2.1:4433".parse().unwrap()),
        connection_id: NonEmptyCid::new(cid(&[0xaa; 8])).unwrap(),
        stateless_reset_token: StatelessResetToken::new([0xbb; 16]),
    };
    common::take_log();
    let Connected {
        mut client,
        client_outer,
        ..
    } = connect_with_offer(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
        Some(offer),
    );
    // Neither the initial path nor the additional one starts a search.
    assert!(client_outer.poll(&mut client).is_pending());
    let (handle, mut driver) =
        assert_paths!(client, ClientChoices, Some(ADDITIONAL_PATH), Role::Client);
    assert!(
        !common::take_log()
            .iter()
            .any(|line| line.starts_with("preferred address "))
    );

    use sakuya_connection_migration::{MigrationStatus, migrate_to_preferred_address_with};

    let mut migration = core::pin::pin!(migrate_to_preferred_address_with(handle, |cx| {
        let chosen = cx.untried().next();
        common::log(format!(
            "preferred address {chosen:?}, failed {:?}",
            cx.failed
        ));
        chosen
    },));
    let outcome = ready(core::future::poll_fn(|cx| {
        use core::future::Future;
        assert!(core::pin::Pin::new(&mut driver).poll(cx).is_pending());
        migration.as_mut().poll(cx)
    }))
    .unwrap();
    // The active transport declines this address without an error. The
    // external selector is called again with that address excluded.
    assert!(matches!(outcome.status, MigrationStatus::NoSelection));
    assert_eq!(outcome.unavailable.len(), 1);
    assert!(outcome.unavailable[0].error.is_none());
    let choices: Vec<_> = common::take_log()
        .into_iter()
        .filter(|line| line.starts_with("preferred address "))
        .collect();
    assert_eq!(
        choices,
        [
            "preferred address Some(192.0.2.1:4433), failed []",
            "preferred address None, failed [192.0.2.1:4433]",
        ]
    );
}

#[test]
fn both_sides_can_negotiate_multipath_with_only_path_zero() {
    run_handshake(Some(PathId::ZERO), Some(PathId::ZERO), Some(PathId::ZERO));
}

#[test]
fn one_omitted_parameter_falls_back_to_single_path() {
    run_handshake(Some(ADDITIONAL_PATH), None, None);
}

#[test]
fn both_sides_prepare_path_one_after_confirmation() {
    run_handshake(
        Some(ADDITIONAL_PATH),
        Some(ADDITIONAL_PATH),
        Some(ADDITIONAL_PATH),
    );
}

#[test]
fn a_single_zero_limit_constrains_preparation_without_disabling_multipath() {
    run_handshake(
        Some(PathId::ZERO),
        Some(ADDITIONAL_PATH),
        Some(PathId::ZERO),
    );
    run_handshake(
        Some(ADDITIONAL_PATH),
        Some(PathId::ZERO),
        Some(PathId::ZERO),
    );
}

#[test]
fn an_omitted_client_parameter_disables_multipath_at_both_ends() {
    run_handshake(None, Some(ADDITIONAL_PATH), None);
}

#[test]
fn zero_length_local_id_suppresses_the_offer_before_the_first_flight() {
    use v1::{connection_ids::FirstLocalConnectionId, parameters::LocalTransportParameters};

    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let started = <Mine as ConnectionComposition>::connection(
        TestClock,
        list![
            args(
                ServerOnlyStart::new(common::TestNewTokenIssuer),
                AddressValidation::NotValidated,
                server_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                receiver,
                &routing,
                FirstLocalConnectionId::ZeroLength,
            ),
            multipath_args(Some(ADDITIONAL_PATH)),
        ],
        PathId::ZERO,
        TestLink(link()),
    );
    let mut server = Direct::new(started, server_configuration(&tls_clock()));
    let open = sakuya_connection::kind::Open::<ServerChoices, Parts>::at();
    server
        .operate(&open, |view| {
            let local = ViewField::<LocalTransportParameters<multipath::Part>>::into_field(view);
            assert_eq!(local.configured(), Some(&list![None]));
        })
        .unwrap()
        .unwrap();
}

fn initially_limited() -> MultipathConnectionArgs {
    use sakuya_wire_multipath::transport_parameter::InitialMaxPathId;

    MultipathConnectionArgs {
        budget: Some(
            PathBudget::new(
                NonZeroU64::new(2).unwrap(),
                Some(InitialMaxPathId::new(PathId::ZERO)),
            )
            .unwrap(),
        ),
        policy: OnePathAtATime,
    }
}

#[test]
fn a_sent_limit_prepares_the_next_path_at_both_ends() {
    request_next_path(
        connect(initially_limited(), multipath_args(Some(ADDITIONAL_PATH))),
        Some(ADDITIONAL_PATH),
    );
}

#[test]
fn a_peer_limit_hint_triggers_a_grant_and_preparation_at_both_ends() {
    request_next_path(
        connect(multipath_args(Some(ADDITIONAL_PATH)), initially_limited()),
        None,
    );
}

fn request_next_path(pair: Connected, proposed_local: Option<PathId>) {
    use multipath::driver_declarations::PathControlPending;
    use sakuya_connection::{
        kind::LinkPath,
        v1::{driver_declarations::WakeLinkPlanners, send_planning::DriverLinkPathPlannerOf},
    };
    type Root = Connection<ClientChoices, Parts>;
    type Path = LogicalPath<ClientChoices, Parts>;
    type Link = LinkPath<ClientChoices, Parts>;

    let Connected {
        mut client,
        mut server,
        client_routing,
        server_routing,
        client_link,
        server_link,
        client_outer,
        server_outer,
    } = pair;

    // Stand in for the client requesting another path ID. Neither side
    // has advertised a new limit at the time the request returns.
    let confirmed = client
        .lend::<Root, sakuya_connection::v1::driver_declarations::Cap<
            sakuya_connection::v1::confirmation::HandshakeConfirmation,
        >, _>(&KeyAddress::here(), |state| state)
        .unwrap()
        .unwrap();
    client
        .operate(
            &sakuya_connection::kind::Open::<ClientChoices, Parts>::at(),
            |view| {
                let table = ViewField::<PathTableOf<ClientChoices>>::into_field(view);
                assert!(table.request_path_id(confirmed));
                assert!(!table.request_path_id(confirmed));
                let paths = table.paths().expect("negotiated path table");
                assert_eq!(
                    paths
                        .pending_max_path_id()
                        .map(|frame| frame.maximum_path_id().get()),
                    proposed_local
                );
            },
        )
        .unwrap()
        .unwrap();
    let client_key = Path::at(ADDITIONAL_PATH);
    let server_key = LogicalPath::<ServerChoices, Parts>::at(ADDITIONAL_PATH);
    assert!(client.operate(&client_key, |_| ()).unwrap().is_none());
    assert!(server.operate(&server_key, |_| ()).unwrap().is_none());
    let link = Path::below(
        PathId::ZERO,
        KeyAddress::child::<Link, _>(client_link.clone()),
    );
    client
        .operate(&link, |view| {
            let planner =
                ViewField::<DriverLinkPathPlannerOf<ClientChoices, Parts>>::into_field(view);
            WakeLinkPlanners::<ClientChoices, Parts, PathControlPending, DatagramAcceptance>::wake(
                core::iter::once(planner),
            );
        })
        .unwrap()
        .unwrap();

    let start = common::now();
    for tick in 0..1000 {
        advance_to(start + ms(tick));
        native_link::poll_and_deliver(&client_outer, &mut client, &server_routing, &server_link);
        native_link::poll_and_deliver(&server_outer, &mut server, &client_routing, &client_link);
        assert!(confirmed!(client, ClientChoices, Role::Client));
        assert!(confirmed!(server, ServerChoices, Role::Server));
        if server.operate(&server_key, |_| ()).unwrap().is_some()
            && client.operate(&client_key, |_| ()).unwrap().is_some()
        {
            client
                .operate(
                    &sakuya_connection::kind::Open::<ClientChoices, Parts>::at(),
                    |view| {
                        let table = ViewField::<PathTableOf<ClientChoices>>::into_field(view);
                        let paths = table.paths().expect("negotiated path table");
                        assert!(paths.pending_max_path_id().is_none());
                    },
                )
                .unwrap()
                .unwrap();
            let _ = assert_paths!(client, ClientChoices, Some(ADDITIONAL_PATH), Role::Client);
            let _ = assert_paths!(server, ServerChoices, Some(ADDITIONAL_PATH), Role::Server);
            return;
        }
    }
    panic!(
        "both peers did not prepare the new path within one second: {:?}",
        common::events::recorded(Role::Server)
    );
}
