//! Preferred-address migration through the v1 driver's logical-path call.

#![recursion_limit = "1024"]
#![feature(impl_trait_in_assoc_type, yield_expr)]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the test uses an in-memory routing domain on one thread"
)]

mod common;
#[path = "native_preferred_address/composition.rs"]
mod composition;
#[macro_use]
#[allow(
    unused_macros,
    reason = "only the driver construction fixtures are needed"
)]
#[path = "common/handshake.rs"]
mod fixtures;

use std::{
    cell::RefCell,
    collections::VecDeque,
    future::Future,
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, events, ms};
use composition::{LinkView, PathView, RootView};
use fixtures::*;
use kasen_handshake::message::MessageLimits;
use nitori_driver::{driver::Driver, request::NodeRequest, structure::KeyAddress};
use nitori_hetero::{
    List, list,
    position::{In, Next},
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_id::DestinationConnectionIdStrategy,
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, Established, LinkEntry, LinkPath,
        LinkPathStart, LogicalPath, Recovery,
    },
    part::DriverPart,
    role::LinkPathRole,
    share::SoleLogicalPath,
    v1::{
        self, Side,
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
        close::LocalCloseCause,
        close_request::CloseRequestCell,
        connection_ids::{FirstLocalConnectionId, ResetTokenRegistrarOf},
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        link::LinkFacts,
        link_connector::LinkConnector,
        retry::ContinueOnRetry,
    },
};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    connection_id::{NonEmptyCid, StatelessResetToken},
    role::Role,
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
        preferred_address::{PreferredAddress, PreferredAddressFamilies},
        stateless_reset_token::StatelessResetToken as ResetTokenParameter,
    },
};

handshake_args!();

const PREFERRED_ID: &[u8; 8] = b"prefer01";
const PREFERRED_TOKEN: [u8; 16] = [0x2b; 16];

choices!(
    pub MigrationClient,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, TestConnector>,
    events::RecordingEvents
);

type Parts = sakuya_wire::parts::List![v1::Part];
type Root = Connection<MigrationClient, Parts>;
type Path = LogicalPath<MigrationClient, Parts>;
type LinkNode = LinkPath<MigrationClient, Parts>;
type Entry = LinkEntry<MigrationClient, Parts>;
type EstablishedNode = Established<MigrationClient, Parts>;
type RecoveryNode = Recovery<MigrationClient, Parts>;
type V1Part = DriverPart<v1::Part, MigrationClient, Parts>;
type DriverParts = List![V1Part, nitori_driver_timer::Part<MigrationChoices>];
type DisableActiveMigration = Next<Next<In<2>>>;

struct MigrationChoices;

#[derive(Default)]
struct ConnectControl {
    attempts: Vec<(TestLinkId, SocketAddr)>,
    results: VecDeque<Result<TestLink, &'static str>>,
    waker: Option<Waker>,
    polls: usize,
    drops: usize,
}

#[derive(Clone, Default)]
pub struct TestConnector(Rc<RefCell<ConnectControl>>);

pub struct ConnectAttempt(Rc<RefCell<ConnectControl>>);

impl LinkConnector<TestLink> for TestConnector {
    type Error = &'static str;
    type Connect = ConnectAttempt;

    fn connect_beside(&self, beside: &TestLink, address: SocketAddr) -> Self::Connect {
        self.0
            .borrow_mut()
            .attempts
            .push((beside.0.clone(), address));
        ConnectAttempt(self.0.clone())
    }
}

impl Future for ConnectAttempt {
    type Output = Result<TestLink, &'static str>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut control = self.0.borrow_mut();
        control.polls += 1;
        match control.results.pop_front() {
            Some(result) => Poll::Ready(result),
            None => {
                control.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl Drop for ConnectAttempt {
    fn drop(&mut self) {
        let mut control = self.0.borrow_mut();
        control.drops += 1;
        control.waker = None;
    }
}

fn client(
    connector: &TestConnector,
    addresses: PreferredAddressFamilies,
    handshake_token: Option<StatelessResetToken>,
) -> (Driver<MigrationChoices>, TestLinkId) {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let original = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
    let (start, args) = args::<MigrationClient, Parts>(
        HandshakeStart::new(client_engine(&tls_clock(), 1), MessageLimits::default()),
        ClientOnlyStart::new(
            Bytes::new(),
            common::TestTokenSink,
            ContinueOnRetry,
            connector.clone(),
        ),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let mut driver = Driver::<MigrationChoices>::new(
        TestClock,
        list![start],
        list![args, ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    driver
        .operate(&root, |RootView { requests, .. }| {
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLogicalPath(SoleLogicalPath),
            ));
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path: SoleLogicalPath,
                    link: original.clone(),
                    start: LinkPathStart {
                        link: Some(TestLink(original.clone())),
                        role: LinkPathRole::Active,
                        peer_switched_local_id: false,
                    },
                },
            ));
        })
        .unwrap()
        .unwrap();
    driver
        .operate_named()
        .learn_peer_parameters(&root, |mut phases| {
            let mut params = TransportParameters::<Vec<u8>>::new();
            params.set(PreferredAddress {
                addresses,
                connection_id: NonEmptyCid::new(cid(PREFERRED_ID)).unwrap(),
                stateless_reset_token: StatelessResetToken::new(PREFERRED_TOKEN),
            });
            if let Some(token) = handshake_token {
                params.set(ResetTokenParameter::new(token));
            }
            phases
                .record(|fields| assert!(fields.parameters.receive(params.known).is_some()))
                .unwrap();
            phases
                .notify(|mut firing| firing.fire(()))
                .flatten()
                .unwrap();
        })
        .unwrap()
        .unwrap();
    (driver, original)
}

fn confirm(driver: &mut Driver<MigrationChoices>) {
    driver
        .operate_named()
        .confirm_handshake(&KeyAddress::here(), |mut phases| {
            phases
                .mark(|confirmation| assert!(confirmation.confirm().is_some()))
                .unwrap();
            phases
                .notify(|mut firing| firing.fire(()))
                .flatten()
                .unwrap();
        })
        .unwrap()
        .unwrap();
}

fn close(driver: &mut Driver<MigrationChoices>) {
    driver
        .operate_named()
        .begin_closing(&KeyAddress::here(), |mut phases| {
            let reason =
                CloseReason::Local(Arc::new(LocalCloseCause::Application(common::AppClose(7))));
            phases
                .record(|record| assert!(record.record(reason).is_some()))
                .unwrap();
            phases
                .notify(|mut firing| firing.fire(()))
                .flatten()
                .unwrap();
        })
        .unwrap()
        .unwrap();
}

fn link_path(
    driver: &mut Driver<MigrationChoices>,
    id: &TestLinkId,
) -> Option<(LinkPathRole<Duration>, bool, bool)> {
    let path = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(id.clone()),
    );
    driver
        .operate(
            &path,
            |LinkView {
                 role,
                 path_validation: validation,
                 migration,
                 ..
             }| { (*role, validation.is_due(), migration.awaits_validation()) },
        )
        .unwrap()
}

fn preferred_id_is_offered(driver: &mut Driver<MigrationChoices>, link: &TestLinkId) -> bool {
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    driver
        .operate(
            &path,
            |PathView {
                 connection_ids: ids,
                 ..
             }| {
                DestinationConnectionIdStrategy::<
                    TestLinkId,
                    Duration,
                    ResetTokenRegistrarOf<MigrationClient>,
                >::offer(ids.destination(), link)
                .any(|offered| offered.sequence == 1 && offered.id == cid(PREFERRED_ID))
            },
        )
        .unwrap()
        .unwrap()
}

#[test]
fn confirmation_starts_connect_and_failure_retries_before_starting_a_candidate() {
    let connector = TestConnector::default();
    let v4 = "192.0.2.1:4433".parse().unwrap();
    let v6 = "[2001:db8::1]:4433".parse().unwrap();
    let candidate = link();
    connector
        .0
        .borrow_mut()
        .results
        .push_back(Err("binding unavailable"));
    let (mut driver, original) = client(&connector, PreferredAddressFamilies::Both(v4, v6), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    assert!(connector.0.borrow().attempts.is_empty());
    assert!(preferred_id_is_offered(&mut driver, &original));
    let wakes = outer.wakes();
    confirm(&mut driver);
    assert!(outer.wakes() > wakes);
    assert!(outer.poll(&mut driver).is_pending());

    assert_eq!(
        connector.0.borrow().attempts,
        [(original.clone(), v4.into()), (original.clone(), v6.into())]
    );
    assert!(link_path(&mut driver, &candidate).is_none());
    let failures: Vec<_> = events::recorded(Role::Client)
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                events::Recorded::PreferredAddressConnectFailed { .. }
            )
        })
        .collect();
    assert_eq!(
        failures,
        [events::Recorded::PreferredAddressConnectFailed {
            address: v4.into(),
            reason: "binding unavailable".into(),
        }]
    );

    let waker = {
        let mut control = connector.0.borrow_mut();
        control.results.push_back(Ok(TestLink(candidate.clone())));
        control.waker.take().expect("the second connect is pending")
    };
    waker.wake();
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        link_path(&mut driver, &candidate),
        Some((LinkPathRole::Candidate, true, true))
    );
    assert_eq!(
        link_path(&mut driver, &original),
        Some((LinkPathRole::Active, false, false))
    );
}

#[test]
fn a_preferred_address_id_with_the_handshake_reset_token_is_ignored() {
    let connector = TestConnector::default();
    let v4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(
        &connector,
        PreferredAddressFamilies::Ipv4(v4),
        Some(StatelessResetToken::new(PREFERRED_TOKEN)),
    );

    assert!(!preferred_id_is_offered(&mut driver, &original));
}

#[test]
fn close_cancels_the_wait_for_handshake_confirmation() {
    let connector = TestConnector::default();
    let v4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, _) = client(&connector, PreferredAddressFamilies::Ipv4(v4), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    let wakes = outer.wakes();
    close(&mut driver);
    assert!(outer.wakes() > wakes);
    assert!(outer.poll(&mut driver).is_pending());
    confirm(&mut driver);
    assert!(outer.poll(&mut driver).is_pending());
    assert!(connector.0.borrow().attempts.is_empty());
}

#[test]
fn close_drops_a_pending_connect_without_polling_it_again() {
    let connector = TestConnector::default();
    let v4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(&connector, PreferredAddressFamilies::Ipv4(v4), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    confirm(&mut driver);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        connector.0.borrow().attempts,
        [(original.clone(), v4.into())]
    );
    let polls = connector.0.borrow().polls;
    assert!(polls > 0);
    assert_eq!(connector.0.borrow().drops, 0);

    let candidate = link();
    connector
        .0
        .borrow_mut()
        .results
        .push_back(Ok(TestLink(candidate.clone())));
    let wakes = outer.wakes();
    close(&mut driver);
    assert!(outer.wakes() > wakes);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(connector.0.borrow().polls, polls);
    assert_eq!(connector.0.borrow().drops, 1);
    assert!(link_path(&mut driver, &candidate).is_none());
}
