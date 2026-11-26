//! Exercise the ACK deadline through the version 1 driver and its timer table.

use std::{
    cell::{Cell, RefCell},
    time::Duration,
};

use frunk_core::{HList, hlist, hlist::HNil, hlist_pat};
use kasen_handshake::message::MessageLimits;
use nitori_driver::{driver::Driver, need::Requests, request::NodeRequest, structure::KeyAddress};
use sakuya_connection::{
    clock::ConnectionChoices,
    kind::{Connection, ConnectionPriority, ConnectionRequest, LogicalPath},
    part::DriverPartsOf,
    share::SoleLogicalPath,
    v1::{
        self, MakerChoices,
        advancing::HandshakeStart,
        amplification::AddressValidation,
        common_choices::{CommonHostChoices, V1Choices},
        first_flight::FirstFlight,
        new_token::ServerOnlyStart,
        state_choices::{StateHostChoices, StateMakerChoices},
    },
};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::ack_obligation::{AckDue, AckObligation, Rfc9000AckObligation};
use sakuya_wire_v1::packet_number::PacketNumber;

use super::{
    CLIENT_DCID, Outer, Routing, SERVER_CID, ServerChoices, TestClock, TestLink, TestReceiver,
    advance_to, args, cid, common, first_local, ms, server_capacities, server_engine, tls_clock,
};

thread_local! {
    static NEXT_APPLICATION_DEADLINE: Cell<Option<Duration>> = const { Cell::new(None) };
    static EXPIRIES: RefCell<Vec<(Duration, AckDue<Duration>)>> = const { RefCell::new(Vec::new()) };
}

struct RecordingAck(Rfc9000AckObligation<Duration>);

impl AckObligation<Duration> for RecordingAck {
    fn new(max_delay: Option<Duration>) -> Self {
        let Some(delay) = max_delay.and_then(|_| NEXT_APPLICATION_DEADLINE.take()) else {
            return Self(Rfc9000AckObligation::new(max_delay));
        };
        // Seed an application packet at time zero until the receive call can
        // record packets on this driver, with a known absolute deadline.
        let mut obligation = Rfc9000AckObligation::new(Some(delay));
        obligation.record(PacketNumber::ZERO, Duration::ZERO, true, false, None);
        Self(obligation)
    }

    fn record(
        &mut self,
        number: PacketNumber,
        at: Duration,
        ack_eliciting: bool,
        ecn_ce: bool,
        run_below: Option<PacketNumber>,
    ) {
        self.0.record(number, at, ack_eliciting, ecn_ce, run_below);
    }

    fn due(&self) -> AckDue<Duration> {
        self.0.due()
    }

    fn wants_piggyback(&self) -> bool {
        self.0.wants_piggyback()
    }

    fn ack_written(&mut self, largest: PacketNumber) -> AckDue<Duration> {
        self.0.ack_written(largest)
    }

    fn ack_lost(&mut self, before: AckDue<Duration>) {
        self.0.ack_lost(before);
    }

    fn on_deadline(&mut self, now: Duration) {
        assert!(self.due().deadline().is_some_and(|at| at <= now));
        self.0.on_deadline(now);
        EXPIRIES.with_borrow_mut(|expiries| expiries.push((now, self.due())));
    }
}

struct AckChoices;

impl ConnectionChoices for AckChoices {
    type Clock = TestClock;
    type Link = TestLink;
}

impl V1Choices for AckChoices {
    type Side = <ServerChoices as V1Choices>::Side;
    type Host = Self;
}

impl StateMakerChoices for AckChoices {
    type Crypto = RingBackend;
    type ResetTokenRegistry = common::TestResetTokenRegistry;
    type ConnectionIdIssuer = common::TestConnectionIdIssuer;
}

impl MakerChoices for AckChoices {
    type Receiver = TestReceiver;
}

impl CommonHostChoices<AckChoices> for AckChoices {
    type ApplicationError = common::AppClose;
    type ImmediateClosePolicy = common::TestImmediateClosePolicy;
}

impl StateHostChoices<AckChoices> for AckChoices {
    type AckObligation = RecordingAck;
    type DestinationConnectionIds = common::TestDestinationConnectionIds;
    type LocalConnectionIds = common::TestLocalConnectionIds;
    type MigrationPolicy = common::TestMigrationPolicy;
}

type ProtocolParts = HList![v1::Part];
type Root = Connection<AckChoices, ProtocolParts>;
type Path = LogicalPath<AckChoices, ProtocolParts>;
type DriverParts = DriverPartsOf<AckChoices, ProtocolParts, DriverChoices>;

struct DriverChoices;
nitori_driver::composition!(impl for DriverChoices: Root, DriverParts, TestClock, ConnectionPriority);

fn request_path(
    driver: &mut Driver<DriverChoices>,
    request: <Root as nitori_driver::structure::NodeKind>::Request,
) {
    driver
        .operate::<Root, HList![Requests<NodeRequest<Root, Root>>], _, _, _>(
            &KeyAddress::here(),
            |hlist_pat![requests]| requests.push(NodeRequest::new(KeyAddress::here(), request)),
        )
        .unwrap()
        .unwrap();
}

#[test]
fn a_delayed_ack_expires_at_its_deadline_but_not_after_its_path_ends() {
    common::reset_links();
    advance_to(ms(0));
    EXPIRIES.with_borrow_mut(Vec::clear);
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<AckChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        hlist![start],
        hlist![args, ()],
        ConnectionPriority::Normal,
    );
    let outer = Outer::new();

    let first_deadline = ms(40);
    NEXT_APPLICATION_DEADLINE.set(Some(first_deadline));
    request_path(
        &mut driver,
        ConnectionRequest::AddLogicalPath(SoleLogicalPath),
    );
    assert_eq!(NEXT_APPLICATION_DEADLINE.get(), None);
    assert!(outer.poll(&mut driver).is_pending());

    advance_to(first_deadline - ms(1));
    assert!(outer.poll(&mut driver).is_pending());
    EXPIRIES.with_borrow(|expiries| assert!(expiries.is_empty()));

    advance_to(first_deadline);
    assert!(outer.poll(&mut driver).is_pending());
    EXPIRIES
        .with_borrow(|expiries| assert_eq!(expiries.as_slice(), &[(first_deadline, AckDue::Now)]));

    request_path(
        &mut driver,
        ConnectionRequest::EndLogicalPath(SoleLogicalPath),
    );
    let second_deadline = ms(80);
    NEXT_APPLICATION_DEADLINE.set(Some(second_deadline));
    request_path(
        &mut driver,
        ConnectionRequest::AddLogicalPath(SoleLogicalPath),
    );
    assert_eq!(NEXT_APPLICATION_DEADLINE.get(), None);
    assert!(outer.poll(&mut driver).is_pending());

    advance_to(second_deadline - ms(1));
    assert!(outer.poll(&mut driver).is_pending());
    request_path(
        &mut driver,
        ConnectionRequest::EndLogicalPath(SoleLogicalPath),
    );
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    assert_eq!(
        driver.operate::<Path, HNil, _, _, _>(&path, |_| ()),
        Ok(None)
    );

    advance_to(second_deadline);
    assert!(outer.poll(&mut driver).is_pending());
    EXPIRIES
        .with_borrow(|expiries| assert_eq!(expiries.as_slice(), &[(first_deadline, AckDue::Now)]));
}
