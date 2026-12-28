//! A registered attempt that nobody reads decides on each datagram as it is
//! delivered.

use super::*;
use crate::passthrough::PassthroughReceiver;
use sakuya_wire_v1::header::LongPacketType;
use smallvec::smallvec;

const SCID: [u8; 8] = [0xc1; 8];
const OTHER_SCID: [u8; 8] = [0xc2; 8];

/// A long header packet for the attempts of these tests, which are under
/// the destination connection ID of [`initial`].
fn packet(packet_type: LongPacketType, scid: [u8; 8], length: u16) -> Vec<u8> {
    packet_to(&[0x83; 8], packet_type, scid, length)
}

fn packet_to(dcid: &[u8], packet_type: LongPacketType, scid: [u8; 8], length: u16) -> Vec<u8> {
    let dcid = ConnectionId::new(dcid).unwrap();
    let scid = ConnectionId::new(&scid).unwrap();
    let field = VarIntField::shortest(VarInt::from(length));
    let number = PacketNumberLength::One;
    let header = match packet_type {
        LongPacketType::Initial => {
            LongPacketHeader::initial(dcid, scid, VarIntWidth::One, Bytes::new(), number, field)
                .unwrap()
        }
        LongPacketType::ZeroRtt => LongPacketHeader::zero_rtt(dcid, scid, number, field),
        LongPacketType::Handshake => LongPacketHeader::handshake(dcid, scid, number, field),
        LongPacketType::Retry => unreachable!("a client sends no Retry"),
    };
    let mut bytes = Vec::new();
    write_long_packet_header(&mut bytes, header);
    bytes.resize(bytes.len() + usize::from(length), 0);
    bytes
}

/// Registers the attempt of a first Initial from [`SCID`].
fn registered(routing: &Routing, queue: &mut Queue) -> Born<RoutingChoices> {
    registered_with(routing, queue, &packet(LongPacketType::Initial, SCID, 1200))
}

fn registered_with(routing: &Routing, queue: &mut Queue, first: &[u8]) -> Born<RoutingChoices> {
    routing.route(first);
    let work = routing.current(queue).take().into_work();
    let Publication::Published(born) = routing.domain.publish(work) else {
        panic!("the first datagram makes a receiver");
    };
    assert_eq!(routing.used(), 0);
    born
}

#[track_caller]
fn assert_nothing_for_the_host(routing: &Routing, queue: &mut Queue) {
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        pin!(queue.next()).poll(&mut cx).is_pending(),
        "the host was given a datagram"
    );
    assert_eq!(routing.used(), 0);
}

#[test]
fn a_datagram_of_the_attempt_is_claimed_as_it_is_delivered() {
    let (routing, mut queue) = Routing::new();
    let mut born = registered(&routing, &mut queue);
    let datagrams = [
        packet(LongPacketType::Initial, SCID, 1300),
        packet(LongPacketType::ZeroRtt, SCID, 100),
    ];
    for bytes in &datagrams {
        routing.route(bytes);
        // No reading in between: the copy for the host is released already.
        assert_nothing_for_the_host(&routing, &mut queue);
    }
    for bytes in &datagrams {
        let mut delivered = born.receiver.lock().box_front().expect("queued");
        assert_eq!(delivered.delivery().claim(), bytes.as_slice());
    }
    assert!(born.receiver.lock().is_empty());
}

#[test]
fn a_datagram_of_another_attempt_goes_to_the_host_at_once() {
    let (routing, mut queue) = Routing::new();
    let mut born = registered(&routing, &mut queue);
    // The same domain with another binding, so another link.
    let other = Routing::attach(
        Arc::clone(&routing.domain),
        MemoryBinding::new(),
        BindingDeclarations::default(),
    );
    for (from, scid) in [(&routing, OTHER_SCID), (&other, SCID), (&other, OTHER_SCID)] {
        for packet_type in [LongPacketType::Initial, LongPacketType::ZeroRtt] {
            let bytes = packet(packet_type, scid, 1200);
            from.route(&bytes);
            assert!(born.receiver.lock().is_empty());
            let current = from.current(&mut queue);
            assert_eq!(current.datagram().payload().as_ref(), bytes.as_slice());
            current.discard();
            assert_nothing_for_the_host(&routing, &mut queue);
        }
    }
    // One that can start no attempt goes nowhere.
    routing.route(&packet(LongPacketType::Handshake, SCID, 100));
    assert!(born.receiver.lock().is_empty());
    assert_nothing_for_the_host(&routing, &mut queue);
}

#[test]
fn a_datagram_without_room_makes_no_second_attempt() {
    // The receive area is full with its first block, or the quota of the
    // incoming attempts fills with individual records before the area does.
    for (receive_capacity, area_is_full) in [(20 << 10, true), (1 << 20, false)] {
        let (routing, mut queue) = Routing::configured(
            MemoryBinding::new(),
            BindingDeclarations::default(),
            receive_capacity,
        );
        let accounts = Arc::clone(routing.domain.births.accounts());
        let born = registered(&routing, &mut queue);
        let bytes = packet(LongPacketType::Initial, SCID, 1200);
        for _ in 0..100 {
            routing.route(&bytes);
            assert_nothing_for_the_host(&routing, &mut queue);
        }
        let dropped = (accounts.receive_area_full(), accounts.incoming().refused());
        assert_eq!(
            (dropped.0 > 0, dropped.1 > 0),
            (area_is_full, !area_is_full)
        );
        drop(born);
        assert_nothing_for_the_host(&routing, &mut queue);
        assert_eq!(accounts.incoming().used(), 0);
    }
}

#[test]
fn dropping_the_attempt_drops_what_it_was_delivered() {
    let (routing, mut queue) = Routing::new();
    let born = registered(&routing, &mut queue);
    for packet_type in [LongPacketType::Initial, LongPacketType::ZeroRtt] {
        routing.route(&packet(packet_type, SCID, 1200));
    }
    drop(born);
    assert_nothing_for_the_host(&routing, &mut queue);
    assert_eq!(routing.domain.router.index().registration_count(), 0);
    // The client sends again, and that makes the next attempt.
    drop(registered(&routing, &mut queue));
}

#[test]
fn once_started_the_receiver_judges_what_it_reads() {
    let (routing, mut queue) = Routing::new();
    let mut born = registered(&routing, &mut queue);
    let other = Routing::attach(
        Arc::clone(&routing.domain),
        MemoryBinding::new(),
        BindingDeclarations::default(),
    );
    let before = packet(LongPacketType::Initial, SCID, 1200);
    routing.route(&before);
    // The deliverer looks once at who judges each datagram, so the one before
    // and the ones after the switch stand for every way they can interleave.
    let _registration = born.receiver.leave_incoming(ReaderKind::Connection);
    assert_eq!(routing.domain.births.accounts().incoming().used(), 0);

    // Another source is still left out as it is delivered.
    let foreign = packet(LongPacketType::Initial, OTHER_SCID, 1200);
    routing.route(&foreign);
    let current = routing.current(&mut queue);
    assert_eq!(current.datagram().payload().as_ref(), foreign.as_slice());
    current.discard();

    // The client's packets wait for the reader, whatever link they are on.
    let moved = packet(LongPacketType::Initial, SCID, 1300);
    let early = packet(LongPacketType::ZeroRtt, SCID, 100);
    other.route(&moved);
    assert_eq!(routing.used(), moved.len());
    other.route(&early);
    let expected = [before.clone(), moved.clone(), early];
    let mut deliveries = Vec::new();
    while let Some(delivery) = born.receiver.lock().box_front() {
        deliveries.push(delivery);
    }
    assert!(
        deliveries
            .iter()
            .map(|delivery| delivery.bytes())
            .eq(expected.iter())
    );

    // The one claimed as it was delivered makes no attempt however the reader
    // decides, nor does one the reader claims. One it does not want goes to
    // the host.
    let [before, declined, mut claimed] = <[_; 3]>::try_from(deliveries).ok().unwrap();
    claimed.delivery().claim();
    drop((before, claimed));
    assert!(
        pin!(queue.next())
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(declined);
    let current = other.current(&mut queue);
    assert_eq!(current.datagram().payload().as_ref(), moved.as_slice());
    current.discard();
    assert_nothing_for_the_host(&routing, &mut queue);
}

#[test]
fn once_started_a_datagram_without_room_makes_no_second_attempt() {
    let (routing, mut queue) = Routing::configured(
        MemoryBinding::new(),
        BindingDeclarations::default(),
        20 << 10,
    );
    let mut born = registered(&routing, &mut queue);
    let _registration = born.receiver.leave_incoming(ReaderKind::Connection);
    // Read by nobody, so that the receive area fills up.
    let bytes = packet(LongPacketType::Initial, SCID, 1200);
    for _ in 0..100 {
        routing.route(&bytes);
    }
    let dropped = routing.domain.births.accounts().receive_area_full();
    assert!((1..100).contains(&dropped), "{dropped} dropped");
    assert!(
        pin!(queue.next())
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending(),
        "a datagram without room was given to the host"
    );
    // Only those that wait for the reader keep a copy for the host.
    let waiting = born.receiver.lock().len();
    assert!(routing.used() <= waiting * bytes.len());
}

#[test]
fn the_registration_leaves_the_receiver_when_the_attempt_starts() {
    let (routing, mut queue) = Routing::new();
    let index = || routing.domain.router.index().registration_count();
    let mut born = registered(&routing, &mut queue);
    let registration = born.receiver.leave_incoming(ReaderKind::Connection);
    assert!(registration.is_some());
    assert!(
        born.receiver
            .leave_incoming(ReaderKind::Connection)
            .is_none()
    );

    // The entry was in place all along, and still leads to the receiver.
    assert_eq!(index(), 1);
    let bytes = packet(LongPacketType::Initial, SCID, 1200);
    routing.route(&bytes);
    let mut delivered = born.receiver.lock().box_front().expect("queued");
    assert_eq!(delivered.delivery().claim(), bytes.as_slice());
    drop(delivered);
    assert_nothing_for_the_host(&routing, &mut queue);

    // It is not the receiver's any more.
    drop(born);
    assert_eq!(index(), 1);
    drop(registration);
    assert_eq!(index(), 0);
}

// An Initial that returns a Retry token may have an empty destination
// connection ID, which the client was given. Every other packet without one
// that arrives on the same local end is found by the same entry.
#[test]
fn a_handed_off_attempt_takes_only_the_clients_datagrams_whatever_its_destination() {
    for dcid in [&[0x83; 8][..], &[]] {
        let (routing, mut queue) = Routing::new();
        let other = Routing::attach(
            Arc::clone(&routing.domain),
            MemoryBinding::new(),
            BindingDeclarations::default(),
        );
        let first = packet_to(dcid, LongPacketType::Initial, SCID, 1200);
        let mut born = registered_with(&routing, &mut queue, &first);
        let registration = born.receiver.leave_incoming(ReaderKind::Forwarder);
        let mut handed_off = PassthroughReceiver::new(
            Arc::clone(&routing.domain),
            born.receiver,
            registration,
            routing.link.id().clone(),
            ConnectionId::new(&SCID).unwrap(),
            smallvec![VERSION],
        );

        // The same source connection ID from another address is another
        // client's: the receiver has no connection to tell a migration by.
        let foreign = packet_to(dcid, LongPacketType::Initial, SCID, 1300);
        other.route(&foreign);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            pin!(handed_off.recv()).poll(&mut cx).is_pending(),
            "took a datagram of another client, to {dcid:?}"
        );
        let current = other.current(&mut queue);
        assert_eq!(current.datagram().payload().as_ref(), foreign.as_slice());
        current.discard();

        let own = packet_to(dcid, LongPacketType::ZeroRtt, SCID, 100);
        routing.route(&own);
        let Poll::Ready(datagram) = pin!(handed_off.recv()).poll(&mut cx) else {
            panic!("the client's datagram is there");
        };
        assert_eq!(datagram.payload().as_ref(), own.as_slice());
        assert_nothing_for_the_host(&routing, &mut queue);
    }
}

// The receiver of a hand-off takes nothing but the client's own packets, so
// what others send to the same connection ID is not to take its room either.
#[test]
fn others_cannot_fill_the_receiver_of_a_handed_off_attempt() {
    for dcid in [&[0x83; 8][..], &[]] {
        let (routing, mut queue) = Routing::configured(
            MemoryBinding::new(),
            BindingDeclarations::default(),
            20 << 10,
        );
        let other = Routing::attach(
            Arc::clone(&routing.domain),
            MemoryBinding::new(),
            BindingDeclarations::default(),
        );
        let first = packet_to(dcid, LongPacketType::Initial, SCID, 1200);
        let mut born = registered_with(&routing, &mut queue, &first);
        let registration = born.receiver.leave_incoming(ReaderKind::Forwarder);
        let mut handed_off = PassthroughReceiver::new(
            Arc::clone(&routing.domain),
            born.receiver,
            registration,
            routing.link.id().clone(),
            ConnectionId::new(&SCID).unwrap(),
            smallvec![VERSION],
        );

        let foreign = packet_to(dcid, LongPacketType::Initial, SCID, 1200);
        let mut cx = Context::from_waker(Waker::noop());
        // Nobody reads the receiver meanwhile.
        for _ in 0..100 {
            other.route(&foreign);
            while let Poll::Ready(Some(current)) = pin!(queue.next()).poll(&mut cx) {
                current.discard();
            }
        }
        assert_eq!(
            routing.domain.births.accounts().receive_area_full(),
            0,
            "others filled the receiver, to {dcid:?}"
        );

        let own = packet_to(dcid, LongPacketType::Initial, SCID, 1300);
        routing.route(&own);
        // Before anyone reads it, its copy for the host is released already.
        assert_nothing_for_the_host(&routing, &mut queue);
        let Poll::Ready(datagram) = pin!(handed_off.recv()).poll(&mut cx) else {
            panic!("the client's datagram had no room, to {dcid:?}");
        };
        assert_eq!(datagram.payload().as_ref(), own.as_slice());
    }
}

// The entry can lead to an attempt that is gone for a moment: the receiver
// closes before the entry is revoked, and a lookup under way may have found
// the entry before that.
#[test]
fn a_datagram_delivered_after_the_attempt_was_dropped_starts_the_next() {
    let (routing, mut queue) = Routing::new();
    let mut born = registered(&routing, &mut queue);
    let entry = born.receiver.test_take_initial();
    drop(born);

    let again = packet(LongPacketType::Initial, SCID, 1200);
    routing.route(&again);
    let current = routing.current(&mut queue);
    assert_eq!(current.datagram().payload().as_ref(), again.as_slice());
    current.discard();
    drop(entry);
    assert_nothing_for_the_host(&routing, &mut queue);
}

#[test]
fn admission_and_late_initial_share_the_first_flight_budget_and_binding() {
    for clear in [false, true] {
        check_late_initial(clear);
    }
}

fn check_late_initial(clear: bool) {
    use crate::{
        address_token::{
            AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens, ExactTokenAddressPolicy,
        },
        incoming::taken_datagram_overhead,
        retry::LoadStatelessRetryPolicy,
        unmatched::admission::{Admission, AdmissionError, InitialDisposition, ServerLoad},
    };
    let deployment = vec![sakuya_wire_v2::VERSION, VERSION, sakuya_wire_v2::VERSION];
    let (routing, mut queue) = Routing::configured(
        MemoryBinding::new(),
        BindingDeclarations {
            accepts_clear_quic_bit: clear,
            fully_deployed_versions: Some(deployment.clone()),
            ..Default::default()
        },
        64 << 10,
    );
    let tokens = AeadAddressTokens::new(
        AwsLcBackend,
        AddressTokenKey::from_bytes(&[3; AddressTokenKey::LEN]),
        AddressTokenLifetimes::default(),
        ExactTokenAddressPolicy,
    )
    .unwrap();
    let admission = Admission::<RoutingChoices, _>::new(tokens, NonZeroUsize::MIN);
    let check = |input| {
        let InitialDisposition::Continue(checked) = admission
            .check(
                input,
                &LoadStatelessRetryPolicy::default(),
                ServerLoad {
                    waiting: 0,
                    capacity: NonZeroUsize::MIN,
                },
            )
            .unwrap()
        else {
            panic!("0-RTT must pass admission")
        };
        checked
    };
    assert_eq!(
        sakuya_link::Link::allows_any_first_byte(&routing.link),
        clear
    );
    let mut early = packet(LongPacketType::ZeroRtt, SCID, 100);
    if clear {
        early[0] &= !0x40;
    }
    let overhead = taken_datagram_overhead::<RoutingChoices>();
    let charge = early.len() + overhead;
    let quota = routing.domain.births.accounts().incoming();
    let reserved = quota.charge(quota.capacity() - charge).unwrap();
    let last = quota.charge(1).unwrap();
    routing.route(&early);
    let before = quota.used();
    let Err(AdmissionError::ReceiveBudget { input }) =
        check(routing.current(&mut queue).take()).register()
    else {
        panic!("one byte short")
    };
    assert_eq!(quota.used(), before);
    assert_eq!(quota.refused(), 1);
    assert_eq!(routing.used(), early.len());
    drop(last);
    let registered = check(input).register().unwrap().unwrap();
    assert_eq!(quota.used(), quota.capacity());
    drop(reserved);
    assert_eq!(quota.used(), charge);
    for _ in 0..17 {
        routing.route(&early);
    }
    assert!(quota.used() > charge);
    let mut cx = Context::from_waker(Waker::noop());
    let mut arrived = pin!(registered.initial_arrived());
    assert!(arrived.as_mut().poll(&mut cx).is_pending());
    assert_eq!(quota.used(), 16 * charge);
    let mut initial = initial(1200);
    if clear {
        initial[0] &= !0x40;
    }
    routing.route(&initial);
    let Poll::Ready(Ok(ready)) = arrived.as_mut().poll(&mut cx) else {
        panic!("the Initial completes the wait")
    };
    assert_eq!(ready.fully_deployed_versions(), deployment);
    assert_eq!(quota.used(), 16 * charge + initial.len() + overhead);
    assert_eq!(quota.refused(), 1);
    drop(ready);
    assert_eq!(quota.used(), 0);
}

#[test]
fn a_clear_retransmission_obeys_the_owner_after_preread() {
    for dcid in [&[0x83; 8][..], &[]] {
        let (routing, mut queue) = Routing::configured(
            MemoryBinding::new(),
            BindingDeclarations {
                accepts_clear_quic_bit: true,
                ..Default::default()
            },
            64 << 10,
        );
        let mut first = packet_to(dcid, LongPacketType::Initial, SCID, 1200);
        first[0] &= !0x40;
        let mut born = registered_with(&routing, &mut queue, &first);
        assert_eq!(born.datagram.payload().as_ref(), first);
        routing.route(&first);
        let mut delivered = born.receiver.lock().box_front().expect("retransmission");
        assert_eq!(delivered.delivery().claim(), first);
        drop(delivered);
        born.receiver.accepts_clear = false;
        let _registration = born.receiver.leave_incoming(ReaderKind::Connection);
        routing.route(&first);
        assert!(born.receiver.lock().is_empty());
        let fresh = routing.current(&mut queue);
        assert_eq!(fresh.datagram().payload().as_ref(), first);
        fresh.discard();
    }
}

#[test]
fn forwarding_retains_a_clear_first_packet_verbatim() {
    let (routing, mut queue) = Routing::configured(
        MemoryBinding::new(),
        BindingDeclarations {
            accepts_clear_quic_bit: true,
            ..Default::default()
        },
        64 << 10,
    );
    let mut born = registered(&routing, &mut queue);
    let registration = born.receiver.leave_incoming(ReaderKind::Forwarder);
    let mut receiver = PassthroughReceiver::new(
        Arc::clone(&routing.domain),
        born.receiver,
        registration,
        routing.link.id().clone(),
        ConnectionId::new(&SCID).unwrap(),
        smallvec![VERSION],
    );
    let mut bytes = packet(LongPacketType::ZeroRtt, SCID, 100);
    bytes[0] &= !0x40;
    routing.route(&bytes);
    let Poll::Ready(delivery) = pin!(receiver.recv()).poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("forwarded 0-RTT")
    };
    assert_eq!(delivery.payload().as_ref(), bytes);
    assert_nothing_for_the_host(&routing, &mut queue);
}

#[test]
fn frozen_clear_candidate_is_declined_after_strict_handover() {
    use std::{cell::RefCell, rc::Rc};
    for dcid in [&[0x83; 8][..], &[]] {
        let (routing, mut queue) = Routing::configured(
            MemoryBinding::new(),
            BindingDeclarations {
                accepts_clear_quic_bit: true,
                ..Default::default()
            },
            64 << 10,
        );
        let mut first = packet_to(dcid, LongPacketType::Initial, SCID, 1200);
        first[0] &= !0x40;
        let born = Rc::new(RefCell::new(registered_with(&routing, &mut queue, &first)));
        let held = Rc::new(RefCell::new(None));
        let (receiver, registration) = (born.clone(), held.clone());
        crate::choices::BEFORE_POST.set(Some(Box::new(move || {
            let mut born = receiver.borrow_mut();
            born.receiver.accepts_clear = false;
            *registration.borrow_mut() = born.receiver.leave_incoming(ReaderKind::Connection);
        })));
        routing.route(&first);
        assert!(held.borrow().is_some());
        assert!(born.borrow_mut().receiver.lock().is_empty());
        routing.current(&mut queue).discard();
        first[0] |= 0x40;
        routing.route(&first);
        assert!(!born.borrow_mut().receiver.lock().is_empty());
    }
}
