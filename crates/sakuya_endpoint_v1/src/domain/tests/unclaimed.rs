//! An unclaimed datagram stays with the consumer until it decides its fate.

mod attempt;
mod replies;
mod stopped;

use super::*;
use crate::{
    binding::{Accepting, BindingDriver, shared::BindingShared},
    choices::ReaderKind,
    endpoint::EndpointBindingDriver,
    issuer::generator::ConnectionIdLimits,
    memory_link::MemoryPeer,
    stateless_check::StatelessResponse,
    unmatched::queue::{InitialQueue, PendingInitial, queued},
};
use bytes::Bytes;
use core::{num::NonZeroUsize, pin::pin};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::{LongPacketHeader, V1, VersionRecognizer, codec::write_long_packet_header},
    packet_number::PacketNumberLength,
};

type Queue = InitialQueue<RoutingChoices>;
type Driver = EndpointBindingDriver<RoutingChoices, MemoryBinding, Accepting>;

struct RoutingChoices;

impl EndpointChoices for RoutingChoices {
    type Links = Sum![MemoryLink];
    type Clock = ZeroClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = DeduplicatingConnectionIdGenerator<CountingGenerator>;
    type Recognizer = ConnectionIdLengths;
    type Synchronization = RefCellEndpointSynchronization<std::hash::RandomState>;
    type VersionRecognizer = Recognizer;
}

// Arm this only after routing. The next lookup then runs while the factory
// computes the versions from the declaration it just borrowed.
std::thread_local! {
    static ON_RECOGNIZE: core::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { core::cell::Cell::new(None) };
    static SUPPORT_V1: core::cell::Cell<bool> = const { core::cell::Cell::new(true) };
}

#[derive(Clone, Copy)]
struct Recognizer {
    v1: bool,
}

impl Default for Recognizer {
    fn default() -> Self {
        Self {
            v1: SUPPORT_V1.get(),
        }
    }
}

impl VersionRecognizer for Recognizer {
    type Version = V1;

    fn recognize(&self, version: Version) -> Option<V1> {
        if let Some(action) = ON_RECOGNIZE.take() {
            action();
        }
        if self.v1 { V1.recognize(version) } else { None }
    }
}

struct Routing {
    domain: Arc<Domain<RoutingChoices>>,
    link: LinkOf<RoutingChoices>,
    /// The far end of `link`.
    far: MemoryPeer,
    driver: Option<Driver>,
}

impl Routing {
    fn new() -> (Self, Queue) {
        Self::configured(
            MemoryBinding::new(),
            BindingDeclarations::default(),
            64 << 10,
        )
    }

    #[allow(
        clippy::arc_with_non_send_sync,
        reason = "the domain and poster share the test's single-threaded routing state"
    )]
    fn configured(
        binding: MemoryBinding,
        declarations: BindingDeclarations,
        receive_capacity: usize,
    ) -> (Self, Queue) {
        let births = Arc::new(
            Births::<RoutingChoices>::new(
                receive_capacity,
                64 << 10,
                64 << 10,
                vec![VERSION],
                None,
            )
            .unwrap(),
        );
        let queues = queued::<RoutingChoices>(NonZeroUsize::MIN);
        let domain = Domain::new(
            EndpointConfig {
                recognizer: ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
                connection_ids: DeduplicatingConnectionIdGenerator::new(
                    CountingGenerator::default(),
                    ConnectionIdLimits {
                        total: NonZeroUsize::new(128).unwrap(),
                        attempts: NonZeroUsize::MIN,
                    },
                ),
                crypto: AwsLcBackend,
                random: AwsLcBackend,
                clock: ZeroClock,
                wall_clock: SystemClock,
            },
            births,
            Recognizer::default(),
            queues.receiver,
        );
        (Self::attach(domain, binding, declarations), queues.initials)
    }

    #[allow(
        clippy::arc_with_non_send_sync,
        reason = "the test driver shares the single-threaded routing domain"
    )]
    fn attach(
        domain: Arc<Domain<RoutingChoices>>,
        binding: MemoryBinding,
        declarations: BindingDeclarations,
    ) -> Self {
        let registration = domain.next_registration(binding.id().clone());
        let (member, far) = MemoryLink::new(4433, ([192, 0, 2, 7], 50000).into(), binding.id());
        let shared = Arc::new(BindingShared::registered(
            binding,
            registration.clone(),
            domain.closed_flag(),
            declarations.accepts_clear_quic_bit,
        ));
        let link = shared.admit_connected(member).unwrap();
        domain.declare(
            registration,
            domain.births.binding_declarations(declarations).unwrap(),
        );
        let driver = BindingDriver::new(shared, Arc::clone(&domain), Arc::clone(&domain))
            .registered(|domain, registration| domain.release_binding(registration));
        Self {
            domain,
            link,
            far,
            driver: Some(driver),
        }
    }

    fn route(&self, bytes: &[u8]) {
        self.domain.route(ReceivedDatagram::new(
            bytes,
            ArrivalFacts::new(self.link.clone(), Duration::ZERO, None),
        ));
    }

    fn used(&self) -> usize {
        self.domain.births.accounts().unclaimed().used()
    }

    fn current<'a>(&self, queue: &'a mut Queue) -> PendingInitial<'a, RoutingChoices> {
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Some(current)) = pin!(queue.next()).poll(&mut cx) else {
            panic!("expected a datagram for the consumer");
        };
        assert!(current.datagram().link().registration() == self.link.registration());
        current
    }
}

/// The same attempt with different packet lengths. Routing only reads
/// the header, so the protected bytes need no packet protection here.
fn initial(length: u16) -> Vec<u8> {
    initial_for(0x83, length)
}

fn initial_for(destination: u8, length: u16) -> Vec<u8> {
    let header = LongPacketHeader::initial(
        ConnectionId::new(&[destination; 8]).unwrap(),
        ConnectionId::new(&[0xc1; 8]).unwrap(),
        VarIntWidth::One,
        Bytes::new(),
        PacketNumberLength::One,
        VarIntField::shortest(VarInt::from(length)),
    )
    .unwrap();
    let mut bytes = Vec::new();
    write_long_packet_header(&mut bytes, header);
    bytes.resize(bytes.len() + usize::from(length), 0);
    bytes
}

#[test]
fn ending_a_loan_keeps_the_datagram_and_its_charge_until_discard() {
    let (routing, mut queue) = Routing::new();
    let first = initial(1200);
    let second = initial(1300);
    routing.route(&first);
    {
        let current = routing.current(&mut queue);
        assert_eq!(current.datagram().payload().as_ref(), first.as_slice());
        assert_eq!(routing.used(), first.len());
        // Holding the loan does not hold the poster's lock.
        routing.route(&second);
        assert_eq!(current.datagram().payload().as_ref(), first.as_slice());
    }
    for _ in 0..2 {
        let current = routing.current(&mut queue);
        assert_eq!(current.datagram().payload().as_ref(), first.as_slice());
        assert_eq!(routing.used(), first.len() + second.len());
    }
    routing.current(&mut queue).discard();
    assert_eq!(routing.used(), second.len());
    let current = routing.current(&mut queue);
    assert_eq!(current.datagram().payload().as_ref(), second.as_slice());
    current.discard();
    assert_eq!(routing.used(), 0);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(pin!(queue.next()).poll(&mut cx).is_pending());
}

#[test]
fn dropping_the_queue_releases_both_current_and_queued_datagrams() {
    let (routing, mut queue) = Routing::new();
    let first = initial(1200);
    let second = initial(1300);
    routing.route(&first);
    routing.route(&second);
    {
        let current = routing.current(&mut queue);
        assert_eq!(current.datagram().payload().as_ref(), first.as_slice());
    }
    assert_eq!(routing.used(), first.len() + second.len());
    drop(queue);
    assert_eq!(routing.used(), 0);
    assert_eq!(routing.link.uses(), 1);
    routing.route(&first);
    assert_eq!(routing.used(), 0);
}

#[test]
fn cancelling_an_unpolled_response_does_not_return_the_original_datagram() {
    let (routing, mut queue) = Routing::new();
    let first = initial(1200);
    let second = initial(1300);
    routing.route(&first);
    routing.route(&second);
    let current = routing.current(&mut queue);
    let response = StatelessResponse {
        link: current.datagram().link().clone(),
        payload: Bytes::from_static(b"reply"),
    };
    current.discard();
    let response = response.send();
    assert_eq!(routing.used(), second.len());
    {
        let current = routing.current(&mut queue);
        assert_eq!(current.datagram().payload().as_ref(), second.as_slice());
    }
    // Only the test and the detached response still hold the link once
    // the second datagram has been discarded.
    routing.current(&mut queue).discard();
    assert_eq!(routing.used(), 0);
    assert_eq!(routing.link.uses(), 2);
    drop(response);
    assert_eq!(routing.link.uses(), 1);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(pin!(queue.next()).poll(&mut cx).is_pending());
}

#[test]
fn the_second_datagram_goes_to_the_registration_created_for_the_first() {
    let (routing, mut queue) = Routing::new();
    let first = initial(1200);
    let second = initial(1300);
    routing.route(&first);
    routing.route(&second);
    let work = routing.current(&mut queue).take().into_work();
    assert_eq!(routing.used(), first.len() + second.len());
    let Publication::Published(mut born) = routing.domain.publish(work) else {
        panic!("the first datagram should have made a receiver");
    };
    assert_eq!(born.datagram.payload().as_ref(), first.as_slice());
    assert_eq!(routing.used(), second.len());

    let mut cx = Context::from_waker(Waker::noop());
    let second_input = routing.current(&mut queue).take();
    assert!(second_input.recheck().unwrap().is_none());
    let mut delivered = born.receiver.lock().box_front().expect("second datagram");
    assert_eq!(delivered.delivery().claim(), second.as_slice());
    assert!(born.receiver.lock().is_empty());
    assert_eq!(routing.used(), 0);
    assert_eq!(routing.domain.router.index().registration_count(), 1);
    assert!(pin!(queue.next()).poll(&mut cx).is_pending());
}

#[test]
fn interleaved_attempts_keep_their_own_registration_and_first_datagram() {
    let (routing, mut queue) = Routing::new();
    let router = &routing.domain.router;
    let first = initial_for(0x83, 1200);
    let other = initial_for(0x84, 1250);
    let later = initial_for(0x83, 1300);
    for bytes in [&first, &other, &later] {
        routing.route(bytes);
    }

    // Take all the work before either registration exists. Leave the
    // first answer untouched while the other rounds run.
    let a = routing.current(&mut queue).take().into_work();
    let b = routing.current(&mut queue).take().into_work();
    let follow = routing.current(&mut queue).take().into_work();
    let Publication::Published(mut original) = routing.domain.publish(a) else {
        panic!("first publication");
    };
    let Publication::Published(mut separate) = routing.domain.publish(b) else {
        panic!("independent publication");
    };
    assert!(matches!(
        routing.domain.publish(follow),
        Publication::Offered
    ));
    assert_eq!(router.index().registration_count(), 2);
    assert_eq!(separate.datagram.payload().as_ref(), other.as_slice());
    assert_eq!(separate.initial.dcid().as_bytes(), &[0x84; 8]);
    assert!(separate.receiver.lock().is_empty());
    assert_eq!(original.datagram.payload().as_ref(), first.as_slice());
    assert_eq!(original.initial.dcid().as_bytes(), &[0x83; 8]);
    assert_eq!(routing.used(), 0);
    {
        let mut delivered = original.receiver.lock().box_front().unwrap();
        assert_eq!(delivered.delivery().claim(), later.as_slice());
    }

    drop(original);
    assert_eq!(router.index().registration_count(), 1);
    routing.route(&other);
    routing.route(&first);
    {
        let mut delivered = separate.receiver.lock().box_front().unwrap();
        assert_eq!(delivered.delivery().claim(), other.as_slice());
    }
    let again = routing.current(&mut queue).take().into_work();
    let Publication::Published(replacement) = routing.domain.publish(again) else {
        panic!("the released key can publish again");
    };
    assert_eq!(replacement.datagram.payload().as_ref(), first.as_slice());
    assert_eq!(router.index().registration_count(), 2);
    drop(separate);
    assert_eq!(router.index().registration_count(), 1);
    drop(replacement);
    assert_eq!(router.index().registration_count(), 0);
    assert_eq!(routing.used(), 0);
    assert_eq!(routing.domain.births.accounts().incoming().used(), 0);
}

#[test]
fn a_birth_keeps_its_declaration_and_a_late_decline_still_rechecks_existing_entries() {
    let original = BindingDeclarations {
        accepts_clear_quic_bit: false,
        transport_validated: true,
        offered_versions: Some(vec![VERSION]),
        fully_deployed_versions: Some(vec![sakuya_wire_v2::VERSION, VERSION]),
    };
    let (mut routing, mut queue) =
        Routing::configured(MemoryBinding::new(), original.clone(), 64 << 10);
    let domain = &routing.domain;
    let registration = routing.link.registration();
    let saved = Arc::downgrade(&domain.births.declarations(&registration).unwrap());

    routing.route(&initial(1200));
    let first = routing.current(&mut queue).take().into_work();
    let Publication::Published(mut born) = domain.publish(first) else {
        panic!("the original binding is active");
    };
    // Judge while reading, as a started connection does.
    let _registration = born.receiver.leave_incoming(ReaderKind::Connection);
    let follow = initial(1300);
    routing.route(&follow);
    let declined = born.receiver.lock().box_front().expect("first offer");
    drop(routing.driver.take().unwrap());
    assert!(domain.births.declarations(&registration).is_none());
    assert_eq!(
        born.declarations.as_deref(),
        Some(&domain.births.binding_declarations(original).unwrap())
    );
    assert_eq!(
        domain
            .births
            .fully_deployed_versions(born.declarations.as_deref())
            .as_slice(),
        &[sakuya_wire_v2::VERSION, VERSION]
    );

    // This entry was not in the frozen round. The last candidate gives
    // up after its originating binding has already been removed.
    let mut later = ConnectionDatagramReceiver::<RoutingChoices>::new(64 << 10).unwrap();
    let _entry = domain.register(
        MatchAssociation::InitialDcid(NonEmptyCid::try_from(&[0x83; 8][..]).unwrap()),
        &later,
        [VERSION],
    );
    drop(declined);
    assert_eq!(routing.used(), follow.len());
    let returned = routing.current(&mut queue).take();
    assert!(returned.recheck().unwrap().is_none());
    let mut delivered = later.lock().box_front().expect("new candidate");
    assert_eq!(delivered.delivery().claim(), follow.as_slice());
    assert!(born.receiver.lock().is_empty());
    assert_eq!(routing.used(), 0);
    drop(born);
    assert!(
        saved.upgrade().is_none(),
        "the link retained the declaration"
    );
    assert!(routing.link.binding_stopped());
}

#[test]
fn a_replacement_driver_cannot_publish_for_the_previous_generation() {
    let binding = MemoryBinding::new();
    let (mut routing, mut queue) =
        Routing::configured(binding.clone(), BindingDeclarations::default(), 64 << 10);
    let domain = &routing.domain;
    let old = routing.link.registration();
    let bytes = initial(1200);
    routing.route(&bytes);
    drop(routing.driver.take().unwrap());
    let replacement = Routing::attach(
        Arc::clone(domain),
        binding,
        BindingDeclarations {
            transport_validated: true,
            ..BindingDeclarations::default()
        },
    );
    assert!(old != replacement.link.registration());

    let work = routing.current(&mut queue).take().into_work();
    let payload = work.datagram().payload().as_ptr();
    let Publication::BindingStopped(work) = domain.publish(work) else {
        panic!("a new generation cannot publish for the previous one");
    };
    assert!(work.datagram().link().registration() == old);
    assert_eq!(work.datagram().payload().as_ptr(), payload);
    assert_eq!(work.datagram().payload().as_ref(), bytes.as_slice());
    assert_eq!(routing.used(), bytes.len());
    assert_eq!(domain.router.index().registration_count(), 0);
    drop(work);
    assert_eq!(routing.used(), 0);

    replacement.route(&bytes);
    let Publication::Published(born) =
        domain.publish(replacement.current(&mut queue).take().into_work())
    else {
        panic!("the replacement can publish its own datagram");
    };
    assert!(born.datagram.link().registration() == replacement.link.registration());
    assert!(born.declarations.as_ref().unwrap().transport_validated);
    assert_eq!(routing.used(), 0);
    drop(born);
    assert_eq!(domain.router.index().registration_count(), 0);
}

#[test]
fn a_stopped_driver_still_offers_to_a_new_candidate_but_never_twice() {
    let (mut routing, mut queue) = Routing::new();
    let domain = &routing.domain;
    let bytes = initial(1200);
    routing.route(&bytes);
    let current = routing.current(&mut queue);
    drop(routing.driver.take().unwrap());
    let mut later = ConnectionDatagramReceiver::<RoutingChoices>::new(64 << 10).unwrap();
    let _entry = domain.register(
        MatchAssociation::InitialDcid(NonEmptyCid::try_from(&[0x83; 8][..]).unwrap()),
        &later,
        [VERSION],
    );
    assert!(matches!(
        domain.publish(current.take().into_work()),
        Publication::Offered
    ));
    let declined = later.lock().box_front().expect("late candidate");
    assert_eq!(declined.bytes(), bytes.as_slice());
    drop(declined);
    let work = routing.current(&mut queue).take().into_work();
    let Publication::BindingStopped(work) = domain.publish(work) else {
        panic!("the entry that declined has had its chance");
    };
    let Publication::BindingStopped(work) = domain.publish(work) else {
        panic!("returning the work must not erase the history");
    };
    assert!(later.lock().is_empty());
    assert_eq!(routing.used(), bytes.len());
    domain.close();
    let Publication::EndpointClosed(work) = domain.publish(work) else {
        panic!("closing the entire endpoint takes priority");
    };
    assert_eq!(work.datagram().payload().as_ref(), bytes.as_slice());
    drop(work);
    assert_eq!(routing.used(), 0);
}

#[test]
fn either_stop_during_receiver_preparation_prevents_publication() {
    for close in [false, true] {
        let (mut routing, mut queue) = Routing::new();
        let domain = &routing.domain;
        let bytes = initial(1200);
        routing.route(&bytes);
        let work = routing.current(&mut queue).take().into_work();
        let old = routing.link.registration();
        let saved = Arc::downgrade(&domain.births.declarations(&old).unwrap());
        if close {
            let endpoint = Arc::clone(domain);
            ON_RECOGNIZE.set(Some(Box::new(move || endpoint.close())));
        } else {
            let driver = routing.driver.take().unwrap();
            ON_RECOGNIZE.set(Some(Box::new(move || drop(driver))));
        }
        let work = match domain.publish(work) {
            Publication::BindingStopped(work) if !close => {
                assert!(saved.upgrade().is_none());
                work
            }
            Publication::EndpointClosed(work) if close => {
                assert!(!routing.link.binding_stopped());
                work
            }
            _ => panic!("the stop after declaration lookup must prevent publication"),
        };
        assert!(work.datagram().link().registration() == old);
        assert_eq!(work.datagram().payload().as_ref(), bytes.as_slice());
        assert_eq!(domain.router.index().registration_count(), 0);
        assert_eq!(routing.used(), bytes.len());
        drop(work);
        assert_eq!(routing.used(), 0);
    }
}

#[test]
fn a_failed_queue_allocation_returns_work_without_reporting_a_stop() {
    let (routing, mut queue) = Routing::configured(
        MemoryBinding::new(),
        BindingDeclarations::default(),
        usize::MAX,
    );
    let bytes = initial(1200);
    routing.route(&bytes);
    let work = routing.current(&mut queue).take().into_work();
    let Publication::PreparationFailed(work) = routing.domain.publish(work) else {
        panic!("the receiver capacity exceeds the supported limit");
    };
    assert_eq!(work.datagram().payload().as_ref(), bytes.as_slice());
    assert_eq!(routing.used(), bytes.len());
    assert_eq!(routing.domain.router.index().registration_count(), 0);
    drop(work);
    assert_eq!(routing.used(), 0);
}

#[test]
fn closing_before_handover_revokes_the_birth_without_returning_consumed_work() {
    let (routing, mut queue) = Routing::new();
    let domain = &routing.domain;
    routing.route(&initial(1200));
    let work = routing.current(&mut queue).take().into_work();
    // Split publish precisely between the index and its close recheck.
    let ResumeOutcome::Published(born) = domain.router.try_resume(work) else {
        panic!("the new registration should be live");
    };
    assert_eq!(domain.router.index().registration_count(), 1);
    assert_eq!(routing.used(), 0);
    domain.close();
    assert!(matches!(
        domain.finish_publication(born),
        Publication::ClosedAfterRegistering
    ));
    assert_eq!(domain.router.index().registration_count(), 0);
    assert_eq!(routing.link.uses(), 1);
    assert_eq!(domain.births.accounts().incoming().used(), 0);
}

#[test]
fn an_admitted_version_survives_changes_to_the_default_recognizer() {
    use crate::{
        address_token::{
            AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens, ExactTokenAddressPolicy,
        },
        retry::LoadStatelessRetryPolicy,
        unmatched::admission::{Admission, InitialDisposition, ServerLoad},
    };
    use sakuya_stream_v1::connection::TransportImmediateClose;
    use sakuya_wire_v1::transport_error::TransportErrorCode;

    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            SUPPORT_V1.set(true);
            ON_RECOGNIZE.set(None);
        }
    }

    let mut cx = Context::from_waker(Waker::noop());
    for early in [false, true] {
        let _restore = Restore;
        let (routing, mut queue) = Routing::new();
        let tokens = AeadAddressTokens::new(
            AwsLcBackend,
            AddressTokenKey::from_bytes(&[3; AddressTokenKey::LEN]),
            AddressTokenLifetimes::default(),
            ExactTokenAddressPolicy,
        )
        .unwrap();
        let admission = Admission::<RoutingChoices, _>::new(tokens, NonZeroUsize::MIN);
        if early {
            let header = LongPacketHeader::zero_rtt(
                ConnectionId::new(&[0x83; 8]).unwrap(),
                ConnectionId::new(&[0xc1; 8]).unwrap(),
                PacketNumberLength::One,
                VarIntField::shortest(VarInt::from(1200u16)),
            );
            let mut bytes = Vec::new();
            write_long_packet_header(&mut bytes, header);
            bytes.resize(bytes.len() + 1200, 0);
            routing.route(&bytes);
        } else {
            routing.route(&initial(1200));
        }
        let InitialDisposition::Continue(checked) = admission
            .check(
                routing.current(&mut queue).take(),
                &LoadStatelessRetryPolicy::default(),
                ServerLoad {
                    waiting: 0,
                    capacity: NonZeroUsize::MIN,
                },
            )
            .unwrap()
        else {
            panic!("the first datagram must pass admission");
        };
        assert_eq!(checked.facts().born_from_zero_rtt, early);
        SUPPORT_V1.set(false);
        assert_eq!(Recognizer::default().recognize(VERSION), None);
        let registered = checked.register().unwrap().expect("the attempt is new");
        assert_eq!(registered.facts().version, VERSION);
        if early {
            routing.route(&initial(1200));
        }
        let Poll::Ready(Ok(ready)) = pin!(registered.initial_arrived()).poll(&mut cx) else {
            panic!("the original recognizer must accept the matching Initial");
        };
        // The reply must use the admitted tag even if the old recognizer
        // itself can no longer be consulted. MemoryLink waits at send.
        ON_RECOGNIZE.set(Some(Box::new(|| {
            panic!("reply looked up an admitted version")
        })));
        if early {
            assert!(pin!(ready.retry()).poll(&mut cx).is_pending());
        } else {
            let close = TransportImmediateClose {
                code: TransportErrorCode::CONNECTION_REFUSED,
                frame_type: None,
                reason_phrase: Bytes::new(),
            };
            assert!(pin!(ready.refuse(close)).poll(&mut cx).is_pending());
        }
    }
}
