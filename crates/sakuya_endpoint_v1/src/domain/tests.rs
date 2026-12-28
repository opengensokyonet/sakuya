//! Tests of the endpoint domain: its router, bindings and shared state.

use core::{
    future::{Future as _, Pending},
    net::SocketAddr,
    task::Waker,
    time::Duration,
};

use kasen_handshake::clock::SystemClock;
use nitori_clock::MonotonicClock;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_hetero::{Sum, sum::Sum1};
use sakuya_connection::connection_id::local::ConnectionIdIssuer;
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_link::{ArrivalFacts, LinkBinding};
use sakuya_wire_v1::{
    connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    header::VERSION,
};

use crate::{
    choices::EndpointChoices,
    config::{BindingDeclarations, EndpointConfig},
    endpoint::{BindingHandle, Endpoint},
    memory_link::{MemoryBinding, MemoryLink},
    synchronization::RefCellEndpointSynchronization,
    unmatched::RoutingConfig,
};

use super::*;

#[derive(Clone)]
struct ZeroClock;

impl MonotonicClock for ZeroClock {
    type Instant = Duration;
    type Sleep = Pending<()>;

    fn now(&self) -> Duration {
        Duration::ZERO
    }

    fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
        at.checked_add(by)
    }

    fn sleep_until(&self, _: Duration) -> Self::Sleep {
        core::future::pending()
    }

    fn timer_granularity(&self) -> Duration {
        Duration::ZERO
    }
}

#[derive(Clone, Default)]
struct CountingGenerator(u8);

impl ConnectionIdGenerator for CountingGenerator {
    type Config = Self;

    fn new(config: &Self) -> Self {
        config.clone()
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        self.0 += 1;
        (
            NonEmptyCid::try_from(&[self.0; 8][..]).unwrap(),
            StatelessResetToken::new([self.0; 16]),
        )
    }

    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

use crate::issuer::generator::{
    ConnectionIdSequence, DeduplicatingConnectionIdGenerator, GeneratedConnectionId,
    IntoConnectionIdSequence,
};
use sakuya_connection::connection_id::local::ConnectionIdGenerationError;

struct TestChoices<G = DeduplicatingConnectionIdGenerator<CountingGenerator>>(
    core::marker::PhantomData<G>,
);

impl<G: IntoConnectionIdSequence<Sequence: 'static> + 'static> EndpointChoices for TestChoices<G> {
    type Links = Sum![MemoryLink];
    type Unmatched = ();
    type Clock = ZeroClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = G;
    type Recognizer = ConnectionIdLengths;
    type Synchronization = RefCellEndpointSynchronization<std::hash::RandomState>;
}

#[test]
fn releasing_bindings_removes_declarations_and_shrinks_capacity() {
    let endpoint = bare_endpoint();
    let mut peak_capacity = 0;
    for _round in 0..3 {
        let mut active = Vec::new();
        for _ in 0..200 {
            let binding = MemoryBinding::new();
            let decl = BindingDeclarations {
                transport_validated: true,
                ..Default::default()
            };
            active.push(endpoint.add_accepting_binding(binding, decl).unwrap());
        }
        let (len, capacity) = endpoint.domain().declarations_len_and_capacity();
        assert_eq!(len, 200);
        peak_capacity = peak_capacity.max(capacity);
        assert!(peak_capacity >= 200);

        drop(active);

        let (len_after, capacity_after) = endpoint.domain().declarations_len_and_capacity();
        assert_eq!(len_after, 0);
        assert!(
            capacity_after < 64,
            "declarations capacity remained at {capacity_after} after releasing all bindings (peak {peak_capacity})"
        );
    }
}

#[test]
fn an_old_link_cannot_take_the_replacement_binding_or_unregister_it() {
    use crate::link::EndpointLinkConnectBesideError;
    use futures_util::FutureExt as _;

    let endpoint = bare_endpoint();
    let binding = MemoryBinding::new();
    let (first, mut first_driver) = endpoint
        .add_accepting_binding(binding.clone(), BindingDeclarations::default())
        .unwrap();
    let (member, far) = MemoryLink::new(4433, ([192, 0, 2, 7], 50000).into(), binding.id());
    let id = member.id().clone().map(Sum1::V0, Sum1::V0);
    binding.offer(member);
    assert!(poll_driver(&mut first_driver).is_pending());
    let link = first.shared().dispatched_link(&id).unwrap();

    // Start on the old registry and finish after its driver has gone.
    let target = SocketAddr::from(([192, 0, 2, 8], 50001));
    let peer = Sum1::V0(target);
    let resume = far.hold_next_beside();
    let mut pending = core::pin::pin!(link.connect_beside(peer).unwrap());
    assert!(pending.as_mut().now_or_never().is_none());
    let held = binding.peer_of(4433, target).unwrap();
    assert_eq!(held.link_clones(), 1);

    let (second, second_driver) = endpoint
        .add_accepting_binding(
            binding.clone(),
            BindingDeclarations {
                transport_validated: true,
                ..Default::default()
            },
        )
        .unwrap();
    let domain = endpoint.domain();
    let replacement = &second.shared().registration;
    assert_eq!(domain.declarations_len_and_capacity().0, 2);
    assert!(link.registration() == first.shared().registration);
    assert!(link.registration() != *replacement);
    assert!(
        !domain
            .births
            .declarations(&link.registration())
            .unwrap()
            .transport_validated
    );
    assert!(
        domain
            .births
            .declarations(replacement)
            .unwrap()
            .transport_validated
    );

    // Both drivers still exist. A new request on the first link is
    // dispatched only by its original driver.
    let beside = link
        .connect_beside(Sum1::V0(SocketAddr::from(([192, 0, 2, 9], 50002))))
        .unwrap()
        .now_or_never()
        .unwrap()
        .unwrap();
    assert!(beside.registration() == link.registration());
    assert!(first.shared().dispatched_link(beside.id()).is_some());
    assert!(second.shared().dispatched_link(beside.id()).is_none());

    drop(first_driver);
    assert_eq!(domain.declarations_len_and_capacity().0, 1);
    assert!(
        domain
            .births
            .declarations(replacement)
            .unwrap()
            .transport_validated
    );
    assert!(
        !domain
            .shared
            .with(|state| state.declarations.contains_key(&link.registration()))
    );
    resume.send(()).unwrap();
    assert!(matches!(
        pending.now_or_never(),
        Some(Err(EndpointLinkConnectBesideError::BindingStopped))
    ));
    assert_eq!(held.link_clones(), 0, "neither driver retained the link");
    // Nor can the new driver authorize a first local ID on the old link.
    let mut receiver = ConnectionDatagramReceiver::<TestChoices>::new(64 << 10).unwrap();
    let mut generator = Some(domain.connection_ids.clone());
    let result = crate::connection::register_first_local(
        domain,
        &mut receiver,
        &link,
        &mut None,
        &mut generator,
        smallvec::smallvec![VERSION],
    );
    assert!(matches!(
        result,
        Err(crate::connection::RegisterFirstLocalError::BindingStopped { .. })
    ));
    assert!(generator.is_some());
    assert_eq!(domain.router.index().registration_count(), 0);
    // The same peer can still be reached through the new registration.
    let (new_link, _far) = link_on_handle(&second, &binding);
    let new_beside = new_link
        .connect_beside(peer)
        .unwrap()
        .now_or_never()
        .unwrap()
        .unwrap();
    assert!(new_beside.registration() == *replacement);
    assert!(
        domain
            .births
            .declarations(&new_beside.registration())
            .unwrap()
            .transport_validated
    );
    drop(second_driver);
    assert_eq!(domain.declarations_len_and_capacity().0, 0);
}

#[test]
fn deployed_versions_inherit_the_server_deployment_independently_of_the_offer() {
    let binding = BindingDeclarations {
        offered_versions: Some(vec![VERSION]),
        ..Default::default()
    };
    let v2 = sakuya_wire_v2::VERSION;
    let births = Births::<TestChoices>::new(0, 0, 0, vec![v2, VERSION], None).unwrap();
    let registered = births.binding_declarations(binding.clone()).unwrap();
    assert_eq!(
        births.fully_deployed_versions(Some(&registered)).as_slice(),
        &[VERSION]
    );
    assert_eq!(births.fully_deployed_versions(None).as_slice(), &[VERSION]);

    let births = Births::<TestChoices>::new(0, 0, 0, vec![VERSION], Some(vec![v2])).unwrap();
    let registered = births.binding_declarations(binding.clone()).unwrap();
    assert_eq!(
        births.fully_deployed_versions(Some(&registered)).as_slice(),
        &[v2]
    );
    let explicit = births
        .binding_declarations(BindingDeclarations {
            fully_deployed_versions: Some(vec![VERSION, v2]),
            ..binding
        })
        .unwrap();
    assert_eq!(
        births.fully_deployed_versions(Some(&explicit)).as_slice(),
        &[VERSION, v2]
    );
}

// No candidates were allocated for this connection. The routing generator
// still has its ordinary stateless behavior.
struct EmptySequence;
impl IntoConnectionIdSequence for CountingGenerator {
    type Sequence = EmptySequence;

    fn into_sequence(self) -> EmptySequence {
        EmptySequence
    }
}
impl ConnectionIdSequence for EmptySequence {
    fn generate_unique(&mut self) -> Result<GeneratedConnectionId, ConnectionIdGenerationError> {
        Err(ConnectionIdGenerationError::Exhausted)
    }
}

#[test]
fn first_generation_failure_never_registers_a_route() {
    type Empty = TestChoices<CountingGenerator>;
    let endpoint = Endpoint::<Empty>::new(
        EndpointConfig {
            clock: ZeroClock,
            crypto: AwsLcBackend,
            random: AwsLcBackend,
            wall_clock: SystemClock,
            connection_ids: CountingGenerator::default(),
            recognizer: ConnectionIdLengths::new([ConnectionIdLength::try_from(8).unwrap()]),
        },
        RoutingConfig::default(),
        (),
    )
    .unwrap();
    let mut receiver = ConnectionDatagramReceiver::<Empty>::new(64 * 1024).unwrap();
    let binding = MemoryBinding::new();
    let (handle, _driver) = endpoint
        .add_accepting_binding(binding.clone(), BindingDeclarations::default())
        .unwrap();
    let (member, _peer) = MemoryLink::new(4433, ([192, 0, 2, 7], 50000).into(), binding.id());
    let link = handle.shared().admit_connected(member).unwrap();
    let domain = endpoint.domain();
    let result = crate::connection::register_first_local(
        domain,
        &mut receiver,
        &link,
        &mut None,
        &mut None,
        smallvec::smallvec![VERSION],
    );
    assert!(matches!(
        result,
        Err(crate::connection::RegisterFirstLocalError::Generation {
            source: ConnectionIdGenerationError::Exhausted,
        })
    ));
    assert_eq!(domain.router.index().registration_count(), 0);
}

#[test]
fn connection_ids_share_a_generator_and_route_to_the_selected_receivers() {
    use crate::issuer::PosterPathDelivery;
    use sakuya_connection::v1::connection_ids::delivery::PathDelivery as _;

    let generator = crate::issuer::generator::DeduplicatingConnectionIdGenerator::new(
        CountingGenerator::default(),
        crate::issuer::generator::ConnectionIdLimits {
            total: core::num::NonZeroUsize::new(4).unwrap(),
            attempts: core::num::NonZeroUsize::new(1).unwrap(),
        },
    );
    let endpoint = Endpoint::<TestChoices>::new(
        EndpointConfig {
            clock: ZeroClock,
            crypto: AwsLcBackend,
            random: AwsLcBackend,
            wall_clock: SystemClock,
            connection_ids: generator,
            recognizer: ConnectionIdLengths::new([ConnectionIdLength::try_from(8).unwrap()]),
        },
        RoutingConfig::default(),
        (),
    )
    .unwrap();
    let domain = endpoint.domain();
    // One datagram fills a block; the area has room for its fixed memory
    // too, and not for a second block.
    const PACKET: usize = 16 * 1024;
    const CAPACITY: usize = PACKET + 1024;
    let holds_one = |receiver: &mut ConnectionDatagramReceiver<TestChoices>| {
        let held = receiver.lock().held_bytes();
        held > PACKET && held <= CAPACITY
    };
    let mut initial = ConnectionDatagramReceiver::<TestChoices>::new(CAPACITY).unwrap();
    let binding = MemoryBinding::new();
    let (handle, _driver) = endpoint
        .add_accepting_binding(binding.clone(), BindingDeclarations::default())
        .unwrap();
    let (member, _peer) = MemoryLink::new(4433, ([192, 0, 2, 7], 50000).into(), binding.id());
    let link = handle.shared().admit_connected(member).unwrap();
    let mut registered = crate::connection::register_first_local(
        domain,
        &mut initial,
        &link,
        &mut None,
        &mut None,
        smallvec::smallvec![VERSION],
    )
    .unwrap();
    let first = NonEmptyCid::try_from(registered.id.id()).unwrap();
    let issuer = registered.issuer.issuer_mut();
    let route = |cid: NonEmptyCid| {
        let mut packet = [0x5b; PACKET];
        packet[0] = 0x40;
        packet[1..1 + cid.as_bytes().len()].copy_from_slice(cid.as_bytes());
        domain.route(ReceivedDatagram::new(
            &packet[..],
            ArrivalFacts::new(link.clone(), Duration::ZERO, None),
        ));
        packet
    };
    let assert_delivery = |receiver: &mut ConnectionDatagramReceiver<TestChoices>,
                           packet: [u8; PACKET]| {
        let delivered = receiver.lock().box_front().unwrap();
        assert_eq!(delivered.bytes(), &packet);
        assert!(receiver.lock().is_empty());
    };

    assert_eq!(first.as_bytes(), &[1; 8]);
    let first_packet = route(first);
    route(first);
    assert!(holds_one(&mut initial));
    assert_eq!(initial.lock().dropped(), 1);

    // Create a second receive area while the initial one is full.
    let mut additional = PosterPathDelivery::<TestChoices>::new_receiver(issuer).unwrap();
    let delivery = PosterPathDelivery::<TestChoices>::for_receiver(&additional);
    assert_eq!(additional.lock().held_bytes(), 0);
    assert_eq!(domain.router.index().registration_count(), 1);
    let extra = delivery.issue(issuer).unwrap();
    assert_eq!(extra.id.as_bytes(), &[2; 8]);
    let extra_packet = route(extra.id);
    assert!(holds_one(&mut additional));
    assert_eq!(additional.lock().dropped(), 0);
    route(extra.id);
    assert_eq!(additional.lock().dropped(), 1);
    assert_eq!(initial.lock().dropped(), 1);
    assert_delivery(&mut additional, extra_packet);
    assert_delivery(&mut initial, first_packet);

    let third = issuer.issue().unwrap();
    assert_eq!(third.id.as_bytes(), &[3; 8]);
    assert_delivery(&mut initial, route(third.id));
    assert!(additional.lock().is_empty());

    assert_eq!(domain.router.index().registration_count(), 3);
    drop(extra.registration);
    let replacement = delivery.issue(issuer).unwrap();
    assert_eq!(replacement.id.as_bytes(), &[4; 8]);
    assert_delivery(&mut additional, route(replacement.id));
    assert!(initial.lock().is_empty());
    drop(replacement.registration);
    assert_eq!(
        issuer.for_receiver(&additional).issue().unwrap_err(),
        sakuya_connection::connection_id::local::ConnectionIdGenerationError::Exhausted
    );
    assert_eq!(
        issuer.issue().unwrap_err(),
        sakuya_connection::connection_id::local::ConnectionIdGenerationError::Exhausted
    );
    assert_eq!(domain.router.index().registration_count(), 2);
    route(extra.id);
    assert!(initial.lock().is_empty());
    assert!(additional.lock().is_empty());
    assert_delivery(&mut initial, route(first));
    assert_delivery(&mut initial, route(third.id));
    assert!(additional.lock().is_empty());
}

// Routing leaves the check of a short header to the receivers of the entries it
// matches. One that forwards never opens a packet, and one that is full or gone
// never sees it.
#[test]
fn a_reset_no_connection_reads_is_still_received() {
    reset_when_not_read(false);
}

#[test]
fn clear_reset_is_detected_on_forwarding_full_and_closed_queues() {
    reset_when_not_read(true);
}

fn reset_when_not_read(clear: bool) {
    use crate::passthrough::PassthroughReceiver;
    use core::{
        pin::pin,
        task::{Context, Waker},
    };
    use sakuya_connection::v1::stateless_reset::StatelessResetSignal;
    use sakuya_datagram_routing_v1::route::{
        association::MatchAssociation, reset::StatelessResetTokens as _,
    };
    use sakuya_wire_v1::connection_id::ConnectionId;

    let endpoint = bare_endpoint();
    let domain = endpoint.domain();
    let binding = MemoryBinding::new();
    let (handle, _driver) = endpoint
        .add_accepting_binding(
            binding.clone(),
            BindingDeclarations {
                accepts_clear_quic_bit: clear,
                ..Default::default()
            },
        )
        .unwrap();
    let (link, _far) = link_on_handle(&handle, &binding);
    let token = StatelessResetToken::new([0xa5; 16]);
    let route = |cid: NonEmptyCid, tail: [u8; 16]| {
        let mut packet = [0x5b; 1200];
        packet[0] = if clear { 0 } else { 0x40 };
        packet[1..9].copy_from_slice(cid.as_bytes());
        packet[1184..].copy_from_slice(&tail);
        domain.route(ReceivedDatagram::new(
            &packet[..],
            ArrivalFacts::new(link.clone(), Duration::ZERO, None),
        ));
    };
    // whether a reset to `cid` reaches the connection the token is of
    let received = |cid| {
        let signal = Arc::new(StatelessResetSignal::new());
        let registration = domain
            .reset_tokens
            .register(link.id().peer, token, signal.clone());
        route(cid, [0x11; 16]);
        assert!(!signal.received());
        route(cid, [0xa5; 16]);
        drop(registration);
        signal.received()
    };

    let cid = NonEmptyCid::try_from(&[7; 8][..]).unwrap();
    let mut receiver = ConnectionDatagramReceiver::<TestChoices>::new(64 << 10).unwrap();
    receiver.accepts_clear = clear;
    let mut forwarding = PassthroughReceiver::new(
        Arc::clone(domain),
        receiver,
        None,
        link.id().clone(),
        ConnectionId::new(&[9; 8]).unwrap(),
        smallvec::smallvec![VERSION],
    );
    forwarding.registrar().register(cid);
    assert!(received(cid), "forwarding");
    let mut cx = Context::from_waker(Waker::noop());
    assert!(pin!(forwarding.recv()).poll(&mut cx).is_ready());
    assert!(
        pin!(forwarding.recv()).poll(&mut cx).is_pending(),
        "the reset was forwarded"
    );
    drop(forwarding);

    let mut connection = ConnectionDatagramReceiver::<TestChoices>::new(64 << 10).unwrap();
    connection.accepts_clear = clear;
    let _registration = domain.register(MatchAssociation::LocalCid(cid), &connection, [VERSION]);
    assert!(!received(cid), "the connection checks what it takes");
    assert_eq!(connection.lock().dropped(), 0);
    while connection.lock().dropped() == 0 {
        route(cid, [0x11; 16]);
    }
    assert!(received(cid), "full");
    drop(connection);
    assert!(received(cid), "gone");
}

/// An endpoint without roles, for the tests of its bindings.
fn bare_endpoint() -> Endpoint<TestChoices> {
    endpoint_with_routing(RoutingConfig::default()).unwrap()
}

fn endpoint_with_routing(
    routing: RoutingConfig,
) -> Result<Endpoint<TestChoices>, crate::config::InvalidEndpointConfigError> {
    Endpoint::<TestChoices>::new(
        EndpointConfig {
            clock: ZeroClock,
            crypto: AwsLcBackend,
            random: AwsLcBackend,
            wall_clock: SystemClock,
            connection_ids: crate::issuer::generator::DeduplicatingConnectionIdGenerator::new(
                CountingGenerator::default(),
                crate::issuer::generator::ConnectionIdLimits {
                    total: core::num::NonZeroUsize::new(128).unwrap(),
                    attempts: core::num::NonZeroUsize::new(1).unwrap(),
                },
            ),
            recognizer: ConnectionIdLengths::new([ConnectionIdLength::try_from(8).unwrap()]),
        },
        routing,
        (),
    )
}

#[test]
fn invalid_deployments_are_reported_at_endpoint_and_binding_creation() {
    use crate::{config::InvalidEndpointConfigError, endpoint::AddBindingError};

    let reserved = Version::new(0x1a2a_3a4a);
    for (version, expected) in [
        (
            Version::NEGOTIATION,
            FullyDeployedVersionsError::DeployedNegotiation,
        ),
        (
            reserved,
            FullyDeployedVersionsError::DeployedReserved { version: reserved },
        ),
    ] {
        let routing = RoutingConfig {
            fully_deployed_versions: Some(vec![VERSION, version]),
            ..Default::default()
        };
        assert!(matches!(
            endpoint_with_routing(routing),
            Err(InvalidEndpointConfigError::FullyDeployedVersions { source }) if source == expected
        ));

        let endpoint = bare_endpoint();
        let binding = BindingDeclarations {
            fully_deployed_versions: Some(vec![VERSION, version]),
            ..Default::default()
        };
        assert!(matches!(
            endpoint.add_accepting_binding(MemoryBinding::new(), binding),
            Err(AddBindingError::FullyDeployedVersions { source }) if source == expected
        ));
    }
}

#[test]
fn incoming_waits_follow_endpoint_close() {
    super::closing::check_while_open(
        bare_endpoint().domain().as_ref(),
        bare_endpoint().domain().as_ref(),
    );
}

/// Admit a link through the handle as a connect does.
fn link_on_handle(
    handle: &BindingHandle<MemoryBinding, TestChoices>,
    binding: &MemoryBinding,
) -> (LinkOf<TestChoices>, crate::memory_link::MemoryPeer) {
    let (member, far) = MemoryLink::new(4433, ([192, 0, 2, 10], 50003).into(), binding.id());
    binding.offer(member.clone());
    (handle.shared().admit_connected(member).unwrap(), far)
}

fn poll_driver<D: core::future::Future + Unpin>(driver: &mut D) -> core::task::Poll<D::Output> {
    let waker = futures_util::task::noop_waker();
    core::pin::Pin::new(driver).poll(&mut core::task::Context::from_waker(&waker))
}

use crate::choices::LinkOf;
use crate::memory_link::BindingEndedError;
use sakuya_link::Link as _;

#[test]
fn the_handle_ends_the_binding_and_the_driver_says_so() {
    use crate::binding::BindingStopReason;

    let endpoint = bare_endpoint();
    let binding = MemoryBinding::new();
    let (handle, mut driver) = endpoint
        .add_accepting_binding(binding.clone(), BindingDeclarations::default())
        .unwrap();
    let (link, _far) = link_on_handle(&handle, &binding);
    let mut link_ended = core::pin::pin!(link.ended());
    let waker = futures_util::task::noop_waker();
    let mut cx = core::task::Context::from_waker(&waker);
    assert!(poll_driver(&mut driver).is_pending());
    assert!(link_ended.as_mut().poll(&mut cx).is_pending());
    assert!(futures_util::FutureExt::now_or_never(binding.ended()).is_none());

    handle.end();

    assert_eq!(
        futures_util::FutureExt::now_or_never(binding.ended()),
        Some(BindingEndedError::Requested)
    );
    assert!(
        link_ended.as_mut().poll(&mut cx).is_ready(),
        "the link given ends with its binding"
    );
    assert_eq!(
        poll_driver(&mut driver),
        core::task::Poll::Ready(BindingStopReason::BindingEnded(
            BindingEndedError::Requested
        ))
    );
    assert_eq!(endpoint.domain().declarations_len_and_capacity().0, 0);
}

#[test]
fn dropping_the_driver_does_not_end_the_binding() {
    let endpoint = bare_endpoint();
    let binding = MemoryBinding::new();
    let (handle, driver) = endpoint
        .add_accepting_binding(binding.clone(), BindingDeclarations::default())
        .unwrap();
    let (link, _far) = link_on_handle(&handle, &binding);
    let mut link_ended = core::pin::pin!(link.ended());

    drop(driver);

    assert!(futures_util::FutureExt::now_or_never(binding.ended()).is_none());
    assert!(futures_util::FutureExt::now_or_never(link_ended.as_mut()).is_none());
}

#[test]
fn no_link_beside_once_the_endpoint_is_closed() {
    use crate::link::EndpointLinkConnectBesideError;

    let endpoint = bare_endpoint();
    let binding = MemoryBinding::new();
    let (handle, mut driver) = endpoint
        .add_accepting_binding(binding.clone(), BindingDeclarations::default())
        .unwrap();
    let (link, _far) = link_on_handle(&handle, &binding);
    let peer = Sum1::V0(SocketAddr::from(([192, 0, 2, 8], 50001)));

    // While the endpoint is open, the driver runs and a link is given.
    assert!(poll_driver(&mut driver).is_pending());
    let beside = futures_util::FutureExt::now_or_never(link.connect_beside(peer).unwrap())
        .expect("the memory link gives at once")
        .expect("the endpoint is open");
    assert_eq!(beside.id().local, link.id().local);

    endpoint.close();
    let connect = link
        .connect_beside(Sum1::V0(SocketAddr::from(([192, 0, 2, 9], 50002))))
        .unwrap();
    assert!(matches!(
        futures_util::FutureExt::now_or_never(connect),
        Some(Err(EndpointLinkConnectBesideError::EndpointClosed(_)))
    ));
}

#[test]
fn closing_the_endpoint_while_waiting_for_a_link_beside_releases_the_member() {
    use crate::link::EndpointLinkConnectBesideError;
    use futures_util::FutureExt as _;

    let endpoint = bare_endpoint();
    let binding = MemoryBinding::new();
    let (handle, _driver) = endpoint
        .add_accepting_binding(binding.clone(), BindingDeclarations::default())
        .unwrap();
    let (link, far) = link_on_handle(&handle, &binding);
    let peer = SocketAddr::from(([192, 0, 2, 8], 50001));
    let resume = far.hold_next_beside();
    let mut connect = core::pin::pin!(link.connect_beside(Sum1::V0(peer)).unwrap());
    assert!(connect.as_mut().now_or_never().is_none());
    let held = binding.peer_of(4433, peer).unwrap();
    assert_eq!(held.link_clones(), 1);

    endpoint.close();
    assert!(!handle.shared().driver_ended());
    resume.send(()).unwrap();
    assert!(matches!(
        connect.now_or_never(),
        Some(Err(EndpointLinkConnectBesideError::EndpointClosed(_)))
    ));
    assert_eq!(held.link_clones(), 0);
    assert!(handle.shared().dispatched_link(link.id()).is_some());
}

mod driver_stop;
mod unclaimed;

#[test]
fn first_flight_checks_both_additions_before_reserving() {
    use crate::incoming::{charge_taken, taken_datagram_overhead};
    let overhead = taken_datagram_overhead::<TestChoices>();
    let quota = sakuya_link::byte_quota::ByteQuota::new(usize::MAX);
    assert!(charge_taken::<TestChoices>(&quota, usize::MAX - overhead + 1).is_none());
    assert_eq!(quota.used(), 0);
    let empty = charge_taken::<TestChoices>(&quota, 0).unwrap();
    assert_eq!(quota.used(), overhead);
    assert!(charge_taken::<TestChoices>(&quota, usize::MAX - 2 * overhead + 1).is_none());
    assert_eq!(quota.used(), overhead);
    let full = charge_taken::<TestChoices>(&quota, usize::MAX - 2 * overhead).unwrap();
    assert_eq!(quota.used(), usize::MAX);
    drop((empty, full));
    assert_eq!(quota.used(), 0);
}

#[test]
fn a_binding_offer_does_not_override_the_default_deployment() {
    let births = Births::<TestChoices>::new(0, 0, 0, vec![VERSION], None).unwrap();
    let offer = vec![sakuya_wire_v2::VERSION, VERSION];
    let mut binding = BindingDeclarations {
        offered_versions: Some(offer.clone()),
        ..Default::default()
    };
    let registered = births.binding_declarations(binding.clone()).unwrap();
    assert_eq!(births.offered_versions(Some(&registered)), offer);
    assert_eq!(
        births.fully_deployed_versions(Some(&registered)).as_slice(),
        &[VERSION]
    );
    binding.fully_deployed_versions = Some(Vec::new());
    let registered = births.binding_declarations(binding).unwrap();
    assert!(
        births
            .fully_deployed_versions(Some(&registered))
            .as_slice()
            .is_empty()
    );
    assert_eq!(births.fully_deployed_versions(None).as_slice(), &[VERSION]);
}
