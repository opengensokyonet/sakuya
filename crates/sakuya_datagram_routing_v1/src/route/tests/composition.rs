//! The whole chain: classification, stateless reset detection, freezing,
//! delivery, the last exit, reflow, the recheck and the handover to a
//! queue-style connection receiver, driven by plain calls without a runtime

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::support::{Local, Peer, TestLink};
use sakuya_link::Link as _;
use sakuya_wire_v1::connection_id::StatelessResetToken;
use sakuya_wire_v1::header::LongPacketType;
use sakuya_wire_v1::header::VERSION;

use super::support::{
    Candidate, Datagram, Handoff, Index, Registration, Target, Work, cid, datagram, initial,
    lengths, lent, link, local_end, long, nonempty, short,
};
use crate::claim::deliverer::DatagramDeliverer;
use crate::claim::queue::{
    DatagramDeliveryPoster, DatagramDeliveryQueue, RefCellDatagramDeliveryPoster,
    RefCellDatagramDeliveryQueue, RefCellItemQueue,
};
use crate::route::acceptance::{
    InitialAcceptance, InitialDatagramReceiver, InitialReceiverFactory, PreparedReceiver,
};
use crate::route::association::{MatchAssociation, PacketForms, RouteMatcher};
use crate::route::index::RouteIndex;
use crate::route::interpretation::RecognizedInitial;
use crate::route::reset::{
    HashMapStatelessResetRegistration, HashMapStatelessResetTokens, StatelessResetTarget,
    StatelessResetTokens,
};
use crate::route::router::DatagramRouter;
use sakuya_link::ReceivedDatagram;

type Queue = RefCellDatagramDeliveryQueue<Datagram, TestLink, Handoff>;

/// The deliverer of one connection: it queues what it is given for the
/// connection, which claims every datagram it attempts.
struct ConnectionDeliverer {
    poster: RefCellDatagramDeliveryPoster<Datagram, TestLink, Handoff>,
}

impl DatagramDeliverer<Datagram, TestLink> for ConnectionDeliverer {
    type Handoff = Handoff;

    fn deliver(&self, datagram: &ReceivedDatagram<&[u8], TestLink>, candidate: Candidate) {
        let _ = self.poster.post(datagram, candidate);
    }
}

/// The connection's reaction to a received stateless reset.
#[derive(Clone, Default)]
struct ResetFlag(Arc<AtomicBool>);

impl StatelessResetTarget for ResetFlag {
    fn stateless_reset_received(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// One accepted connection: its receive queue, its registrations and the
/// datagrams it processed.
struct Connection {
    queue: Queue,
    deliverer: Arc<ConnectionDeliverer>,
    registrations: Vec<Registration>,
    reset_registration:
        Option<HashMapStatelessResetRegistration<Peer, ResetFlag, std::hash::RandomState>>,
    reset: ResetFlag,
    processed: Vec<Vec<u8>>,
}

impl Connection {
    /// Processes every queued delivery: the connection claims every
    /// datagram and takes its bytes.
    fn poll(&mut self) {
        loop {
            let mut area = self.queue.lock();
            let Some(delivery) = area.front() else {
                break;
            };
            let bytes = delivery.claim().to_vec();
            let candidate = area.discard_front();
            drop(area);
            drop(candidate);
            self.processed.push(bytes);
        }
    }

    fn kinds(&self) -> Vec<u8> {
        self.processed
            .iter()
            .map(|datagram| datagram[0] & 0xf0)
            .collect()
    }
}

struct ConnectionReceiver {
    queue: Queue,
    deliverer: Arc<ConnectionDeliverer>,
    connections: Arc<Mutex<Vec<Connection>>>,
}

impl InitialDatagramReceiver<Vec<u8>, TestLink, Index> for ConnectionReceiver {
    fn receive_first(
        self,
        registration: Registration,
        datagram: Datagram,
        _initial: RecognizedInitial<Local>,
    ) {
        self.connections.lock().unwrap().push(Connection {
            queue: self.queue,
            deliverer: self.deliverer,
            registrations: vec![registration],
            reset_registration: None,
            reset: ResetFlag::default(),
            processed: vec![datagram.payload().clone()],
        });
    }
}

struct Server {
    connections: Arc<Mutex<Vec<Connection>>>,
}

impl InitialReceiverFactory<Vec<u8>, TestLink, Index> for Server {
    type Receiver = ConnectionReceiver;

    fn admits(
        &self,
        _: &RecognizedInitial<Local>,
        datagram: &ReceivedDatagram<&[u8], TestLink>,
    ) -> bool {
        datagram.payload().len() >= 1200
    }

    fn prepare(
        &self,
        _: &RecognizedInitial<Local>,
    ) -> Option<PreparedReceiver<Target, ConnectionReceiver>> {
        let queue = Queue::new(1 << 16).unwrap();
        let deliverer = Arc::new(ConnectionDeliverer {
            poster: queue.poster(),
        });
        let receiver = ConnectionReceiver {
            queue,
            deliverer: Arc::clone(&deliverer),
            connections: Arc::clone(&self.connections),
        };
        Some(PreparedReceiver::new(deliverer as Arc<Target>, receiver))
    }
}

#[test]
fn datagrams_flow_from_the_link_to_connections_through_one_router() {
    let connections = Arc::new(Mutex::new(Vec::new()));
    let mut reflow = RefCellItemQueue::<Work>::new(NonZeroUsize::new(8).unwrap()).unwrap();
    let resets = HashMapStatelessResetTokens::<Peer, ResetFlag, std::hash::RandomState>::new();
    let index = Index::new();
    let router = DatagramRouter::new(index.clone(), lengths(&[8]))
        .with_stateless_reset(resets.clone())
        .with_initial_acceptance(InitialAcceptance::new(
            Server {
                connections: Arc::clone(&connections),
            },
            Arc::new(reflow.poster()),
        ));
    let end = local_end();
    let link = link(&end);

    // The link's datagram dispatcher: one route call per datagram, then the
    // outer layer resumes queued reflow work on its own stack.
    let mut dispatch = |bytes: Vec<u8>| {
        router.route(lent(&datagram(bytes, &link)));
        let mut rounds = 0;
        while let Some(work) = reflow.try_recv() {
            router.resume(work);
            rounds += 1;
        }
        rounds
    };

    // A client Initial finds nobody, reflows once and creates a connection.
    assert_eq!(dispatch(initial(&cid(1), &cid(2))), 1);
    assert_eq!(connections.lock().unwrap().len(), 1);

    // Its retransmission reaches the new connection's Initial entry.
    assert_eq!(dispatch(initial(&cid(1), &cid(2))), 0);
    let mut connection = connections.lock().unwrap().pop().unwrap();
    connection.poll();
    assert_eq!(connection.processed.len(), 2);

    // The connection issues a connection ID and a reset token.
    connection.registrations.push(index.register(
        RouteMatcher::new(
            MatchAssociation::LocalCid(nonempty(&cid(3))),
            PacketForms::HANDSHAKE | PacketForms::SHORT,
            VERSION,
        ),
        Arc::clone(&connection.deliverer) as Arc<Target>,
    ));
    let mut reset_packet = short(&cid(4), 24);
    reset_packet.extend([0x77; 16]);
    let token: [u8; 16] = reset_packet[reset_packet.len() - 16..].try_into().unwrap();
    connection.reset_registration = Some(resets.register(
        link.id().peer,
        StatelessResetToken::new(token),
        connection.reset.clone(),
    ));

    assert_eq!(
        dispatch(long(LongPacketType::Handshake, &cid(3), &[], 40)),
        0
    );
    assert_eq!(dispatch(short(&cid(3), 30)), 0);
    connection.poll();
    assert_eq!(connection.kinds(), [0xc0, 0xc0, 0xe0, 0x40]);

    // A stateless reset reaches the connection's target, not its queue.
    assert_eq!(dispatch(reset_packet), 0);
    connection.poll();
    assert_eq!(connection.processed.len(), 4);
    assert!(connection.reset.0.load(Ordering::SeqCst));

    // Closing the connection revokes its entries; a new Initial for the same
    // connection ID creates a new connection.
    drop(connection);
    assert_eq!(dispatch(initial(&cid(1), &cid(5))), 1);
    assert_eq!(connections.lock().unwrap().len(), 1);
}
