use core::convert::Infallible;
use core::future::Pending;
use core::time::Duration;
use std::sync::Arc;

use bytes::BytesMut;
use sakuya_datagram_routing_v1::claim::candidate::DatagramClaimCandidate;
use sakuya_datagram_routing_v1::claim::deliverer::DatagramDeliverer;
use sakuya_datagram_routing_v1::claim::erased::ErasedDatagramDeliverer;
use sakuya_datagram_routing_v1::claim::finish::ReleaseUnclaimed;
use sakuya_datagram_routing_v1::claim::queue::{
    DatagramDeliveryPoster, DatagramDeliveryQueue, RefCellDatagramDeliveryPoster,
    RefCellDatagramDeliveryQueue,
};
use sakuya_datagram_routing_v1::route::association::{MatchAssociation, PacketForms, RouteMatcher};
use sakuya_datagram_routing_v1::route::index::{HashMapRouteIndex, RouteIndex};
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdLengths;
use sakuya_datagram_routing_v1::route::router::DatagramRouter;
use sakuya_link::{
    ArrivalFacts, BindingId, Link, LinkId, MIN_DATAGRAM_SIZE, OutgoingDatagram, ReceivedDatagram,
    SendAcceptance,
};
use sakuya_wire_v1::connection_id::{ConnectionId, ConnectionIdLength, NonEmptyCid};
use sakuya_wire_v1::header::VERSION;

use super::PutBackOnDrop;
use crate::v1::input::LogicalPathDatagramReceiver;

#[derive(Clone, Debug)]
struct TestLink(LinkId<(), ()>);

impl Link for TestLink {
    type Local = ();
    type Peer = ();
    type LentPayload<'a> = Box<[u8]>;
    type Instant = Duration;
    type MaxDatagramSizeError = Infallible;
    type SendError = Infallible;
    type RecvError = Infallible;
    type Recv<'a> = Pending<Result<ReceivedDatagram<Box<[u8]>, Self>, Infallible>>;
    type Ended = Pending<Infallible>;
    type Send<'a> = Pending<Result<SendAcceptance<Duration>, Infallible>>;
    type MaxDatagramSizeChanged = Pending<()>;

    fn id(&self) -> &LinkId<(), ()> {
        &self.0
    }
    fn may_mark_ecn(&self) -> bool {
        false
    }
    fn max_datagram_size(&self) -> Result<usize, Infallible> {
        Ok(MIN_DATAGRAM_SIZE)
    }
    fn recv(&self) -> Self::Recv<'_> {
        core::future::pending()
    }
    fn ended(&self) -> Self::Ended {
        core::future::pending()
    }
    fn send<'a>(&self, _: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        core::future::pending()
    }
    fn max_datagram_size_changed(&self) -> Pending<()> {
        core::future::pending()
    }
}

type Datagram = ReceivedDatagram<BytesMut, TestLink>;
type Receiver = RefCellDatagramDeliveryQueue<Datagram, TestLink, ReleaseUnclaimed>;
type Target = dyn ErasedDatagramDeliverer<Datagram, TestLink>;

struct Posting(RefCellDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>);

impl DatagramDeliverer<Datagram, TestLink> for Posting {
    type Handoff = ReleaseUnclaimed;

    fn deliver(
        &self,
        datagram: &ReceivedDatagram<&[u8], TestLink>,
        candidate: DatagramClaimCandidate<Datagram, (), ReleaseUnclaimed>,
    ) {
        let _ = self.0.post(datagram, candidate);
    }
}

fn zero_rtt_packet(dcid: [u8; 8], payload_byte: u8) -> Vec<u8> {
    let mut packet = vec![0xd0, 0, 0, 0, 1, 8];
    packet.extend_from_slice(&dcid);
    packet.push(4);
    packet.extend_from_slice(&[1, 2, 3, 4]);
    packet.push(4);
    packet.extend_from_slice(&[payload_byte; 4]);
    packet
}

#[test]
#[allow(
    clippy::arc_with_non_send_sync,
    reason = "single-threaded test routing domain"
)]
fn put_back_on_drop_restores_unread_taken_records_when_dropped() {
    let mut receiver = Receiver::new(64 * 1024).unwrap();
    let dcid = ConnectionId::new(&[0x01; 8]).unwrap();
    let index = HashMapRouteIndex::<Target, (), std::hash::RandomState>::new();
    let _registration = index.register(
        RouteMatcher::new(
            MatchAssociation::LocalCid(NonEmptyCid::new(dcid).unwrap()),
            PacketForms::ALL,
            VERSION,
        ),
        Arc::new(Posting(receiver.poster())) as Arc<Target>,
    );
    let router = DatagramRouter::new(
        index,
        ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    );
    let link = TestLink(LinkId::new::<()>((), (), &BindingId::new()));

    let first = zero_rtt_packet([0x01; 8], 0xaa);
    let second = zero_rtt_packet([0x01; 8], 0xbb);
    let third = zero_rtt_packet([0x01; 8], 0xcc);
    for packet in [&first, &second, &third] {
        router.route(ReceivedDatagram::new(
            &packet[..],
            ArrivalFacts::new(link.clone(), Duration::ZERO, None),
        ));
    }

    {
        let mut guard = PutBackOnDrop::<TestLink, Receiver> {
            receiver: &mut receiver,
            taken: None,
        };
        let mut taken = LogicalPathDatagramReceiver::lock(guard.receiver).take_all();
        assert_eq!(taken.len(), 3);
        drop(taken.discard_front());
        guard.taken = Some(taken);
        // Simulate another datagram arriving while `taken` is out.
        let fourth = zero_rtt_packet([0x01; 8], 0xdd);
        router.route(ReceivedDatagram::new(
            &fourth[..],
            ArrivalFacts::new(link, Duration::ZERO, None),
        ));
        assert_eq!(LogicalPathDatagramReceiver::lock(guard.receiver).len(), 1);
    }

    // Dropping the guard puts `second` and `third` back in front of `fourth`.
    let mut area = LogicalPathDatagramReceiver::lock(&mut receiver);
    assert_eq!(area.len(), 3);
    assert_eq!(area.taken_bytes(), 0);
    assert_eq!(area.front().unwrap().bytes(), second.as_slice());
    drop(area.discard_front());
    assert_eq!(area.front().unwrap().bytes(), third.as_slice());
    drop(area.discard_front());
    assert_eq!(
        area.front().unwrap().bytes(),
        zero_rtt_packet([0x01; 8], 0xdd).as_slice()
    );
}
