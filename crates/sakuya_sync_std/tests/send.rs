//! What a routing domain and an endpoint shared between threads are made
//! of is `Send` and `Sync`, when what they hold is.

#[expect(dead_code, reason = "these tests use only the types of the support")]
mod support;

use nitori_sync::Synchronization;
use sakuya_datagram_routing_v1::claim::candidate::DatagramClaimCandidate;
use sakuya_datagram_routing_v1::claim::erased::SendDatagramDeliverer;
use sakuya_datagram_routing_v1::claim::finish::ReleaseUnclaimed;
use sakuya_datagram_routing_v1::claim::queue::{BoxedDatagramDelivery, TakenDatagramDeliveries};
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdLengths;
use sakuya_datagram_routing_v1::route::router::DatagramRouter;
use sakuya_endpoint_v1::zero_length::ZeroLengthLocals;
use sakuya_sync_std::endpoint::{DashSetZeroLengthLocals, LockingEndpointSynchronization};
use sakuya_sync_std::queue::{MutexDatagramDeliveryPoster, MutexDatagramDeliveryQueue};
use sakuya_sync_std::route::{
    DashMapRouteEntryRegistration, DashMapRouteIndex, DashMapStatelessResetRegistration,
    DashMapStatelessResetTokens,
};

use support::{Datagram, Local, Peer, TestLink};

type Target = dyn SendDatagramDeliverer<Datagram, TestLink, ReleaseUnclaimed>;

fn send<T: Send>() {}
fn send_sync<T: ?Sized + Send + Sync>() {}

#[test]
fn a_routing_domain_shared_between_threads_is_send() {
    type Router = DatagramRouter<
        Vec<u8>,
        TestLink,
        DashMapRouteIndex<Target, Local>,
        ConnectionIdLengths,
        DashMapStatelessResetTokens<Peer, ()>,
    >;
    send_sync::<Router>();
    send_sync::<DashMapRouteIndex<Target, Local>>();
    send::<DashMapRouteEntryRegistration<Target, Local>>();
    send_sync::<DashMapStatelessResetTokens<Peer, ()>>();
    send::<DashMapStatelessResetRegistration<Peer, ()>>();
    send_sync::<MutexDatagramDeliveryQueue<Datagram, TestLink, ReleaseUnclaimed>>();
    send_sync::<MutexDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>>();
    send::<DatagramClaimCandidate<Datagram, Local, ReleaseUnclaimed>>();
    send::<BoxedDatagramDelivery<Datagram, TestLink, ReleaseUnclaimed>>();
    // the records a connection took out, which it holds across awaits
    send::<TakenDatagramDeliveries<Datagram, TestLink, ReleaseUnclaimed>>();
}

#[test]
fn the_endpoint_state_of_the_family_is_send() {
    type Occupancy = <DashSetZeroLengthLocals<Local> as ZeroLengthLocals<Local>>::Occupancy;
    send_sync::<DashSetZeroLengthLocals<Local>>();
    send::<Occupancy>();
    send_sync::<<LockingEndpointSynchronization as Synchronization>::SharedState<Vec<u8>>>();
}
