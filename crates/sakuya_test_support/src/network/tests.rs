use core::net::SocketAddr;
use std::sync::Arc;

use nitori_clock_tokio::TokioClock;

use super::{Impairments, MemoryNetwork, lock};

#[test]
fn dropping_the_network_and_binding_releases_even_unaccepted_links() {
    let server = SocketAddr::from(([192, 0, 2, 1], 443));
    let peer = SocketAddr::from(([198, 51, 100, 1], 5000));
    let network = MemoryNetwork::new(TokioClock, 1, server, Impairments::default());
    let binding = network.bind(server);
    network.inject(peer, server, b"queued");
    let network_ref = Arc::downgrade(&network.shared);
    let binding_ref = Arc::downgrade(&binding.listener.shared);
    let link_ref = {
        let state = lock(&binding.listener.shared.state);
        Arc::downgrade(state.unaccepted.front().unwrap())
    };

    let last = binding.clone();
    drop(binding);
    assert!(link_ref.upgrade().is_some());
    drop(last);
    assert!(link_ref.upgrade().is_none());
    network.inject(peer, server, b"ignored");
    assert!(
        lock(&binding_ref.upgrade().unwrap().state)
            .unaccepted
            .is_empty()
    );
    drop(network);

    assert!(network_ref.upgrade().is_none());
    assert!(binding_ref.upgrade().is_none());
    assert!(link_ref.upgrade().is_none());
}
