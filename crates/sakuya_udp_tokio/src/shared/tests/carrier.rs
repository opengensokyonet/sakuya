use super::*;
use crate::network::Update;

#[test]
fn a_route_with_an_address_needs_carrier_on_its_outgoing_interface() {
    use crate::network::fixture::{index, interfaces};

    let mut interfaces = interfaces(&[(1, &["127.0.0.1/8"]), (2, &["192.0.2.5/24"])]);
    let peer = SocketAddr::from(([192, 0, 2, 77], 9));
    let check = |interfaces: &crate::network::Interfaces| {
        super::super::check_connected(interfaces, index(2), peer)
    };
    assert!(check(&interfaces).is_ok());
    let mut facts = interfaces.get(index(2)).unwrap().clone();
    facts.running = false;
    interfaces.apply(Update::Interface(index(2), facts));
    assert!(interfaces.has(index(2), [192, 0, 2, 5].into()));
    assert!(matches!(
        check(&interfaces),
        Err(ConnectError::NoRoute { peer: target, source })
            if target == peer && source.kind() == io::ErrorKind::NetworkDown
    ));
    assert!(super::super::check_connected(&interfaces, index(1), peer).is_ok());
    interfaces.apply(connected(2));
    assert!(check(&interfaces).is_ok());
}

#[test]
fn connect_rejects_a_disconnected_interface_until_it_runs_again() {
    run(async {
        let binding = bind();
        let shared = binding.shared();
        let interface = binding.interface().unwrap().index;
        let local = binding.local_address().ip();
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        let first = binding.connect(peer).await.unwrap();
        let mut facts = shared.network.interfaces().get(interface).unwrap().clone();
        assert!(facts.loopback && facts.running);

        // Only the carrier changes. The address and the route still exist.
        facts.running = false;
        shared
            .network
            .interfaces()
            .apply(Update::Interface(interface, facts.clone()));
        shared.end_what_was_lost();
        assert_eq!(
            within(first.ended()).await,
            LinkEndedError::Disconnected { interface }
        );
        assert!(shared.network.interfaces().has(interface, local));
        assert!(matches!(
            shared.connect_link(local, interface, peer),
            Err(ConnectError::NoRoute { peer: target, source })
                if target == peer && source.kind() == io::ErrorKind::NetworkDown
        ));
        assert!(shared.demux().links.is_empty());

        facts.running = true;
        shared
            .network
            .interfaces()
            .apply(Update::Interface(interface, facts));
        let again = binding.connect(peer).await.unwrap();
        assert_ne!(first.id(), again.id());
        assert!(again.max_datagram_size().is_ok());
    });
}
