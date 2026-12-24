//! What a refused size does to a link, by the interfaces it was refused under.

use core::net::Ipv4Addr;

use nitori_clock_tokio::TokioClock;

use super::*;
use crate::network::Update;

/// Nobody hears of a change here.
struct NoListener;

impl NetworkListener for NoListener {
    fn something_lost(&self) {}

    fn network_changed(&self) {}
}

#[test]
fn a_size_refused_before_the_mtu_was_read_again_does_not_lower_the_limit() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds");
    let _in_runtime = runtime.enter();
    let network = Network::<NoListener>::open().expect("the interfaces are read");
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 4000));
    let (loopback, attachment, real) = {
        let mut interfaces = network.interfaces();
        let loopback = interfaces.holders(local.ip())[0];
        let attachment = interfaces.attach(loopback, local.ip()).unwrap();
        // As if it had been this when it was last read.
        let mut facts = interfaces.get(loopback).unwrap().clone();
        let real = core::mem::replace(&mut facts.mtu, crate::network::Mtu::of_both(1400));
        interfaces.apply(Update::Interface(loopback, facts));
        (loopback, attachment, real)
    };
    let entry = || {
        let binding = BindingId::new();
        new_entry::<TokioClock>(local, local, &binding, attachment, Charge::Taken)
    };
    let (before, after) = (entry(), entry());
    let generation = network.generation();
    assert_eq!(network.mtu(loopback, local.ip()).mtu, Some(1400));

    // Under the interfaces the send went by, it counts.
    before.size_refused(&network, generation, 1300);
    let known = before.known_size(&network);
    assert_eq!(known.lowered.map(|lowered| lowered.size), Some(1299));
    assert_eq!(before.lowered.times(), 1);

    // The MTU is another one than was known when the send failed.
    network.read_again();
    after.size_refused(&network, generation, 1300);
    let known = after.known_size(&network);
    assert_eq!(known.mtu.and_then(|known| known.mtu), Some(real.v4));
    assert_eq!(known.lowered, None);
    assert_eq!(after.lowered.times(), 0);
}
