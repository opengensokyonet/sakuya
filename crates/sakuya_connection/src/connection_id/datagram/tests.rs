//! Choosing a datagram's connection ID and telling the strategy of its use.

use std::{cell::RefCell, rc::Rc};

use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::connection_id::{NonEmptyCid, StatelessResetToken};
use sakuya_wire_v1::{
    frame::new_connection_id::NewConnectionIdFrame,
    transport_parameters::integer::ActiveConnectionIdLimit,
};

use super::*;
use crate::connection_id::{
    NewConnectionId, sequence_map::SequenceMapDestinationConnectionIdStrategy,
};

type Instant = u64;

/// A registrar that counts the registrations it made and keeps alive.
#[derive(Debug, Default)]
struct Registrar(Rc<RefCell<usize>>);

#[derive(Debug)]
struct Registration(Rc<RefCell<usize>>);

impl Drop for Registration {
    fn drop(&mut self) {
        *self.0.borrow_mut() -= 1;
    }
}

impl ResetTokenRegistrar for Registrar {
    type Registration = Registration;

    fn register(&mut self, _token: StatelessResetToken) -> Registration {
        *self.0.borrow_mut() += 1;
        Registration(Rc::clone(&self.0))
    }
}

type Strategy = SequenceMapDestinationConnectionIdStrategy<u8, Registrar>;
type Chosen = DatagramConnectionId<Strategy, Registrar, u8, Instant>;

fn cid(sequence: u8) -> ConnectionId {
    ConnectionId::new(&[sequence + 1; 4]).unwrap()
}

/// A strategy with the connection IDs numbered 0 and 1.
fn strategy() -> Strategy {
    let mut strategy = crate::connection_id::sequence_map::started(
        cid(0),
        Some(StatelessResetToken::new([1; 16])),
        ActiveConnectionIdLimit::new(VarInt::from(4u8)).unwrap(),
        8,
    );
    let frame = NewConnectionIdFrame::new(
        VarIntField::shortest(VarInt::from(1u8)),
        VarIntField::shortest(VarInt::from(0u8)),
        NonEmptyCid::new(cid(1)).unwrap(),
        StatelessResetToken::new([2; 16]),
    )
    .unwrap();
    DestinationConnectionIdStrategy::<u8, Instant, Registrar>::on_new_connection_id(
        &mut strategy,
        NewConnectionId::from(&frame),
    )
    .unwrap();
    assert_eq!(
        DestinationConnectionIdStrategy::<u8, Instant, Registrar>::waiting_retirements(&strategy)
            .count(),
        0,
        "nothing is retired prior to 0"
    );
    strategy
}

fn offered(strategy: &Strategy, link_path: u8) -> Vec<u64> {
    DestinationConnectionIdStrategy::<u8, Instant, Registrar>::offer(strategy, &link_path)
        .map(|offered| offered.sequence)
        .collect()
}

#[test]
fn chooses_the_first_offered_that_fits() {
    let strategy = strategy();
    let chosen = Chosen::choose_first(&strategy, &1, |offered| offered.sequence == 1).unwrap();
    assert_eq!(
        chosen.offered(),
        OfferedConnectionId {
            sequence: 1,
            id: cid(1)
        }
    );
    assert_eq!(chosen.connection_id(), cid(1));

    let mut tried = Vec::new();
    let none = Chosen::choose_first(&strategy, &1, |offered| {
        tried.push(offered.sequence);
        false
    });
    assert!(none.is_none());
    assert_eq!(tried, [0, 1]);
}

#[test]
fn a_used_connection_id_is_bound_and_registered() {
    let mut strategy = strategy();
    let mut registrar = Registrar::default();
    let chosen = Chosen::choose_first(&strategy, &1, |_| true).unwrap();
    chosen.used(&mut strategy, &mut registrar, &1, 1200);
    assert_eq!(*registrar.0.borrow(), 1);
    assert_eq!(offered(&strategy, 2), [1]);
}

#[test]
fn the_strategy_is_free_between_the_choice_and_the_use() {
    let mut strategy = strategy();
    let mut registrar = Registrar::default();
    let chosen = Chosen::choose_first(&strategy, &1, |_| true).unwrap();
    // told of another event while the datagram is written
    DestinationConnectionIdStrategy::<u8, Instant, Registrar>::on_link_path_added(
        &mut strategy,
        &2,
        true,
    );
    chosen.used(&mut strategy, &mut registrar, &1, 1200);
    assert_eq!(*registrar.0.borrow(), 1);
}

#[test]
fn a_connection_id_dropped_unused_leaves_no_trace() {
    let strategy = strategy();
    // Chosen for a datagram that stays empty, then dropped: the strategy,
    // only read by the choice, binds nothing to the link path.
    assert!(Chosen::choose_first(&strategy, &1, |_| true).is_some());
    assert_eq!(offered(&strategy, 2), [0, 1]);
}

fn kept(strategy: &Strategy, link_path: u8, active: Option<u8>) -> Option<u64> {
    kept_for_active::<_, Registrar, _, Instant>(strategy, &link_path, active.as_ref())
}

#[test]
fn only_the_last_connection_id_is_kept_for_the_active_link_path() {
    let mut strategy = strategy();
    let mut registrar = Registrar::default();
    assert_eq!(kept(&strategy, 2, Some(1)), None, "there are two");

    let first = Chosen::choose_first(&strategy, &3, |_| true).unwrap();
    first.used(&mut strategy, &mut registrar, &3, 1200);
    assert_eq!(kept(&strategy, 2, Some(1)), Some(1));
    assert_eq!(kept(&strategy, 1, Some(1)), None, "it is the active one");
    assert_eq!(kept(&strategy, 2, None), None, "none is active");

    let last = Chosen::choose_first(&strategy, &2, |_| true).unwrap();
    last.used(&mut strategy, &mut registrar, &2, 1200);
    assert_eq!(kept(&strategy, 2, Some(1)), None, "none is left to keep");
}

// The peer's address alone changed: one connection ID is in use at both.
#[test]
fn the_last_connection_id_is_not_kept_from_a_link_path_bound_to_it() {
    let mut strategy = strategy();
    let mut registrar = Registrar::default();
    for link_path in [3, 1] {
        let chosen = Chosen::choose_first(&strategy, &link_path, |_| true).unwrap();
        chosen.used(&mut strategy, &mut registrar, &link_path, 1200);
    }
    assert_eq!(kept(&strategy, 2, Some(1)), Some(1));
    DestinationConnectionIdStrategy::<u8, Instant, Registrar>::on_peer_address_changed(
        &mut strategy,
        &2,
        &1,
    );
    assert_eq!(kept(&strategy, 2, Some(1)), None);
    assert_eq!(kept(&strategy, 1, Some(2)), None, "nor the other way");
    assert_eq!(kept(&strategy, 3, Some(1)), Some(1));
}

#[test]
fn a_zero_length_connection_id_is_kept_for_no_link_path() {
    let strategy: Strategy = crate::connection_id::sequence_map::started(
        ConnectionId::EMPTY,
        None,
        ActiveConnectionIdLimit::new(VarInt::from(4u8)).unwrap(),
        8,
    );
    assert_eq!(kept(&strategy, 2, Some(1)), None);
}
