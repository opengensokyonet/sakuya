//! Thread-local handshake controls and observations used by the test harnesses.

use std::{
    cell::{Cell, RefCell},
    task::Waker,
    time::Duration,
};

use bytes::Bytes;
use sakuya_connection::role::LinkPathRole;
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_v1::connection::ImmediateClose;
use sakuya_wire_v1::role::Role;

thread_local! {
    /// What each side's watch noted last: the server's first.
    pub static NOTED: RefCell<[Noted; 2]> = RefCell::new([Noted::default(), Noted::default()]);
    /// The token the client of the next run starts with; empty for none.
    pub static CLIENT_TOKEN: RefCell<Bytes> = const { RefCell::new(Bytes::new()) };
    /// How many of the first datagrams the client of the next run sends
    /// the link loses, as the network would: they are sent and never
    /// arrive.
    pub static CLIENT_DATAGRAMS_LOST: Cell<usize> = const { Cell::new(0) };
    /// The datagrams the client of the next run sends that the link loses
    /// besides those, by their index among all it sends.
    pub static CLIENT_DATAGRAMS_LOST_AT: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    /// How many of the first datagrams the server of the next run sends
    /// the link loses.
    pub static SERVER_DATAGRAMS_LOST: Cell<usize> = const { Cell::new(0) };
    /// For how many milliseconds the link of the next run holds the
    /// datagrams that arrive before the server's connection is made.
    pub static FIRST_FLIGHT_DELAY_MS: Cell<u64> = const { Cell::new(0) };
    /// Whether the server of the next run reads its first flight before
    /// its connection is made, as an endpoint that decides first does.
    pub static SERVER_READS_FIRST: Cell<bool> = const { Cell::new(false) };
    /// Whether the endpoint of the next run's server validated the
    /// client's address before the connection, as a Retry would: the
    /// anti-amplification limit does not hold the server back.
    pub static SERVER_ADDRESS_VALIDATED: Cell<bool> = const { Cell::new(false) };
}

/// What the watch of one side noted.
#[derive(Debug, Default, Clone)]
pub struct Noted {
    /// Whether the handshake was confirmed.
    pub confirmed: bool,
    /// The Initial keys, as shown by the connection.
    pub initial_keys: String,
    /// The Handshake keys, as shown by the connection.
    pub handshake_keys: String,
    /// The record of why the connection closed, as it shows.
    pub record: Option<String>,
    /// The alert this side's handshake failed with.
    pub alert: Option<u8>,
    /// The close the peer sent.
    pub peer_close: Option<ImmediateClose>,
    /// What only this side has, as it shows.
    pub own: String,
    /// The exporter the connection keeps, as it shows.
    pub exporter: String,
    /// The packet number spaces the logical path keeps.
    pub spaces: Vec<PacketNumberSpaceKind>,
    /// Whether the established layer was built with its stream set.
    pub streams: bool,
    /// How many of this side's connection IDs the logical path's local
    /// connection ID strategy keeps active.
    pub local_connection_ids: usize,
    /// How many of the peer's connection IDs the logical path's destination
    /// connection ID strategy offers for its first link path.
    pub offered_connection_ids: usize,
}

/// The server and client slots in the fixture state.
pub fn index(role: Role) -> usize {
    match role {
        Role::Server => 0,
        Role::Client => 1,
    }
}

/// Read the last observations for this side.
pub fn noted(role: Role) -> Noted {
    NOTED.with(|n| n.borrow()[index(role)].clone())
}

/// Update the observations for this side.
pub fn note(role: Role, change: impl FnOnce(&mut Noted)) {
    NOTED.with(|n| change(&mut n.borrow_mut()[index(role)]));
}

/// The role a link path takes, as of the instant it takes it.
type RoleAt = fn(Duration) -> LinkPathRole<Duration>;

thread_local! {
    /// The role the client's link path takes at the start of the next
    /// poll.
    static CLIENT_ROLE: core::cell::Cell<Option<RoleAt>> =
        const { core::cell::Cell::new(None) };
}

/// Let the client's link path take the role `role` gives at the start
/// of its connection's next poll: as if the connection moved it to
/// another role and back, which the tests' link cannot make happen.
pub fn set_client_role(role: RoleAt) {
    CLIENT_ROLE.with(|next| next.set(Some(role)));
    wake_client_setter();
}

thread_local! {
    /// Whether the client's connection panics at the start of its next
    /// poll.
    static CLIENT_PANICS: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    /// The waker of the client's role setter, which runs only once it
    /// is called.
    static CLIENT_SETTER: core::cell::RefCell<Option<Waker>> =
        const { core::cell::RefCell::new(None) };
}

/// Wake the client's role setter, so that it runs at the start of the
/// next poll.
fn wake_client_setter() {
    CLIENT_SETTER.with(|waker| {
        if let Some(waker) = waker.borrow().as_ref() {
            waker.wake_by_ref();
        }
    });
}

/// Let the client's connection panic at the start of its next poll, in
/// the link path's call before the calls: a panic that unwinds through
/// the driver, which the harness catches before it drops the driver.
pub fn panic_client() {
    CLIENT_PANICS.with(|next| next.set(true));
    wake_client_setter();
}

/// Register the client's waker and apply the harness control for this poll.
///
/// # Panics
///
/// Deliberately panics if the harness requested a panic in the client's poll.
pub fn client_poll(waker: &Waker) -> Option<RoleAt> {
    CLIENT_SETTER.with(|setter| *setter.borrow_mut() = Some(waker.clone()));
    if CLIENT_PANICS.with(Cell::take) {
        panic!("the test's panic in the client's poll");
    }
    CLIENT_ROLE.with(Cell::take)
}
