//! Checks of a destination connection ID strategy against the contract the
//! protocol sets for it.
//!
//! Each check builds a fresh strategy, feeds it a fixed script of events
//! and panics with a message when the strategy breaks the contract, so a
//! test of any implementation calls them directly. The strategy is built by
//! a closure from the peer's handshake connection ID (sequence number 0),
//! its reset token, and this side's `active_connection_id_limit`; the
//! checks register tokens through a [`RecordingResetTokenRegistrar`], so
//! the strategy must accept that registrar. Link paths are the two
//! distinct identities the caller passes.
//!
//! Connection IDs are chosen as the sending call chooses them, through
//! [`DatagramConnectionId::choose_first`] with the first offered one, and
//! a use is reported through [`DatagramConnectionId::used`]. The checks of
//! retirement read the retirements waiting to be sent
//! ([`DestinationConnectionIdStrategy::waiting_retirements`]) and write
//! their frames as the sending call would, into a packet of their own; they
//! take a strategy that writes the RETIRE_CONNECTION_ID frames of QUIC
//! version 1.
#![warn(missing_docs)]

use sakuya_wire_v1::frame::write::FlightClass;
use std::{
    cell::RefCell,
    marker::PhantomData,
    rc::Rc,
    sync::{Arc, Mutex, PoisonError},
};

use bytes::BytesMut;

use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken};
use sakuya_wire_v1::frame::{FrameRun, set::Frames};
use sakuya_wire_v1::{
    frame::new_connection_id::NewConnectionIdFrame, transport_error::TransportErrorCode,
    transport_parameters::integer::ActiveConnectionIdLimit,
};

use nitori_hetero::{List, sum::Sum1};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind, send_journals::PacketSendAttempt,
};
use sakuya_wire_v1::packet_number::PacketNumber;

use sakuya_connection::{
    connection_id::{
        DestinationConnectionIdStrategy, NewConnectionId, OfferedConnectionId,
        datagram::DatagramConnectionId, reset_token::ResetTokenRegistrar,
    },
    frame_source::FrameSource,
    v1::send::RetireConnectionIdSummary,
    write::{NotLast, OpenPacket, PacketWriting, Supplied},
};

// ---- writing the retirements ----

/// The summary of the frames the checks write: a RETIRE_CONNECTION_ID
/// frame's, in a sum as a composition's.
type CheckSummary = Sum1<Sum1<RetireConnectionIdSummary>>;

/// Reads each frame from its own range of the packet as its summary arrives.
#[derive(Debug, Default)]
struct CheckWriter {
    buffer: BytesMut,
    offset: usize,
    written: Rc<RefCell<Vec<u64>>>,
}

impl PacketWriting for CheckWriter {
    type Attempt = NoAttempt;
    type FillToken = ();

    fn room(&self, _: FlightClass) -> usize {
        usize::MAX
    }

    fn buffer(&mut self) -> &mut BytesMut {
        &mut self.buffer
    }

    fn buffer_len(&self) -> usize {
        self.buffer.len()
    }

    fn frame_written(&mut self, summary: CheckSummary, _: bool, _: bool, _: bool) {
        let bytes = &self.buffer[self.offset..];
        let mut frames = Frames::new(bytes, PhantomData::<List![sakuya_wire_v1::Part]>);
        let run = frames
            .next()
            .expect("a retirement frame")
            .expect("a valid v1 frame");
        let FrameRun::RetireConnectionId(frame) = run.extract() else {
            panic!("expected RETIRE_CONNECTION_ID");
        };
        let encoded = u64::from(frame.sequence_number().get());
        assert!(frames.next().is_none(), "trailing bytes after retirement");
        self.offset = self.buffer.len();
        let sequence = summary.extract().extract().sequence;
        assert_eq!(
            encoded, sequence,
            "encoded retirement differs from its summary"
        );
        self.written.borrow_mut().push(sequence);
    }

    fn close(&mut self) {}

    fn conclude(&mut self, _: bool) {}
}

/// The send attempt of [`CheckWriter`]: nothing reads it.
#[derive(Debug)]
enum NoAttempt {}

impl PacketSendAttempt for NoAttempt {
    type Summary = CheckSummary;
    type Sealed = ();

    fn packet_number(&self) -> PacketNumber {
        match *self {}
    }

    fn record_frame(&mut self, _: CheckSummary, _: bool, _: bool) {
        match *self {}
    }

    fn seal(self, _: usize, _: bool, _: sakuya_link::EcnMarking) -> Option<()> {
        match self {}
    }
}

fn waiting<I, Id, S>(strategy: &S) -> Vec<u64>
where
    S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
{
    let mut waiting: Vec<_> = strategy
        .waiting_retirements()
        .map(|item| item.sequence())
        .collect();
    waiting.sort_unstable();
    assert!(
        waiting.windows(2).all(|pair| pair[0] != pair[1]),
        "duplicate waiting retirement: {waiting:?}"
    );
    waiting
}

/// Each waiting item produces exactly one matching frame and summary.
fn write_waiting<I, Id, S>(strategy: &mut S) -> Vec<u64>
where
    S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>
        + for<'a> FrameSource<Item<'a> = u64, Summary = RetireConnectionIdSummary>,
{
    let waiting_before = waiting(strategy);
    let written = Rc::default();
    let mut packet = OpenPacket::<CheckWriter, S::Class, NotLast>::new(
        CheckWriter {
            written: Rc::clone(&written),
            ..CheckWriter::default()
        },
        &(),
    );
    for &sequence in &waiting_before {
        packet = match strategy.supply(sequence, packet) {
            Supplied::Open(packet) => packet,
            Supplied::Closed(_) => panic!("a RETIRE_CONNECTION_ID frame closed its packet"),
        };
        assert_eq!(
            *written.borrow(),
            [sequence],
            "retirement summary differs from waiting item"
        );
        written.borrow_mut().clear();
    }
    assert!(
        waiting(strategy).is_empty(),
        "a retirement written still waits"
    );
    waiting_before
}

/// A registrar that records which tokens are registered through it and not
/// yet revoked.
#[derive(Debug, Default)]
pub struct RecordingResetTokenRegistrar {
    live: Arc<Mutex<Vec<StatelessResetToken>>>,
}

impl RecordingResetTokenRegistrar {
    /// A registrar with nothing registered.
    pub fn new() -> Self {
        Self::default()
    }

    fn count(&self) -> usize {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Whether `token` is registered through this registrar.
    pub fn is_registered(&self, token: StatelessResetToken) -> bool {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&token)
    }
}

impl ResetTokenRegistrar for RecordingResetTokenRegistrar {
    type Registration = RecordedResetTokenRegistration;

    fn register(&mut self, token: StatelessResetToken) -> RecordedResetTokenRegistration {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(token);
        RecordedResetTokenRegistration {
            live: Arc::clone(&self.live),
            token,
        }
    }
}

/// One token registered through a [`RecordingResetTokenRegistrar`];
/// dropping it revokes that registration.
#[derive(Debug)]
#[must_use = "dropping the registration revokes the reset token"]
pub struct RecordedResetTokenRegistration {
    live: Arc<Mutex<Vec<StatelessResetToken>>>,
    token: StatelessResetToken,
}

impl Drop for RecordedResetTokenRegistration {
    fn drop(&mut self) {
        let mut live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(position) = live.iter().position(|token| *token == self.token) {
            live.remove(position);
        }
    }
}

/// The connection ID the scripts give the sequence number `sequence`.
pub fn connection_id(sequence: u8) -> ConnectionId {
    ConnectionId::new(&[sequence.wrapping_add(0x10); 8])
        .expect("eight bytes are within the version 1 limit")
}

/// The reset token the scripts give the sequence number `sequence`.
pub fn reset_token(sequence: u8) -> StatelessResetToken {
    StatelessResetToken::new([sequence.wrapping_add(0x80); StatelessResetToken::LEN])
}

/// The scripts' connection ID with `sequence`, issued in a
/// NEW_CONNECTION_ID frame retiring prior to `retire_prior_to`.
///
/// # Panics
///
/// Panics if `retire_prior_to` exceeds `sequence`.
pub fn new_connection_id(sequence: u8, retire_prior_to: u8) -> NewConnectionId {
    let id =
        NonEmptyCid::new(connection_id(sequence)).expect("script connection IDs are not empty");
    let frame = NewConnectionIdFrame::new(
        VarIntField::shortest(VarInt::from(sequence)),
        VarIntField::shortest(VarInt::from(retire_prior_to)),
        id,
        reset_token(sequence),
    )
    .expect("scripts retire prior to at most the sequence number");
    NewConnectionId::from(&frame)
}

fn limit(value: u8) -> ActiveConnectionIdLimit {
    ActiveConnectionIdLimit::new(VarInt::from(value)).expect("scripts use limits of at least 2")
}

/// Only query paths between their addition and removal. The script knows
/// the IDs issued by the peer independently of what the strategy offers.
struct Script<'a, Id> {
    paths: Vec<&'a Id>,
    issued: Vec<OfferedConnectionId>,
}

#[derive(PartialEq)]
struct Snapshot {
    offers: Vec<Vec<OfferedConnectionId>>,
    waiting: Vec<u64>,
    has_deadline: bool,
}

impl<'a, Id> Script<'a, Id> {
    fn new(handshake: ConnectionId) -> Self {
        Self {
            paths: Vec::new(),
            issued: vec![OfferedConnectionId {
                sequence: 0,
                id: handshake,
            }],
        }
    }

    fn offer<I, S>(&self, strategy: &S, path: &Id) -> Vec<OfferedConnectionId>
    where
        S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    {
        let offered: Vec<_> = strategy.offer(path).collect();
        for (index, item) in offered.iter().enumerate() {
            assert!(
                self.issued.contains(item),
                "not an issued connection ID: {item:?}"
            );
            assert!(
                !offered[..index].contains(item),
                "duplicate offer: {item:?}"
            );
        }
        assert_eq!(
            strategy.shortest_offered_len(path),
            offered.iter().map(|item| item.id.len()).min(),
            "the shortest length offered is that of the offer"
        );
        offered
    }

    fn snapshot<I, S>(&self, strategy: &S) -> Snapshot
    where
        S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    {
        let snapshot = Snapshot {
            offers: self
                .paths
                .iter()
                .map(|path| self.offer(strategy, path))
                .collect(),
            waiting: waiting(strategy),
            // The public checks do not require I: PartialEq.
            has_deadline: strategy.next_deadline().is_some(),
        };
        for item in snapshot.offers.iter().flatten() {
            assert!(
                !snapshot.waiting.contains(&item.sequence),
                "connection ID {} is offered while waiting for retirement",
                item.sequence
            );
        }
        snapshot
    }

    fn event<I, S>(&self, strategy: &mut S, apply: impl FnOnce(&mut S) -> bool)
    where
        S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    {
        let before = self.snapshot(strategy);
        let changed = apply(strategy);
        let after = self.snapshot(strategy);
        assert!(
            changed || before == after,
            "strategy reported no change despite changed queries"
        );
    }

    fn add<I, S>(&mut self, strategy: &mut S, path: &'a Id, switched: bool)
    where
        S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    {
        self.event(strategy, |s| s.on_link_path_added(path, switched));
        self.paths.push(path);
        self.snapshot(strategy);
    }

    fn end_first<I, S>(&mut self, strategy: &mut S)
    where
        S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    {
        let path = self.paths.remove(0);
        self.event(strategy, |s| s.on_link_path_ended(path));
    }

    fn accept<I, S>(&mut self, strategy: &mut S, issued: NewConnectionId)
    where
        S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    {
        let item = OfferedConnectionId {
            sequence: issued.sequence(),
            id: issued.id().get(),
        };
        if !self.issued.contains(&item) {
            self.issued.push(item);
        }
        self.event(strategy, |s| {
            s.on_new_connection_id(issued)
                .unwrap_or_else(|error| panic!("a valid NEW_CONNECTION_ID was rejected: {error}"))
        });
    }

    fn send<I, S>(
        &self,
        strategy: &mut S,
        registrar: &mut RecordingResetTokenRegistrar,
        path: &Id,
        fits: impl FnMut(&OfferedConnectionId) -> bool,
    ) -> OfferedConnectionId
    where
        S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    {
        let chosen = DatagramConnectionId::<S, RecordingResetTokenRegistrar, Id, I>::choose_first(
            strategy, path, fits,
        )
        .expect("the strategy offers a connection ID");
        let offered = chosen.offered();
        assert!(
            self.issued.contains(&offered),
            "not an issued connection ID: {offered:?}"
        );
        self.event(strategy, |s| chosen.used(s, registrar, path, 1200));
        offered
    }
}

fn reject<I, Id, S>(strategy: &mut S, issued: NewConnectionId) -> TransportErrorCode
where
    S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
{
    match strategy.on_new_connection_id(issued) {
        Ok(_) => panic!("a violating NEW_CONNECTION_ID was accepted: {issued:?}"),
        Err(error) => error.transport_error_code(),
    }
}

/// More active connection IDs than `active_connection_id_limit` after a
/// NEW_CONNECTION_ID frame is a CONNECTION_ID_LIMIT_ERROR; the limit is
/// checked after the frame's Retire Prior To retired what it passes
/// (RFC 9000 §5.1.1, §5.1.2).
///
/// # Panics
///
/// Panics when the strategy breaks the contract.
pub fn check_active_connection_id_limit<I, Id, S, New>(new: New)
where
    S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    New: Fn(ConnectionId, Option<StatelessResetToken>, ActiveConnectionIdLimit) -> S,
{
    let mut strategy = new(connection_id(0), Some(reset_token(0)), limit(2));
    let mut script = Script::<Id>::new(connection_id(0));
    script.accept(&mut strategy, new_connection_id(1, 0));
    assert_eq!(
        reject(&mut strategy, new_connection_id(2, 0)),
        TransportErrorCode::CONNECTION_ID_LIMIT_ERROR,
        "a third active connection ID exceeds a limit of 2"
    );

    let mut strategy = new(connection_id(0), Some(reset_token(0)), limit(2));
    let mut script = Script::<Id>::new(connection_id(0));
    script.accept(&mut strategy, new_connection_id(1, 0));
    script.accept(&mut strategy, new_connection_id(2, 1));
    script.accept(&mut strategy, new_connection_id(3, 3));
}

/// A repeated NEW_CONNECTION_ID frame is no violation and adds nothing
/// (RFC 9000 §19.15).
///
/// # Panics
///
/// Panics when the strategy breaks the contract.
pub fn check_repeated_new_connection_id<I, Id, S, New>(new: New, link_path: Id)
where
    S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    New: Fn(ConnectionId, Option<StatelessResetToken>, ActiveConnectionIdLimit) -> S,
{
    let mut strategy = new(connection_id(0), Some(reset_token(0)), limit(3));
    let mut script = Script::new(connection_id(0));
    script.add(&mut strategy, &link_path, false);
    script.accept(&mut strategy, new_connection_id(1, 0));
    let mut before = script.offer(&strategy, &link_path);
    let waiting_before = waiting(&strategy);
    script.accept(&mut strategy, new_connection_id(1, 0));
    let mut after = script.offer(&strategy, &link_path);
    before.sort_unstable_by_key(|item| item.sequence);
    after.sort_unstable_by_key(|item| item.sequence);
    assert_eq!(before, after, "a repeated frame changed the offered IDs");
    assert_eq!(
        waiting(&strategy),
        waiting_before,
        "a repeated frame changed the waiting retirements"
    );
    // The repeated frame did not consume the last slot.
    script.accept(&mut strategy, new_connection_id(2, 0));
}

/// With a zero-length handshake connection ID, any NEW_CONNECTION_ID frame
/// is a PROTOCOL_VIOLATION (RFC 9000 §19.15).
///
/// # Panics
///
/// Panics when the strategy breaks the contract.
pub fn check_zero_length_rejects_new_connection_id<I, Id, S, New>(new: New)
where
    S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    New: Fn(ConnectionId, Option<StatelessResetToken>, ActiveConnectionIdLimit) -> S,
{
    let mut strategy = new(ConnectionId::EMPTY, None, limit(2));
    assert_eq!(
        reject(&mut strategy, new_connection_id(1, 0)),
        TransportErrorCode::PROTOCOL_VIOLATION
    );
}

/// Once Retire Prior To passes a connection ID, it leaves every offer and
/// its token registration is revoked (RFC 9000 §5.1.2, §10.3.1).
///
/// # Panics
///
/// Panics when the strategy breaks the contract.
pub fn check_retire_prior_to_leaves_offers<I, Id, S, New>(new: New, link_paths: [Id; 2])
where
    S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    New: Fn(ConnectionId, Option<StatelessResetToken>, ActiveConnectionIdLimit) -> S,
{
    let [first, second] = link_paths;
    let mut registrar = RecordingResetTokenRegistrar::new();
    let mut strategy = new(connection_id(0), Some(reset_token(0)), limit(4));
    let mut script = Script::<Id>::new(connection_id(0));
    script.add(&mut strategy, &first, false);
    script.accept(&mut strategy, new_connection_id(1, 0));
    script.accept(&mut strategy, new_connection_id(2, 0));
    let used = script.send(&mut strategy, &mut registrar, &first, |_| true);
    let used_sequence =
        u8::try_from(used.sequence).expect("the script has sequence numbers below 3");

    script.add(&mut strategy, &second, true);
    script.accept(&mut strategy, new_connection_id(9, used_sequence + 1));
    for link_path in [&first, &second] {
        let offered = script.offer(&strategy, link_path);
        assert!(
            offered
                .iter()
                .all(|item| item.sequence > used.sequence && item.id != used.id),
            "connection IDs below Retire Prior To {} are still offered: {offered:?}",
            used_sequence + 1
        );
    }
    assert!(
        !registrar.is_registered(reset_token(used_sequence)),
        "the token of a retired connection ID is still registered"
    );

    // Sequence 1 arrives for the first time after the retirement line advanced.
    let mut strategy = new(connection_id(0), Some(reset_token(0)), limit(4));
    let mut script = Script::new(connection_id(0));
    script.add(&mut strategy, &first, false);
    script.accept(&mut strategy, new_connection_id(3, 3));
    script.accept(&mut strategy, new_connection_id(1, 0));
    assert!(
        script
            .offer(&strategy, &first)
            .iter()
            .all(|item| item.sequence == 3),
        "a late ID below Retire Prior To was offered"
    );
}

/// A connection ID used on one link path is never offered for another,
/// whose peer switched connection IDs (RFC 9000 §9.5).
///
/// # Panics
///
/// Panics when the strategy breaks the contract.
pub fn check_no_reuse_across_link_paths<I, Id, S, New>(new: New, link_paths: [Id; 2])
where
    S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    New: Fn(ConnectionId, Option<StatelessResetToken>, ActiveConnectionIdLimit) -> S,
{
    let [first, second] = link_paths;
    let mut first_registrar = RecordingResetTokenRegistrar::new();
    let mut second_registrar = RecordingResetTokenRegistrar::new();
    // With just the handshake ID, a second path cannot send yet.
    let short = ConnectionId::new(&[0xaa; 4]).expect("four bytes fit");
    let mut strategy = new(short, Some(reset_token(0)), limit(3));
    let mut script = Script::new(short);
    script.add(&mut strategy, &first, false);
    script.add(&mut strategy, &second, true);
    script.send(&mut strategy, &mut first_registrar, &first, |_| true);
    assert!(script.offer(&strategy, &second).is_empty());
    script.accept(&mut strategy, new_connection_id(1, 0));
    drop(strategy);

    let mut strategy = new(connection_id(0), Some(reset_token(0)), limit(4));
    let mut script = Script::<Id>::new(connection_id(0));
    script.add(&mut strategy, &first, false);
    script.accept(&mut strategy, new_connection_id(1, 0));
    script.accept(&mut strategy, new_connection_id(2, 0));
    script.accept(&mut strategy, new_connection_id(3, 0));

    let on_first = script.send(&mut strategy, &mut first_registrar, &first, |_| true);
    script.add(&mut strategy, &second, true);
    let offered = script.offer(&strategy, &second);
    assert!(
        offered
            .iter()
            .all(|item| item.sequence != on_first.sequence && item.id != on_first.id),
        "connection ID {} used on one link path is offered for another: {offered:?}",
        on_first.sequence
    );
    let on_second = script.send(&mut strategy, &mut second_registrar, &second, |_| true);
    let offered = script.offer(&strategy, &first);
    assert!(
        offered
            .iter()
            .all(|item| item.sequence != on_second.sequence && item.id != on_second.id),
        "connection ID {} used on one link path is offered for another: {offered:?}",
        on_second.sequence
    );
}

/// When the peer's address alone changed, its connection ID may stay in use
/// (RFC 9000 §9.5). A strategy that offers it at the new address says that
/// it is bound there too, and retires it once neither link path is left, not
/// before; the token's registration for a link path goes with that link
/// path. One that does not offer it passes, as long as it does not say that
/// a connection ID never used is bound.
///
/// # Panics
///
/// Panics when the strategy breaks the contract.
pub fn check_change_of_peer_address_alone<I, Id, S, New>(new: New, link_paths: [Id; 2])
where
    S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>
        + for<'a> FrameSource<Item<'a> = u64, Summary = RetireConnectionIdSummary>,
    New: Fn(ConnectionId, Option<StatelessResetToken>, ActiveConnectionIdLimit) -> S,
{
    let [first, second] = link_paths;
    for retire_both in [false, true] {
        let mut first_registrar = RecordingResetTokenRegistrar::new();
        let mut second_registrar = RecordingResetTokenRegistrar::new();
        let mut strategy = new(connection_id(0), Some(reset_token(0)), limit(2));
        let mut script = Script::<Id>::new(connection_id(0));
        script.add(&mut strategy, &first, false);
        script.accept(&mut strategy, new_connection_id(1, 0));
        let kept = script
            .send(&mut strategy, &mut first_registrar, &first, |_| true)
            .sequence;

        script.add(&mut strategy, &second, false);
        script.event(&mut strategy, |s| {
            s.on_peer_address_changed(&second, &first)
        });
        // Sakuya keeps the last connection ID offered for the active link path
        // from one it is not bound to; told that it is, it would let that one
        // take it away.
        let unused = 1 - kept;
        for link_path in [&first, &second] {
            assert!(
                !strategy.is_bound(unused, link_path),
                "connection ID {unused} is said to be bound to a link path though it was never used"
            );
        }
        assert_eq!(second_registrar.count(), 0);
        let token = reset_token(u8::try_from(kept).expect("below 2"));
        for attempt in 0..2 {
            if !script
                .offer(&strategy, &second)
                .iter()
                .any(|item| item.sequence == kept)
            {
                if attempt == 0 {
                    return;
                }
                // The first use can change the offer for the next datagram.
                break;
            }
            assert!(
                strategy.is_bound(kept, &second),
                "connection ID {kept} is offered at the peer's new address and not said to be bound there"
            );
            script.send(&mut strategy, &mut second_registrar, &second, |item| {
                item.sequence == kept
            });
            assert_eq!(second_registrar.count(), 1, "register only once per path");
            assert!(second_registrar.is_registered(token));
        }
        assert_eq!(first_registrar.count(), 1);

        assert!(first_registrar.is_registered(token));
        if retire_both {
            script.accept(&mut strategy, new_connection_id(2, 2));
            for path in &script.paths {
                let offered = script.offer(&strategy, path);
                assert!(
                    offered.iter().all(|item| item.sequence >= 2),
                    "connection IDs below Retire Prior To 2 are still offered: {offered:?}"
                );
            }
            assert_eq!(first_registrar.count(), 0);
            assert_eq!(second_registrar.count(), 0);
            assert_eq!(write_waiting(&mut strategy), [0, 1]);
            continue;
        }

        script.end_first(&mut strategy);
        assert!(
            strategy.is_bound(kept, &second),
            "connection ID {kept} lost its binding at the address still in use"
        );
        assert!(
            !write_waiting(&mut strategy).contains(&kept),
            "connection ID {kept} is retired while it is in use at another address"
        );
        assert_eq!(
            first_registrar.count(),
            0,
            "the registration of a link path outlives it"
        );
        assert_eq!(second_registrar.count(), 1, "register only once per path");
        assert!(
            second_registrar.is_registered(token),
            "ending one link path revoked the registration of another"
        );
        script.end_first(&mut strategy);
        assert_eq!(first_registrar.count(), 0);
        assert_eq!(
            second_registrar.count(),
            0,
            "the last link path left a registration"
        );
        assert!(
            write_waiting(&mut strategy).contains(&kept),
            "connection ID {kept} is not retired though it is in use nowhere"
        );
    }
}

/// A token is registered only once its connection ID was used: offering
/// it, or choosing it for a datagram that stays empty, registers nothing
/// (RFC 9000 §10.3.1).
///
/// # Panics
///
/// Panics when the strategy breaks the contract.
pub fn check_token_registered_after_use<I, Id, S, New>(new: New, link_path: Id)
where
    S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    New: Fn(ConnectionId, Option<StatelessResetToken>, ActiveConnectionIdLimit) -> S,
{
    let mut registrar = RecordingResetTokenRegistrar::new();
    let mut strategy = new(connection_id(0), Some(reset_token(0)), limit(3));
    let mut script = Script::<Id>::new(connection_id(0));
    script.add(&mut strategy, &link_path, false);
    script.accept(&mut strategy, new_connection_id(1, 0));
    script.accept(&mut strategy, new_connection_id(2, 0));

    script.offer(&strategy, &link_path);
    // Chosen for a datagram that stays empty: dropped unused.
    let _ = DatagramConnectionId::<S, RecordingResetTokenRegistrar, Id, I>::choose_first(
        &strategy,
        &link_path,
        |_| true,
    );
    assert!(
        !(0..3).any(|sequence| registrar.is_registered(reset_token(sequence))),
        "a token is registered before its connection ID was used"
    );

    let used = script.send(&mut strategy, &mut registrar, &link_path, |_| true);
    let used_sequence =
        u8::try_from(used.sequence).expect("the script has sequence numbers below 3");
    assert!(
        registrar.is_registered(reset_token(used_sequence)),
        "the token of a used connection ID is not registered"
    );
}

/// The registration of a used connection ID's token is revoked when its
/// link path ends (RFC 9000 §10.3.1).
///
/// # Panics
///
/// Panics when the strategy breaks the contract.
pub fn check_link_path_end_revokes<I, Id, S, New>(new: New, link_paths: [Id; 2])
where
    S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>,
    New: Fn(ConnectionId, Option<StatelessResetToken>, ActiveConnectionIdLimit) -> S,
{
    let [first, second] = link_paths;
    let mut first_registrar = RecordingResetTokenRegistrar::new();
    let mut second_registrar = RecordingResetTokenRegistrar::new();
    let mut strategy = new(connection_id(0), Some(reset_token(0)), limit(3));
    let mut script = Script::<Id>::new(connection_id(0));
    script.add(&mut strategy, &first, false);
    script.accept(&mut strategy, new_connection_id(1, 0));
    script.accept(&mut strategy, new_connection_id(2, 0));
    let on_first = script.send(&mut strategy, &mut first_registrar, &first, |_| true);
    script.add(&mut strategy, &second, true);
    let on_second = script.send(&mut strategy, &mut second_registrar, &second, |_| true);
    let first_token = reset_token(u8::try_from(on_first.sequence).expect("below 3"));
    let second_token = reset_token(u8::try_from(on_second.sequence).expect("below 3"));

    script.end_first(&mut strategy);
    assert!(
        !first_registrar.is_registered(first_token),
        "the token registered for an ended link path is still registered"
    );
    assert!(
        second_registrar.is_registered(second_token),
        "ending one link path revoked the registration of another"
    );
}

/// Every connection ID that Retire Prior To retires has its
/// RETIRE_CONNECTION_ID frame waiting to be sent once, a connection ID that
/// arrives below Retire Prior To included (RFC 9000 §5.1.2, §19.15).
///
/// # Panics
///
/// Panics when the strategy breaks the contract.
pub fn check_retire_prior_to_leaves_retirements_waiting<I, Id, S, New>(new: New)
where
    S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>
        + for<'a> FrameSource<Item<'a> = u64, Summary = RetireConnectionIdSummary>,
    New: Fn(ConnectionId, Option<StatelessResetToken>, ActiveConnectionIdLimit) -> S,
{
    let mut strategy = new(connection_id(0), Some(reset_token(0)), limit(4));
    let mut script = Script::<Id>::new(connection_id(0));
    script.accept(&mut strategy, new_connection_id(1, 0));
    script.accept(&mut strategy, new_connection_id(2, 0));
    assert_eq!(
        write_waiting(&mut strategy),
        [0u64; 0],
        "nothing is retired yet"
    );

    script.accept(&mut strategy, new_connection_id(3, 2));
    assert_eq!(
        write_waiting(&mut strategy),
        [0, 1],
        "Retire Prior To 2 retires the connection IDs numbered 0 and 1"
    );
    assert_eq!(
        write_waiting(&mut strategy),
        [0u64; 0],
        "a retirement written no longer waits"
    );
    script.accept(&mut strategy, new_connection_id(1, 0));
    let late = write_waiting(&mut strategy);
    assert!(
        late.iter().all(|&sequence| sequence == 1),
        "a connection ID below Retire Prior To is retired, and nothing else: {late:?}"
    );

    let mut strategy = new(connection_id(0), Some(reset_token(0)), limit(4));
    let mut script = Script::<Id>::new(connection_id(0));
    script.accept(&mut strategy, new_connection_id(3, 3));
    assert_eq!(write_waiting(&mut strategy), [0]);
    script.accept(&mut strategy, new_connection_id(1, 0));
    assert_eq!(
        write_waiting(&mut strategy),
        [1],
        "first arrival below Retire Prior To"
    );
}

/// A RETIRE_CONNECTION_ID frame declared lost waits to be sent again with
/// the same sequence number while its retirement waits for acknowledgment,
/// and not once a frame of it was acknowledged (RFC 9000 §13.3).
///
/// # Panics
///
/// Panics when the strategy breaks the contract.
pub fn check_lost_retirement_waits_again<I, Id, S, New>(new: New)
where
    S: DestinationConnectionIdStrategy<Id, I, RecordingResetTokenRegistrar>
        + for<'a> FrameSource<Item<'a> = u64, Summary = RetireConnectionIdSummary>,
    New: Fn(ConnectionId, Option<StatelessResetToken>, ActiveConnectionIdLimit) -> S,
{
    let space = PacketNumberSpaceKind::ApplicationData;
    let mut strategy = new(connection_id(0), Some(reset_token(0)), limit(4));
    let mut script = Script::<Id>::new(connection_id(0));
    script.accept(&mut strategy, new_connection_id(1, 0));
    script.accept(&mut strategy, new_connection_id(2, 1));
    assert_eq!(
        write_waiting(&mut strategy),
        [0],
        "the connection ID numbered 0"
    );

    let summary = RetireConnectionIdSummary { sequence: 0 };
    strategy.lost(space, &summary);
    assert_eq!(
        write_waiting(&mut strategy),
        [0],
        "a lost retirement waits again with the same sequence number"
    );
    strategy.delivered(space, summary);
    strategy.lost(space, &summary);
    assert_eq!(
        write_waiting(&mut strategy),
        [0u64; 0],
        "an acknowledged retirement does not wait again"
    );
}
