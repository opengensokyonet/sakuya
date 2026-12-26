//! Variants of the sequence map that exercise individual contract checks.

use super::*;
use sakuya_connection::{
    connection_id::{
        NewConnectionId, OfferedConnectionId,
        reset_token::ResetTokenRegistrar,
        sequence_map::supply_retire_connection_id_with,
        violation::{ActiveConnectionIdLimitExceededError, NewConnectionIdViolationError},
    },
    feedback::InjectSummary,
    frame_source::FrameSource,
    v1::send::{RetireConnectionIdIntent, RetireConnectionIdSummary},
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::frame::{retire_connection_id::RetireConnectionIdFrame, write::InFlightClass};
use strategy_checks::{RecordedResetTokenRegistration, connection_id, reset_token};

#[derive(Clone, Copy, PartialEq)]
enum Variant {
    CurrentOnly,
    NoSharing,
    WrongBytes,
    FixedLength,
    LengthWhenEmpty,
    CountDuplicates,
    DuplicateWaiting,
    WrongFrame,
    SkipLate,
    Silent,
    KeepRegistration,
}

struct Strategy {
    inner: Checked,
    variant: Variant,
    limit: ActiveConnectionIdLimit,
    received: usize,
    held: Option<RecordedResetTokenRegistration>,
}

fn factory(
    variant: Variant,
) -> impl Fn(ConnectionId, Option<StatelessResetToken>, ActiveConnectionIdLimit) -> Strategy {
    move |id, token, limit| Strategy {
        inner: new(id, token, limit),
        variant,
        limit,
        received: 0,
        held: None,
    }
}

type Registrar = RecordingResetTokenRegistrar;
use DestinationConnectionIdStrategy as Destination;

impl Destination<u8, Instant, Registrar> for Strategy {
    type Offer<'a> = std::vec::IntoIter<OfferedConnectionId>;

    fn on_handshake_connection_id(&mut self, id: ConnectionId) -> bool {
        Destination::<_, Instant, _>::on_handshake_connection_id(&mut self.inner, id)
    }

    fn offer(&self, path: &u8) -> Self::Offer<'_> {
        let mut offered: Vec<_> = Destination::<_, Instant, _>::offer(&self.inner, path).collect();
        match self.variant {
            Variant::CurrentOnly => offered.truncate(1),
            Variant::WrongBytes if *path == 2 => {
                if let Some(item) = offered.iter_mut().find(|o| o.sequence == 1) {
                    item.id = connection_id(0);
                }
            }
            _ => {}
        }
        offered.into_iter()
    }

    fn shortest_offered_len(&self, path: &u8) -> Option<usize> {
        let shortest = self.offer(path).map(|item| item.id.len()).min();
        match self.variant {
            Variant::FixedLength => shortest.map(|_| 8),
            Variant::LengthWhenEmpty => shortest.or(Some(8)),
            _ => shortest,
        }
    }

    fn on_used(&mut self, registrar: &mut Registrar, sequence: u64, path: &u8, len: usize) -> bool {
        if self.variant == Variant::KeepRegistration && *path == 2 {
            self.held.get_or_insert_with(|| {
                registrar.register(reset_token(sequence.try_into().unwrap()))
            });
            return Destination::<_, Instant, _>::on_used(
                &mut self.inner,
                &mut Registrar::new(),
                sequence,
                path,
                len,
            );
        }
        Destination::<_, Instant, _>::on_used(&mut self.inner, registrar, sequence, path, len)
    }

    fn on_new_connection_id(
        &mut self,
        issued: NewConnectionId,
    ) -> Result<bool, NewConnectionIdViolationError> {
        self.received += 1;
        if self.variant == Variant::CountDuplicates {
            ActiveConnectionIdLimitExceededError::check(1 + self.received, self.limit)?;
        }
        if self.variant == Variant::SkipLate && self.received == 2 && issued.sequence() == 1 {
            return Ok(false);
        }
        let changed = Destination::<_, Instant, _>::on_new_connection_id(&mut self.inner, issued)?;
        Ok(changed && self.variant != Variant::Silent)
    }

    fn on_link_path_added(&mut self, path: &u8, switched: bool) -> bool {
        Destination::<_, Instant, _>::on_link_path_added(&mut self.inner, path, switched)
    }

    fn on_peer_address_changed(&mut self, path: &u8, other: &u8) -> bool {
        self.variant != Variant::NoSharing
            && Destination::<_, Instant, _>::on_peer_address_changed(&mut self.inner, path, other)
    }

    fn is_bound(&self, sequence: u64, path: &u8) -> bool {
        Destination::<_, Instant, _>::is_bound(&self.inner, sequence, path)
    }

    fn on_link_path_ended(&mut self, path: &u8) -> bool {
        Destination::<_, Instant, _>::on_link_path_ended(&mut self.inner, path)
    }

    fn waiting_retirements(&self) -> impl Iterator<Item = RetireConnectionIdIntent> + '_ {
        let copies = if self.variant == Variant::DuplicateWaiting {
            2
        } else {
            1
        };
        Destination::<_, Instant, _>::waiting_retirements(&self.inner)
            .flat_map(move |item| std::iter::repeat_n(item, copies))
    }
}

impl FrameSource for Strategy {
    type Summary = RetireConnectionIdSummary;
    type Class = InFlightClass;
    type Item<'a> = u64;

    fn supply<W, P, Idx>(
        &mut self,
        item: u64,
        packet: OpenPacket<W, Self::Class, P>,
    ) -> Supplied<W, Self::Class, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        P: PacketPosition,
    {
        if self.variant == Variant::WrongFrame {
            return supply_retire_connection_id_with(
                &mut self.inner,
                item,
                packet,
                |_| RetireConnectionIdFrame::new(VarIntField::shortest(VarInt::from(9u8))),
                |_| RetireConnectionIdSummary { sequence: item },
            );
        }
        self.inner.supply(item, packet)
    }

    fn delivered(&mut self, space: PacketNumberSpaceKind, summary: Self::Summary) {
        self.inner.delivered(space, summary);
    }
    fn lost(&mut self, space: PacketNumberSpaceKind, summary: &Self::Summary) {
        self.inner.lost(space, summary);
    }
}

#[test]
fn a_strategy_can_offer_only_the_current_id() {
    strategy_checks::check_repeated_new_connection_id(factory(Variant::CurrentOnly), 1);
}

#[test]
fn a_strategy_can_decline_sharing() {
    strategy_checks::check_change_of_peer_address_alone(factory(Variant::NoSharing), [1, 2]);
}

#[test]
#[should_panic(expected = "issued connection ID")]
fn same_length_wrong_bytes() {
    strategy_checks::check_no_reuse_across_link_paths(factory(Variant::WrongBytes), [1, 2]);
}

#[test]
#[should_panic(expected = "shortest length")]
fn ignores_different_lengths() {
    strategy_checks::check_no_reuse_across_link_paths(factory(Variant::FixedLength), [1, 2]);
}

#[test]
#[should_panic(expected = "shortest length")]
fn reports_a_length_for_an_empty_offer() {
    strategy_checks::check_no_reuse_across_link_paths(factory(Variant::LengthWhenEmpty), [1, 2]);
}

#[test]
#[should_panic(expected = "valid NEW_CONNECTION_ID")]
fn duplicate_consumes_capacity() {
    strategy_checks::check_repeated_new_connection_id(factory(Variant::CountDuplicates), 1);
}

#[test]
#[should_panic(expected = "duplicate waiting")]
fn duplicate_waiting_but_only_one_frame() {
    strategy_checks::check_retire_prior_to_leaves_retirements_waiting(factory(
        Variant::DuplicateWaiting,
    ));
}

#[test]
#[should_panic(expected = "encoded retirement")]
fn only_the_summary_is_correct() {
    strategy_checks::check_retire_prior_to_leaves_retirements_waiting(factory(Variant::WrongFrame));
}

#[test]
#[should_panic(expected = "first arrival")]
fn missing_first_late_retirement() {
    strategy_checks::check_retire_prior_to_leaves_retirements_waiting(factory(Variant::SkipLate));
}

#[test]
#[should_panic(expected = "reported no change")]
fn silent_offer_change() {
    strategy_checks::check_repeated_new_connection_id(factory(Variant::Silent), 1);
}

#[test]
#[should_panic(expected = "last link path")]
fn keeps_the_last_registration_until_drop() {
    strategy_checks::check_change_of_peer_address_alone(factory(Variant::KeepRegistration), [1, 2]);
}
