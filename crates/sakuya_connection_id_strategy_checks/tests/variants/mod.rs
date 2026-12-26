//! Variants of the sequence map that exercise individual contract checks.

use super::*;
use bytes::BytesMut;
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
use sakuya_wire_v1::frame::{
    retire_connection_id::RetireConnectionIdFrame,
    write::{DelimitedFrame, FrameProperties, InFlightClass},
};
use strategy_checks::{RecordedResetTokenRegistration, connection_id, reset_token};

#[derive(Clone, Copy, PartialEq)]
enum Variant {
    CurrentOnly,
    RotateOnReceipt,
    StaleOfferAfterRotation,
    PauseSharing,
    StaleSharedOffer,
    LongFrameType,
    LongSequence,
    NoSharing,
    WrongBytes,
    FixedLength,
    LengthWhenEmpty,
    CountDuplicates,
    RetireOnDuplicate,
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
    shared_use: Option<OfferedConnectionId>,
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
        shared_use: None,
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
            Variant::CurrentOnly | Variant::RetireOnDuplicate => {
                offered.retain(|item| item.sequence == 0);
            }
            Variant::StaleOfferAfterRotation if self.received > 0 => {
                offered.push(OfferedConnectionId {
                    sequence: 0,
                    id: connection_id(0),
                });
            }
            Variant::PauseSharing if *path == 2 => {
                offered.retain(|item| Some(*item) != self.shared_use);
            }
            Variant::StaleSharedOffer if *path == 2 => {
                if let Some(shared) = self.shared_use
                    && !self.is_bound(shared.sequence, path)
                {
                    offered.push(shared);
                }
            }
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
        let changed =
            Destination::<_, Instant, _>::on_used(&mut self.inner, registrar, sequence, path, len);
        if matches!(
            self.variant,
            Variant::PauseSharing | Variant::StaleSharedOffer
        ) && *path == 2
            && self.is_bound(sequence, &1)
        {
            self.shared_use = Some(OfferedConnectionId {
                sequence,
                id: connection_id(sequence.try_into().unwrap()),
            });
            return true;
        }
        changed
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
        if self.variant == Variant::RetireOnDuplicate && self.received == 2 {
            return Ok(true);
        }
        // Use the map's retirement machinery to rotate away from 0 as soon
        // as the first replacement arrives, even though the peer allows 0.
        let issued = if matches!(
            self.variant,
            Variant::RotateOnReceipt | Variant::StaleOfferAfterRotation
        ) && self.received == 1
        {
            assert_eq!(issued, strategy_checks::new_connection_id(1, 0));
            strategy_checks::new_connection_id(1, 1)
        } else {
            issued
        };
        let changed = Destination::<_, Instant, _>::on_new_connection_id(&mut self.inner, issued)?;
        Ok(changed && self.variant != Variant::Silent)
    }

    fn on_link_path_added(&mut self, path: &u8, switched: bool) -> bool {
        if *path == 1 || self.variant == Variant::PauseSharing {
            assert!(!switched, "the peer kept its local ID");
        }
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
        if *path == 2 {
            self.shared_use = None;
        }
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
            .chain(
                // Only the waiting list changes: 1 was never offered.
                (self.variant == Variant::RetireOnDuplicate && self.received == 2)
                    .then(|| RetireConnectionIdIntent::new(1)),
            )
    }
}

struct RetirementBytes([u8; 3]);

impl FrameProperties for RetirementBytes {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for RetirementBytes {
    fn encoded_len(&self) -> usize {
        self.0.len()
    }

    fn write_to(self, buffer: &mut BytesMut) {
        buffer.extend_from_slice(&self.0);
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
        if matches!(self.variant, Variant::LongFrameType | Variant::LongSequence) {
            let sequence = u8::try_from(item).unwrap();
            let bytes = if self.variant == Variant::LongFrameType {
                [0x40, 0x19, sequence]
            } else {
                [0x19, 0x40, sequence]
            };
            return supply_retire_connection_id_with(
                &mut self.inner,
                item,
                packet,
                |_| RetirementBytes(bytes),
                |_| RetireConnectionIdSummary { sequence: item },
            );
        }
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
fn a_strategy_can_retire_the_handshake_id_before_the_duplicate() {
    strategy_checks::check_repeated_new_connection_id(factory(Variant::RotateOnReceipt), 1);
}

#[test]
#[should_panic(expected = "connection ID 0 is offered while waiting for retirement")]
fn rotation_leaves_the_retired_id_as_a_fallback() {
    strategy_checks::check_repeated_new_connection_id(factory(Variant::StaleOfferAfterRotation), 1);
}

#[test]
fn a_strategy_can_pause_sharing_past_the_end_of_the_first_path() {
    strategy_checks::check_change_of_peer_address_alone(factory(Variant::PauseSharing), [1, 2]);
}

#[test]
#[should_panic(expected = "connection ID 0 is offered while waiting for retirement")]
fn shared_id_stays_in_the_second_offer_after_retirement() {
    strategy_checks::check_change_of_peer_address_alone(factory(Variant::StaleSharedOffer), [1, 2]);
}

#[test]
#[should_panic(expected = "valid v1 frame")]
fn non_minimal_retirement_type() {
    strategy_checks::check_retire_prior_to_leaves_retirements_waiting(factory(
        Variant::LongFrameType,
    ));
}

#[test]
fn non_minimal_retirement_sequence() {
    strategy_checks::check_retire_prior_to_leaves_retirements_waiting(factory(
        Variant::LongSequence,
    ));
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
#[should_panic(expected = "changed the waiting retirements")]
fn duplicate_adds_a_retirement() {
    strategy_checks::check_repeated_new_connection_id(factory(Variant::RetireOnDuplicate), 1);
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
