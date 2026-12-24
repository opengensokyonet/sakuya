//! What each link path can give the frames of one 1-RTT packet now, read
//! afresh at the established layer, and the send strategy's answer from it
//! for a destination ([`AnswerDatagramRoom`]).
//!
//! A link path's room is read as its sending call plans with it: the size
//! its datagrams are sent at (what path MTU discovery concluded, within the
//! peer's `max_udp_payload_size` and the link's ceiling, the ceiling
//! counted as at least 1200), less what a 1-RTT packet takes beyond its
//! frames with the shortest connection ID offered for the link path. A link
//! path that does not carry 1200 bytes, or for which no connection ID is
//! offered, can send no application data, and gives no reading.
//!
//! The readings and the strategy are lent in one loan at the established
//! layer, one short branch after the other: a branch's references do not
//! outlive it, so what each reads is copied out before the next.

use alloc::vec::Vec;

use nitori_driver::{
    driver::{Lend, Lent},
    need::{Keyed, Need, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
};
use sakuya_packet_protection_v1::backend::AEAD_TAG_LEN;
use sakuya_recovery_v1::pmtu::PmtuPolicy;
use sakuya_wire_v1::header::SAMPLE_DISTANCE;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    connection_id::DestinationConnectionIdStrategy,
    kind,
    role::{ActiveLinkPath, derive_link_path_role, driver::LinkPathExpiry},
    send_strategy::{
        DatagramLimits, LinkPathRoleKind, SendStrategyTypes,
        datagram_room::{AnswerDatagramRoom, LinkPathDatagramRoom},
    },
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        connection_ids::{PathDestinationConnectionIdsOf, ResetTokenRegistrarOf},
        link::LinkClone,
        recovery::{
            PmtuOf, datagram_size_limits, pmtu_driver::RecoveryPmtu,
            timeout_driver::RecoveryPeerLimits,
        },
        send::SendTypes,
        send_planning::{
            HostSendStrategyTypes, SendDestinationOf, SendStrategyCore, SendStrategyOf,
        },
    },
};

/// What a 1-RTT packet takes beyond its frames with a destination
/// connection ID of `dcid_len` bytes, as the send planner counts it: the
/// first byte, the connection ID, the Packet Number field with the payload
/// the header protection sample needs beside it, and the AEAD tag. The
/// Packet Number field is at most [`SAMPLE_DISTANCE`] bytes long, so the
/// two together always take [`SAMPLE_DISTANCE`] bytes.
const fn one_rtt_overhead(dcid_len: usize) -> usize {
    1 + dcid_len + SAMPLE_DISTANCE + AEAD_TAG_LEN
}

/// The room of a link path's frames in one 1-RTT packet, from what path MTU
/// discovery concluded (`conclusion`), the peer's `max_udp_payload_size`
/// (`peer`), the link's ceiling (`ceiling`) and the length of the shortest
/// connection ID offered for it (`dcid_len`); `None` when the link path
/// does not carry 1200 bytes.
fn link_path_frame_room(
    conclusion: usize,
    peer: Option<usize>,
    ceiling: Option<usize>,
    dcid_len: usize,
) -> Option<usize> {
    let limits = datagram_size_limits(conclusion, peer, ceiling);
    if !limits.supports_minimum() {
        return None;
    }
    limits
        .max_udp_payload()
        .checked_sub(one_rtt_overhead(dcid_len))
}

/// What the room is read with at the established layer, after the
/// caller's own branch `F`: the role of each link path, its probing policy,
/// its link, the destination connection IDs of its logical path, the
/// peer's limits, and the send strategy's core.
#[doc(hidden)]
pub type DatagramRoomNeeds<T, P, F> = SequentialNeeds<
    List![
        F,
        Under<DatagramAcceptance, Ref<LinkPathExpiry<InstantOf<T>>>>,
        Under<DatagramAcceptance, Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>>,
        Under<DatagramAcceptance, Ref<LinkClone<<T as ConnectionChoices>::Link>>>,
        Under<
            DatagramAcceptance,
            List![
                Ref<PathDestinationConnectionIdsOf<T>>,
                Ref<ActiveLinkPath<LinkIdOf<T>>>,
            ],
        >,
        Ref<RecoveryPeerLimits>,
        Ref<SendStrategyCore<SendStrategyOf<T, P>>>,
    ],
>;

/// The positions in the view of a loan.
type Head<Q> = <Q as Pos>::Head;
type Tail<Q> = <Q as Pos>::Tail;
type Inner<Q> = <Q as Pos>::Inner;

/// The key of a link path in the tree: its logical path and its link.
type LinkPathKey<T, P> = List![PathKey<P>, LinkIdOf<T>];

/// A link path's reading as it is gathered, one branch after the other.
struct Reading<T: Choices, P: LogicalPathKeys> {
    key: LinkPathKey<T, P>,
    is_settling: bool,
    has_recovery: bool,
    role: LinkPathRoleKind,
    /// What path MTU discovery concluded; 1200 without a recovery layer.
    conclusion: usize,
    /// The link's ceiling; `None` inside when asking it failed, outside
    /// when the link's entry is not there.
    ceiling: Option<Option<usize>>,
    /// The length of the shortest connection ID offered for the link path.
    dcid_len: Option<usize>,
}

/// The rooms of the link paths of the choices `T` and the list of parts
/// `P`, as the send strategy is given them.
type RoomOf<T, P> = LinkPathDatagramRoom<LinkPathIdentifierOf<T, P>>;

/// A composition whose established layer lends the room of each link path
/// and the send strategy, after the caller's own branch `F`
/// (`LendDatagramRoom`): every composition `composition!` writes with
/// version 1 is one.
#[doc(hidden)]
pub trait LendDatagramRoom<T, P, F>:
    Lend<kind::Established<T, P>, DatagramRoomNeeds<T, P, F>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    F: Need,
    SendTypes<T, P>: HostSendStrategyTypes,
{
    /// Has `first` borrow the caller's branch of `view`, then reads the
    /// room of each link path, and has `answer` read the strategy's core
    /// with them: what `first` and `answer` gave.
    fn lend_datagram_rooms<R, A>(
        view: Lent<'_, Self, kind::Established<T, P>, DatagramRoomNeeds<T, P, F>>,
        first: impl for<'a> FnOnce(View<'a, F, Head<Inner<Self::Position>>>) -> R,
        answer: impl FnOnce(&SendStrategyCore<SendStrategyOf<T, P>>, &[RoomOf<T, P>]) -> A,
    ) -> (R, A);

    /// Has `first` borrow the caller's branch of `view`, then asks the send
    /// strategy what the frames of one 1-RTT packet may take now for
    /// `destination`, from the room of each link path: what `first` gave,
    /// and the strategy's answer for the current paths.
    fn answer_datagram_room<R>(
        view: Lent<'_, Self, kind::Established<T, P>, DatagramRoomNeeds<T, P, F>>,
        first: impl for<'a> FnOnce(View<'a, F, Head<Inner<Self::Position>>>) -> R,
        destination: &SendDestinationOf<T, P>,
    ) -> (R, Option<usize>)
    where
        SendTypes<T, P>: SendStrategyTypes<LinkPathIdentifier = LinkPathIdentifierOf<T, P>>,
        SendStrategyOf<T, P>: AnswerDatagramRoom<SendTypes<T, P>>,
    {
        Self::lend_datagram_rooms(view, first, |core, rooms| {
            core.strategy()
                .frame_room(destination, rooms.iter().cloned())
        })
    }
}

impl<Q, T, P, F> LendDatagramRoom<T, P, F> for Q
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    F: Need,
    SendTypes<T, P>: HostSendStrategyTypes,
    Q: Lend<kind::Established<T, P>, DatagramRoomNeeds<T, P, F>>,
    Head<Tail<Inner<Q::Position>>>: Pos<Shape = Keyed<LinkPathKey<T, P>>>,
    Head<Tail<Tail<Inner<Q::Position>>>>: Pos<Shape = Keyed<LinkPathKey<T, P>>>,
    Head<Tail<Tail<Tail<Inner<Q::Position>>>>>: Pos<Shape = Keyed<LinkIdOf<T>>>,
    Head<Tail<Tail<Tail<Tail<Inner<Q::Position>>>>>>: Pos<Shape = Keyed<PathKey<P>>>,
{
    fn lend_datagram_rooms<R, A>(
        view: Lent<'_, Self, kind::Established<T, P>, DatagramRoomNeeds<T, P, F>>,
        first: impl for<'a> FnOnce(View<'a, F, Head<Inner<Self::Position>>>) -> R,
        answer: impl FnOnce(&SendStrategyCore<SendStrategyOf<T, P>>, &[RoomOf<T, P>]) -> A,
    ) -> (R, A) {
        let (first, view) = view.next(first);
        let (mut readings, view) = view.next(|expiries| {
            expiries
                .iter()
                .map(|(key, expiry)| Reading::<T, P> {
                    key: key.clone(),
                    is_settling: expiry.is_settling(),
                    has_recovery: false,
                    role: LinkPathRoleKind::Candidate,
                    conclusion: DatagramLimits::MINIMUM,
                    ceiling: None,
                    dcid_len: None,
                })
                .collect::<Vec<_>>()
        });
        let ((), view) = view.next(|recoveries| {
            for reading in &mut readings {
                if let Some(pmtu) = recoveries.get(&reading.key) {
                    reading.has_recovery = true;
                    reading.conclusion = pmtu.policy.conclusion();
                }
            }
        });
        let ((), view) = view.next(|entries| {
            for reading in &mut readings {
                let list_pat![_, link] = &reading.key;
                reading.ceiling = entries
                    .get(link)
                    .map(|entry| entry.max_datagram_size().ok());
            }
        });
        let ((), view) = view.next(|sides| {
            for reading in &mut readings {
                let list_pat![path, link] = &reading.key;
                if let Some(list_pat![ids, active]) = sides.get(path) {
                    reading.role = derive_link_path_role(
                        link,
                        active.link(),
                        true,
                        reading.has_recovery,
                        reading.is_settling,
                        true,
                        true,
                    );
                    reading.dcid_len =
                        DestinationConnectionIdStrategy::<
                            LinkIdOf<T>,
                            InstantOf<T>,
                            ResetTokenRegistrarOf<T>,
                        >::shortest_offered_len(ids.destination(), link);
                }
            }
        });
        let (rooms, view) = view.next(|peer| {
            let peer = peer.max_udp_payload;
            readings
                .iter()
                .filter_map(|reading| {
                    let list_pat![path, link] = &reading.key;
                    Some(LinkPathDatagramRoom {
                        link_path: P::link_path_identifier(path, link),
                        role: reading.role,
                        frame_room: link_path_frame_room(
                            reading.conclusion,
                            peer,
                            reading.ceiling?,
                            reading.dcid_len?,
                        )?,
                    })
                })
                .collect::<Vec<_>>()
        });
        let (answer, _) = view.next(|core| answer(core, &rooms));
        (first, answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_path_of_1200_bytes_gives_its_frames_what_the_header_and_tag_leave() {
        // 1200 - (1 + 8 + 4 + 16)
        assert_eq!(link_path_frame_room(1200, None, Some(1500), 8), Some(1171));
        assert_eq!(
            link_path_frame_room(1452, Some(1500), Some(1500), 8),
            Some(1423)
        );
    }

    #[test]
    fn the_size_in_use_bounds_the_room() {
        // the peer's limit
        assert_eq!(
            link_path_frame_room(1452, Some(1300), Some(1500), 0),
            Some(1300 - 21)
        );
        // the link's ceiling, counted as at least 1200
        assert_eq!(
            link_path_frame_room(1452, None, Some(1350), 0),
            Some(1350 - 21)
        );
    }

    #[test]
    fn a_link_path_that_does_not_carry_1200_bytes_gives_none() {
        assert_eq!(link_path_frame_room(1200, None, Some(1199), 8), None);
        assert_eq!(link_path_frame_room(1100, None, Some(1500), 8), None);
    }
}
