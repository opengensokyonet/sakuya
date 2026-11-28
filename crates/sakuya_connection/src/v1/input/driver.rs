//! Borrow a logical path's input queue and wake it when receive keys change.

use core::marker::PhantomData;

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    need::{Members, Mut, Pos, Under, View},
    react::Reaction,
};

use crate::v1::{
    Choices, MakerChoices,
    component_events::{
        KeysDiscarded, KeysInstalled, PathValidationConcluded,
        level::{Handshake, Initial, OneRtt, ZeroRtt},
    },
    confirmation::HandshakeConfirmation,
};

use super::LogicalPathInput;

use core::task::{Context, Poll};
use nitori_driver::need::Ref;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    v1::{
        EventsOf, OwnZeroRttKeysOf,
        events::{ConnectionEventSink, PacketEvents},
        keys::{HandshakeKeys, InitialKeys, OneRttKeys},
        receive::{LevelReceiveKeys, select_receive_keys},
        state_choices::StateMakerChoices,
    },
};

pub use super::next_input::NextInput;
use super::{HeldInput, LogicalPathDatagramReceiver, ReceivableLevels, report_first_flight};
#[cfg(feature = "test-util")]
use crate::v1::receive::ReceivedPacket;
use sakuya_link::Link;

use super::{DatagramOf, first_packet_opens};
use crate::v1::{
    common_choices::CommonSide, connection_ids::PeerHandshakeConnectionId,
    key_phase::KeyPhaseNumbers, long_header_claim::long_header_belongs,
    receive::select_one_rtt_receive_keys, spaces::receive_journals_driver::PathReceiveJournals,
};
use sakuya_datagram_routing_v1::{
    claim::{
        candidate::{DatagramClaimAccess, DatagramClaimOutcome},
        route_match::DatagramRouteMatchInfo,
    },
    route::interpretation::FirstPacketInterpretation,
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;

type PathInput<T> =
    LogicalPathInput<<T as crate::clock::ConnectionChoices>::Link, <T as MakerChoices>::Receiver>;

pub struct WakeValidation<T>(PhantomData<fn() -> T>);

impl<T: Choices> Reaction<PathValidationConcluded> for WakeValidation<T> {
    type Needs = Mut<PathInput<T>>;

    fn run<I: Pos>(input: View<'_, Self::Needs, I>, _: ()) {
        if !input.validation_changed {
            input.validation_changed = true;
            if let Some(waker) = input.waiting_for_validation.take() {
                waker.wake();
            }
        }
    }
}

/// The input queue, the current packet keys and the first-flight event sink.
pub type PollPathInput<T, P> = HList![
    Mut<PathInput<T>>,
    Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
    Ref<OwnZeroRttKeysOf<T>>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>,
];

/// Keep a packet whose receive keys are still pending.
#[cfg(feature = "test-util")]
pub fn hold_packet<Lk: Link, R: LogicalPathDatagramReceiver<Lk>>(
    input: &mut LogicalPathInput<Lk, R>,
    packet: ReceivedPacket<Lk::Payload, Lk>,
) {
    input.hold(HeldInput::Packet(packet));
}

/// Poll the input queue in order. An input held for keys can wake this poll
/// once the handshake installs or refuses the keys it was waiting for.
pub fn poll_path_input<T, P, I>(
    hlist_pat![input, initial, handshake, one_rtt, early, events]: View<'_, PollPathInput<T, P>, I>,
    cx: &mut Context<'_>,
) -> Poll<NextInput<<T as ConnectionChoices>::Link, T::Receiver>>
where
    T: Choices,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    I: Pos,
{
    report_first_flight::<_, P, _>(events, core::mem::take(&mut input.first_read));
    let levels = ReceivableLevels::by_level(|level| {
        !matches!(
            select_receive_keys::<T>(level, || initial, || handshake, || one_rtt, || early),
            LevelReceiveKeys::NotYet
        )
    });
    let next = input.poll_next(levels, cx);
    if next.is_pending() && !input.held.is_empty() {
        match &mut input.waiting_for_keys {
            Some(waker) => waker.clone_from(cx.waker()),
            slot @ None => *slot = Some(cx.waker().clone()),
        }
    } else {
        input.waiting_for_keys = None;
    }
    next
}

/// The current peer identity and receive state used to judge a candidate.
pub type JudgeCandidateNeeds<T> = HList![
    Ref<PeerHandshakeConnectionId>,
    Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
    Ref<KeyPhaseNumbers>,
    Ref<PathReceiveJournals<InstantOf<T>>>,
];

/// Claim a matching long header or a short header whose first packet opens.
/// Keep a short header eligible to be reconsidered if its keys have not come.
pub fn judge_candidate<'a, T, I>(
    hlist_pat![peer, keys, phases, journals]: View<'_, JudgeCandidateNeeds<T>, I>,
    access: DatagramClaimAccess<'a, DatagramOf<T::Link>>,
    route: &DatagramRouteMatchInfo<<T::Link as Link>::Local>,
) -> DatagramClaimOutcome<'a, (), (), DatagramOf<T::Link>>
where
    T: Choices,
    <T::Link as Link>::Payload: AsRef<[u8]>,
    I: Pos,
{
    let FirstPacketInterpretation::Short { dcid_len } = route.interpretation() else {
        return if long_header_belongs(
            access.bytes(),
            peer.get().as_ref(),
            <T::Side as CommonSide>::ROLE,
        ) {
            DatagramClaimOutcome::Claimed(access.into_exclusive(), ())
        } else {
            DatagramClaimOutcome::Abandoned(())
        };
    };
    let keys = match select_one_rtt_receive_keys(keys) {
        LevelReceiveKeys::Ready(keys) => keys,
        LevelReceiveKeys::NotYet => return DatagramClaimOutcome::Unclaimed(access),
        LevelReceiveKeys::Gone => return DatagramClaimOutcome::Abandoned(()),
    };
    let largest = journals
        .0
        .get(PacketNumberSpaceKind::ApplicationData)
        .and_then(|journal| journal.largest())
        .map(|(number, _)| number);
    let lowest = phases.lowest_received(keys.current().generation());
    if first_packet_opens(keys, lowest, access.bytes(), dcid_len, largest) {
        DatagramClaimOutcome::Claimed(access.into_exclusive(), ())
    } else {
        DatagramClaimOutcome::Abandoned(())
    }
}

/// Resume logical paths that have input waiting for keys.
pub struct WakeHeldInputs<T>(PhantomData<fn() -> T>);

type Inputs<T> = Under<HandshakeConfirmation, Mut<PathInput<T>>>;

macro_rules! wake_for {
    ($point:ty) => {
        impl<T: Choices> Reaction<$point> for WakeHeldInputs<T> {
            type Needs = HList![Inputs<T>];

            fn run<I: Pos>(hlist_pat![mut inputs]: View<'_, Self::Needs, I>, _: ()) {
                for (_, input) in inputs.iter_mut() {
                    if let Some(waiting) = input.waiting_for_keys.take() {
                        waiting.wake();
                    }
                }
            }
        }
    };
}

wake_for!(KeysInstalled<Initial>);
wake_for!(KeysInstalled<Handshake>);
wake_for!(KeysInstalled<ZeroRtt>);
wake_for!(KeysInstalled<OneRtt>);
wake_for!(KeysDiscarded<Initial>);
wake_for!(KeysDiscarded<Handshake>);
wake_for!(KeysDiscarded<ZeroRtt>);

mod closing {
    use frunk_core::{HList, hlist_pat};
    use nitori_driver::need::{At, Cap, Mut, OneAtATime, OwnKey, Plus, PlusView, Pos, Ref, Under};

    use crate::{
        clock::{InstantOf, LinkIdOf},
        role::LinkPathRole,
        v1::{
            Choices, close_packet::ClosePacket, component_events::ClosePacketChanged,
            spaces::driver::PacketNumbers,
        },
    };

    type Arrival<T> = HList![
        OwnKey<LinkIdOf<T>>,
        Ref<LinkPathRole<InstantOf<T>>>,
        Mut<ClosePacket>
    ];
    type Paths<T> = Under<
        PacketNumbers,
        OneAtATime<
            At<LinkPathRole<InstantOf<T>>, Plus<HList![Arrival<T>, Cap<ClosePacketChanged>]>>,
        >,
    >;

    /// Close packet counters belonging to this logical path.
    pub type NoteClosingDatagram<T> = Plus<HList![Paths<T>]>;

    /// After the datagram's packets, count it on its closing link path.
    pub fn note_closing_datagram<T: Choices, I: Pos>(
        mut needs: PlusView<'_, HList![Paths<T>], I>,
        link: &LinkIdOf<T>,
    ) {
        needs.take::<Paths<T>, _>().for_each_mut(|_, mut path| {
            let hlist_pat![over, role, close] = path.take::<Arrival<T>, _>();
            if &over == link
                && matches!(role, LinkPathRole::Closing(_))
                && close.datagram_received().is_some()
            {
                path.take::<Cap<ClosePacketChanged>, _>().fire(());
            }
        });
    }
}

pub use closing::{NoteClosingDatagram, note_closing_datagram};

mod queued;
pub use queued::{NextOwnedInput, ReceiveLoopNeeds, ReceiveNextOwnedExt};

#[cfg(feature = "test-util")]
pub use queued::receive_next_owned;

mod reset;
pub use reset::{ReceiveStatelessReset, receive_stateless_reset};

mod unprotected;
pub use unprotected::{ReceiveUnprotected, receive_unprotected};

mod outcome;
pub use outcome::{FinishReceive, ReceiveProgress, finish_receive};

mod receiving;
pub use receiving::ReceiveLogicalPath;
#[cfg(feature = "test-util")]
pub use receiving::{ReceivePathExt, ReceivePathNeeds, receive_path};
