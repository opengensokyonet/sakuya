//! Offer each frame of an opened packet to the part that read it.

use bytes::Bytes;
use frunk_core::{HList, coproduct::CoproductSelector};
use nitori_driver::{
    call::Composition,
    capability::{Contributed, DispatchSum, PieceList, PiecesOf},
    need::{Plus, Pos, Ref, View},
};
use sakuya_link::Link;
use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_wire::parts::CoprodInjector;
use sakuya_wire_v1::frame::{FrameType, set::FrameSet};

use crate::{
    clock::InstantOf,
    dispatch::{DispatchFacts, FrameFieldsErrors, FrameReceivers, PacketFacts},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    part::ProtocolContributions,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices, CloseCauseOf, close::CloseReasonRecord, common_choices::CommonSide,
        error::V1ConnectionErrorOf,
    },
};

use super::{OpenedPacket, read_close_frame, read_frames, received_protection};

type Closing<T, P> = Ref<CloseReasonRecord<CloseCauseOf<T, P>>>;
type Receivers<Q> = Contributed<FrameReceivers, Q>;
type Facts<T, P> = DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>;

/// Lend the frame receivers separately from the current close record.
pub type DispatchFramesNeeds<T, P, Q> = Plus<HList![Closing<T, P>, Receivers<Q>]>;

/// Dispatch one packet in wire order. On a closing link, dispatch only the
/// first permitted close and return no packet facts to record.
pub fn dispatch_frames<T, P, Q, Ie, Ik, I>(
    mut needs: View<'_, DispatchFramesNeeds<T, P, Q>, I>,
    packet: &OpenedPacket<T::Link>,
    path: &PathKey<P>,
    closing_link: bool,
) -> Result<Option<PacketFacts>, ConnectionErrorOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    Q: Composition + PieceList<FrameReceivers>,
    I: Pos,
    P::Kind: CoproductSelector<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, Ie>,
    for<'a, 'b> PiecesOf<'a, Q, FrameReceivers>: ProtocolContributions<
            P,
            Protocol: DispatchSum<
                FrameReceivers,
                <P as FrameSet>::Run<Bytes>,
                (&'b Facts<T, P>, bool),
                Result<(), ConnectionErrorOf<P>>,
            >,
        >,
{
    let level = packet.level;
    let role = <T::Side as CommonSide>::ROLE;
    let facts = DispatchFacts::new(
        received_protection(level, packet.one_rtt),
        packet.destination(),
        packet.arrival().at(),
        P::link_path_identifier(path, packet.arrival().link().id()),
    );
    let payload = packet.bytes.slice(packet.opened.payload.clone());
    let mut dispatch = |run| {
        let closing = needs.take::<Closing<T, P>, _>().is_written();
        needs
            .take::<Receivers<Q>, _>()
            .into_protocol()
            .dispatch_sum(run, (&facts, closing))
    };
    if closing_link {
        read_close_frame::<P, Ik, _>(payload, level, role, dispatch)?;
        return Ok(None);
    }
    read_frames::<P, Ie, _>(payload, level, role, core::convert::identity, |_, run| {
        dispatch(run)
    })
    .map(Some)
}
