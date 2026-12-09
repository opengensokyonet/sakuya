//! Offer each frame of an opened packet to the part that read it.

use nitori_hetero::sum::Alternative;
use sakuya_link::Link;
use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_wire_v1::frame::{FrameType, set::FrameSet};

use crate::{
    clock::InstantOf,
    dispatch::{DispatchFacts, FrameFieldsErrors, PacketFacts},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{Choices, common_choices::CommonSide, error::V1ConnectionErrorOf},
};

use super::{OpenedPacket, read_close_frame, read_frames, received_protection};

type Facts<T, P> = DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>;

/// Dispatch the frames of an opened packet in wire order. The callback
/// borrows the current state separately for each frame.
pub fn dispatch_frames<T, P, Ie, Ik>(
    packet: &OpenedPacket<impl AsRef<[u8]>, T::Link>,
    path: &PathKey<P>,
    closing_link: bool,
    mut dispatch: impl FnMut(
        <P as FrameSet>::Run<&[u8]>,
        &Facts<T, P>,
    ) -> Result<(), ConnectionErrorOf<P>>,
) -> Result<Option<PacketFacts>, ConnectionErrorOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let level = packet.level;
    let role = <T::Side as CommonSide>::ROLE;
    let facts = DispatchFacts::new(
        received_protection(level, packet.one_rtt),
        packet.destination(),
        packet.arrival().at(),
        P::link_path_identifier(path, packet.arrival().link().id()),
    );
    let payload = &packet.bytes.as_ref()[packet.opened.payload.clone()];
    if closing_link {
        read_close_frame::<P, Ik, _>(payload, level, role, |run| dispatch(run, &facts))?;
        return Ok(None);
    }
    read_frames::<P, Ie, _>(payload, level, role, core::convert::identity, |_, run| {
        dispatch(run, &facts)
    })
    .map(Some)
}
