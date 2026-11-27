//! Read what the peer permits the stream set to send when resetting a stream.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{ContributedView, EachPart},
    id::Numbered,
    need::Pos,
};
use sakuya_stream_sets::resets::{StreamResets, StreamResetsOfParts};
use sakuya_wire_v1::transport_parameters::TransportParameterSlots;

/// The contributions that read the peer's reset support from parameter slots `S`.
pub struct PeerResetSupportReaders<S, R>(PhantomData<fn(&S, &mut R)>);

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PeerResetSupportReaders;
}

impl<S, R> Numbered for PeerResetSupportReaders<S, R> {
    type Number = <number::PeerResetSupportReaders as Numbered>::Number;
}

type PeerSupportOf<P> = <StreamResetsOfParts<P> as StreamResets>::PeerSupport;
pub(super) type ReadersOf<P> =
    PeerResetSupportReaders<TransportParameterSlots<P>, PeerSupportOf<P>>;
pub(super) type ReadingOf<'a, P> =
    ReadingPeerResetSupport<'a, TransportParameterSlots<P>, PeerSupportOf<P>>;

/// The peer's parameter slots and the reset support being collected.
pub struct ReadingPeerResetSupport<'a, S, R> {
    slots: &'a S,
    support: R,
}

impl<S, R> ReadingPeerResetSupport<'_, S, R> {
    /// Read this part's parameters into the collected reset support.
    pub fn read(&mut self, read: impl FnOnce(&S, &mut R)) {
        read(self.slots, &mut self.support);
    }
}

pub(super) fn read_peer_reset_support<S, R: Default, Q>(
    mut readers: ContributedView<'_, PeerResetSupportReaders<S, R>, Q, impl Pos>,
    slots: &S,
) -> R
where
    Q: for<'a> EachPart<PeerResetSupportReaders<S, R>, ReadingPeerResetSupport<'a, S, R>>,
{
    let mut reading = ReadingPeerResetSupport {
        slots,
        support: R::default(),
    };
    readers.each_part(&mut reading);
    reading.support
}
