//! Read what the peer permits the stream set to send when resetting a stream.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{EachPiece, EachRun},
    id::Numbered,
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

/// A protocol part's reader of the stream set's peer reset support `R`.
pub struct PeerResetSupportReader<S, R>(fn(&S, &mut R));

impl<S, R> PeerResetSupportReader<S, R> {
    /// Make a reader of the peer's reset support.
    pub const fn new(read: fn(&S, &mut R)) -> Self {
        Self(read)
    }
}

type PeerSupportOf<P> = <StreamResetsOfParts<P> as StreamResets>::PeerSupport;
pub(super) type ReadersOf<P> =
    PeerResetSupportReaders<TransportParameterSlots<P>, PeerSupportOf<P>>;
pub(super) type ReadingOf<'a, P> =
    ReadingPeerResetSupport<'a, TransportParameterSlots<P>, PeerSupportOf<P>>;

pub(super) struct ReadingPeerResetSupport<'a, S, R> {
    slots: &'a S,
    support: R,
}

impl<S, R> EachRun<PeerResetSupportReaders<S, R>, ReadingPeerResetSupport<'_, S, R>>
    for PeerResetSupportReader<S, R>
{
    fn each_run(&mut self, reading: &mut ReadingPeerResetSupport<'_, S, R>) {
        (self.0)(reading.slots, &mut reading.support);
    }
}

pub(super) fn read_peer_reset_support<S, R: Default>(
    mut readers: impl for<'a> EachPiece<
        PeerResetSupportReaders<S, R>,
        ReadingPeerResetSupport<'a, S, R>,
    >,
    slots: &S,
) -> R {
    let mut reading = ReadingPeerResetSupport {
        slots,
        support: R::default(),
    };
    readers.each_piece(&mut reading);
    reading.support
}
