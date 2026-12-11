//! Read what the peer permits the stream set to send when resetting a stream.

use core::marker::PhantomData;

use crate::protocol::StreamResetsOfParts;
use nitori_driver::{
    capability::{CompositionContributions, ContributionsOf, EachByPart},
    id::Numbered,
};
use sakuya_stream_sets::resets::StreamResets;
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

/// The reader family only needs the parameters already held in its argument.
#[doc(hidden)]
pub struct PeerResetReaderLoan;

/// Collect the peer's reset support in composition part order.
#[doc(hidden)]
pub fn read_peer_reset_support<Q, S, R: Default>(slots: &S) -> R
where
    Q: CompositionContributions<PeerResetSupportReaders<S, R>>,
    ContributionsOf<Q, PeerResetSupportReaders<S, R>>:
        for<'a> EachByPart<PeerResetReaderLoan, ReadingPeerResetSupport<'a, S, R>>,
{
    let mut reading = ReadingPeerResetSupport {
        slots,
        support: R::default(),
    };
    <ContributionsOf<Q, PeerResetSupportReaders<S, R>>>::each(
        &mut PeerResetReaderLoan,
        &mut reading,
    );
    reading.support
}
