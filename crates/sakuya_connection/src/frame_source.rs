//! Frame sources write planned content into packets.
//!
//! A source ([`FrameSource`]) gets one planned item at a time, with an open
//! packet of its class. Each frame it writes leaves a summary in the packet
//! record for delivery or loss feedback.
//!
//! A part lists its frame source kinds in [`SendIntentPart::FrameSources`]
//! and specifies which intents each kind of packet may carry
//! ([`PacketKind`], [`FrameSourcePart`]). A composition combines its parts'
//! frame sources in protocol order ([`PartsFrameSources`]).

use core::marker::PhantomData;
use sakuya_wire_v1::frame::write::FlightClassType;

use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_v1::send_options::destination::Unfulfilled;
use sakuya_wire::parts::{
    FullList, FullSum, List0, List1, List2, List3, List4, List5, List6, List7, Sum0, Sum1, Sum2,
    Sum3, Sum4, Sum5, Sum6, Sum7,
};

use crate::{
    feedback::InjectSummary,
    send_strategy::{FrameSourceSet, PlannedPacketKind, SendIntentPart},
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

#[doc(hidden)]
pub mod driver;

/// What writes one kind of content into packets, and takes back what comes
/// of it.
pub trait FrameSource {
    /// What it hands back with each frame, for when the frame is
    /// acknowledged or declared lost.
    type Summary;
    /// Whether its content counts in the bytes in flight.
    type Class: FlightClassType;
    /// One planned item of it: which of its intents to supply.
    type Item<'a>;

    /// Write content for `item` into `packet` and hand back what it holds
    /// afterwards.
    ///
    /// It is called only when the item's least room fits. Having written
    /// nothing, it has already updated or withdrawn the intent, or changed
    /// its own state for content the driver gathers, so that the plan does
    /// not give it the same item again.
    ///
    /// `Idx` is the place of [`Self::Summary`](FrameSource::Summary) in the
    /// composition's sum of summaries; the compiler infers it.
    fn supply<W, P, Idx>(
        &mut self,
        item: Self::Item<'_>,
        packet: OpenPacket<W, Self::Class, P>,
    ) -> Supplied<W, Self::Class, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        P: PacketPosition;

    /// The packet of `space` that a frame of `summary` was written into was
    /// acknowledged.
    fn delivered(&mut self, space: PacketNumberSpaceKind, summary: Self::Summary);

    /// The packet of `space` that a frame of `summary` was written into was
    /// declared lost, or its send result is unknown, or its link path ended
    /// before it was settled. `summary` stays in the packet's record while
    /// it is kept, for a late acknowledgment.
    fn lost(&mut self, space: PacketNumberSpaceKind, summary: &Self::Summary);

    /// An intent of this source, the one `item` stands for, was not
    /// fulfilled for `cause`: its publishing was refused, or the strategy
    /// ended it after taking it. The end of the layer the source lives on is
    /// not one; the source learns of it otherwise.
    fn unfulfilled(&mut self, item: Self::Item<'_>, cause: Unfulfilled);
}

/// A frame source borrowed is that frame source: what a kind of frame
/// source finds inside a component is borrowed from it.
impl<S: FrameSource + ?Sized> FrameSource for &mut S {
    type Summary = S::Summary;
    type Class = S::Class;
    type Item<'a> = S::Item<'a>;

    fn supply<W, P, Idx>(
        &mut self,
        item: Self::Item<'_>,
        packet: OpenPacket<W, Self::Class, P>,
    ) -> Supplied<W, Self::Class, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        P: PacketPosition,
    {
        (**self).supply::<W, P, Idx>(item, packet)
    }

    fn delivered(&mut self, space: PacketNumberSpaceKind, summary: Self::Summary) {
        (**self).delivered(space, summary);
    }

    fn lost(&mut self, space: PacketNumberSpaceKind, summary: &Self::Summary) {
        (**self).lost(space, summary);
    }

    fn unfulfilled(&mut self, item: Self::Item<'_>, cause: Unfulfilled) {
        (**self).unfulfilled(item, cause);
    }
}

// ---- kinds of frame sources ----

/// A kind of frame source, as a type: what a part lists for each of its
/// frame sources. It gives the types of the source's items and summaries,
/// apart from where the source is.
///
/// `I` in the summary is the type of instants of the composition's
/// choices, so that a summary can hold a deadline.
pub trait FrameSourceKind {
    /// One planned item of the source.
    type Item<'a>;
    /// The summary of one frame of the source.
    type Summary<I>;
    /// The kind whose source the summaries and the unfulfilled intents of
    /// this kind use. Kinds whose frames need no feedback name
    /// [`IgnoredFeedback`] instead.
    type Feedback: FrameSourceKind + ?Sized = Self;
}

/// The kind whose source takes the summaries and unfulfilled intents of
/// the kind `K` and does nothing with them (`IgnoredFeedback`): the
/// [`Feedback`](FrameSourceKind::Feedback) of a kind whose frames need
/// nothing when they are acknowledged or lost, such as a probe's PING.
#[derive(Debug)]
pub struct IgnoredFeedback<K>(PhantomData<fn() -> K>);

impl<K: FrameSourceKind> FrameSourceKind for IgnoredFeedback<K> {
    type Item<'a> = K::Item<'a>;
    type Summary<I> = K::Summary<I>;
}

/// The kinds of frame sources a part lists: a list of
/// [`FrameSourceKind`]s, `List0` when it has none.
pub trait FrameSourceKinds {
    /// One item of any of the sources: the sum of their items, in the order
    /// of the list.
    type Items<'a>;
    /// The summary of one frame of any of the sources: the sum of their
    /// summaries, in the order of the list.
    type Summaries<I>;
}

impl FrameSourceKinds for List0 {
    type Items<'a> = Sum0;
    type Summaries<I> = Sum0;
}

/// The items of the frame sources the part `P` lists.
pub type FrameSourceItemsOf<'a, P> =
    <<P as SendIntentPart>::FrameSources as FrameSourceKinds>::Items<'a>;

use protocol_sources::FullFrameSourceKinds;

macro_rules! frame_source_kinds {
    ($list:ident, $sum:ident; $(($kind:ident $need:ident $index:ident $variant:ident))+) => {
        impl<$($kind: FrameSourceKind,)+ R> FrameSourceKinds for $list<$($kind,)+ R>
        where
            R: FullFrameSourceKinds,
        {
            type Items<'a> = $sum<$($kind::Item<'a>,)+ R::TailItems<'a>>;
            type Summaries<I> = $sum<$($kind::Summary<I>,)+ R::TailSummaries<I>>;
        }

    };
}

frame_source_kinds!(List1, Sum1; (A NA IA V0));
frame_source_kinds!(List2, Sum2; (A NA IA V0) (B NB IB V1));
frame_source_kinds!(List3, Sum3; (A NA IA V0) (B NB IB V1) (C NC IC V2));
frame_source_kinds!(List4, Sum4; (A NA IA V0) (B NB IB V1) (C NC IC V2) (D ND ID V3));
frame_source_kinds!(List5, Sum5; (A NA IA V0) (B NB IB V1) (C NC IC V2) (D ND ID V3) (E NE IE V4));
frame_source_kinds!(List6, Sum6; (A NA IA V0) (B NB IB V1) (C NC IC V2) (D ND ID V3) (E NE IE V4) (F NF IF V5));
frame_source_kinds!(List7, Sum7; (A NA IA V0) (B NB IB V1) (C NC IC V2) (D ND ID V3) (E NE IE V4) (F NF IF V5) (G NG IG V6));

// ---- what the driver's own components have to send ----

// ---- what the frame sources find of the established layer ----

// ---- kinds of packets ----

/// A kind of packet, as a type.
pub trait PacketKind: 'static {
    /// The kind.
    const KIND: PlannedPacketKind;
}

macro_rules! packet_kinds {
    ($($(#[$doc:meta])* $name:ident => $kind:ident;)*) => {$(
        $(#[$doc])*
        #[derive(Debug)]
        pub enum $name {}

        impl PacketKind for $name {
            const KIND: PlannedPacketKind = PlannedPacketKind::$kind;
        }
    )*};
}

packet_kinds! {
    /// [`PlannedPacketKind::Initial`] as a type.
    InitialPacket => Initial;
    /// [`PlannedPacketKind::Handshake`] as a type.
    HandshakePacket => Handshake;
    /// [`PlannedPacketKind::ZeroRtt`] as a type.
    ZeroRttPacket => ZeroRtt;
    /// [`PlannedPacketKind::OneRtt`] as a type.
    OneRttPacket => OneRtt;
    /// [`PlannedPacketKind::OneRttProbe`] as a type.
    OneRttProbePacket => OneRttProbe;
    /// [`PlannedPacketKind::SettlingProbe`] as a type.
    SettlingProbePacket => SettlingProbe;
}

// ---- one part's sources for a kind of packet ----

/// Which of one part's intents a packet of kind `K` may carry, and as what
/// item of the part's frame sources. Implemented by the marker type of the
/// part; a part with nothing for `K` gives no items.
pub trait FrameSourcePart<K: PacketKind>: SendIntentPart {
    /// The item for `intent`, if `K` may carry it.
    fn item(intent: &Self::SendIntents) -> Option<FrameSourceItemsOf<'_, Self>>;
}

/// The frame sources of the parts `L` for packets of kind `K`.
#[derive(Debug)]
pub struct PartsFrameSources<K, L>(PhantomData<fn() -> (K, L)>);

impl<K: PacketKind> FrameSourceSet for PartsFrameSources<K, List0> {
    type Intents = Sum0;
    type Item<'a> = Sum0;

    fn item(intent: &Sum0) -> Option<Sum0> {
        match *intent {}
    }
}

// ---- handing an item to its part ----

mod protocol_sources;
