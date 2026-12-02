//! Frame sources: what writes the planned content into a packet and takes
//! back what comes of it, and how the parts' frame sources make up the
//! sets each kind of packet carries.
//!
//! A frame source ([`FrameSource`]) gets one planned item at a time, with
//! an open packet of its class, and hands back what it holds afterwards;
//! each frame it writes leaves a summary in the packet's record, which
//! comes back to it when the packet is delivered or lost. An intent of it
//! that was refused, or that the strategy ended, comes back to it as
//! unfulfilled.
//!
//! What the driver's own components have to send is not published: each
//! part says what its components in a lineage have to send now
//! ([`DriverContentPart`]), and the list of parts gathers it
//! ([`DriverContentOf`]).
//!
//! A part lists the kinds of its frame sources ([`FrameSourceKind`], in
//! [`SendIntentPart::FrameSources`]); each kind says how its source is
//! found in a lineage ([`FindFrameSource`]). The items, the summaries and
//! the handing of an item or a summary to its source follow from the list
//! ([`FrameSourceKinds`], [`SupplyFrameSources`], [`FeedFrameSources`]).
//! Each part says, for each kind of packet ([`PacketKind`]), which of its
//! intents that packet may carry and as what item ([`FrameSourcePart`]);
//! the set of a composition is the sum of its parts' ([`PartsFrameSources`]),
//! with a part that has nothing for a kind of packet giving no items. The
//! filling hands an item to the part it belongs to
//! ([`PartsFrameSourceDispatch`]), which finds the frame source in the view
//! it is given and sets the packet's class to that source's.

use core::marker::PhantomData;
use sakuya_wire_v1::frame::write::FlightClassType;

use nitori_hetero::list::{NonEmpty, for_list_shapes};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_v1::send_options::destination::Unfulfilled;
use sakuya_wire::parts::{
    FullList, FullSum, List0, List1, List2, List3, List4, List5, List6, List7, Sum0, Sum1, Sum2,
    Sum3, Sum4, Sum5, Sum6, Sum7,
};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    feedback::InjectSummary,
    send_strategy::{
        DriverContent, FrameSourceSet, PlannedPacketKind, SendIntentPart, SendIntentsOf,
    },
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    take::{AppendEach, Lineage, OptionalRefs},
    write::{ClassOfSource, OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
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
    /// this kind go back to ([`FeedFrameSources`]): by default the kind
    /// itself. A kind whose source is found only in the lineages it writes
    /// in, and whose frames need nothing when they come back, names
    /// [`IgnoredFeedback`] of itself, which is found in any lineage.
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

/// The source of [`IgnoredFeedback`]: it writes nothing, and nothing is
/// done when a frame of its kind comes back.
#[derive(Debug)]
pub struct IgnoringFrameSource<K, I>(PhantomData<fn() -> (K, I)>);

impl<K: FrameSourceKind, I> FrameSource for IgnoringFrameSource<K, I> {
    type Summary = K::Summary<I>;
    type Class = sakuya_wire_v1::frame::write::InFlightClass;
    type Item<'a> = K::Item<'a>;

    fn supply<W, P, Idx>(
        &mut self,
        _: Self::Item<'_>,
        packet: OpenPacket<W, Self::Class, P>,
    ) -> Supplied<W, Self::Class, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        P: PacketPosition,
    {
        Supplied::Open(packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, _: Self::Summary) {}

    fn lost(&mut self, _: PacketNumberSpaceKind, _: &Self::Summary) {}

    fn unfulfilled(&mut self, _: Self::Item<'_>, _: Unfulfilled) {}
}

impl<T: ConnectionChoices, L, V, K: FrameSourceKind> FindFrameSource<T, L, V, ()>
    for IgnoredFeedback<K>
{
    type Source<'l, 'r>
        = IgnoringFrameSource<K, InstantOf<T>>
    where
        V: 'l,
        'r: 'l;

    fn find<'l, 'r>(_: &'l mut Lineage<'r, V>, _: InstantOf<T>) -> Self::Source<'l, 'r> {
        IgnoringFrameSource(PhantomData)
    }
}

/// How a frame source of this kind is found in a lineage: implemented by
/// the marker type of the kind.
///
/// `T` is the choices, `L` the composition's list of parts, `V` the list
/// of the lineage and `H` what the impl infers the positions of what it
/// finds by.
pub trait FindFrameSource<T: ConnectionChoices, L, V, H>: FrameSourceKind {
    /// The source, borrowing what it is made of from the lineage.
    type Source<'l, 'r>: for<'a> FrameSource<Item<'a> = Self::Item<'a>, Summary = Self::Summary<InstantOf<T>>>
    where
        V: 'l,
        'r: 'l;

    /// The source in `lineage` at `now`.
    fn find<'l, 'r>(lineage: &'l mut Lineage<'r, V>, now: InstantOf<T>) -> Self::Source<'l, 'r>;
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

/// Handing an item to the frame source of its kind: implemented for every
/// list of kinds that implement [`FindFrameSource`].
///
/// `S` is the summary of the composition's send attempts, which takes the
/// summary of every kind; `Hs` holds, for each kind, the positions of its
/// impl and the place of its summary in `S`.
pub trait SupplyFrameSources<T: ConnectionChoices, L, V, S, Hs>: FrameSourceKinds {
    /// Give `item` to its frame source in `lineage` at `now`, setting the
    /// packet's class to that source's, and hand back what the source
    /// handed back.
    fn supply<W, P>(
        lineage: &mut Lineage<'_, V>,
        now: InstantOf<T>,
        item: Self::Items<'_>,
        packet: OpenPacket<W, ClassOfSource, P>,
        fill: &W::FillToken,
    ) -> Supplied<W, ClassOfSource, P>
    where
        W: PacketWriting,
        W::Attempt: sakuya_recovery_v1::send_journals::PacketSendAttempt<Summary = S>,
        P: PacketPosition;
}

impl<T: ConnectionChoices, L, V, S> SupplyFrameSources<T, L, V, S, List0> for List0 {
    fn supply<W, P>(
        _: &mut Lineage<'_, V>,
        _: InstantOf<T>,
        item: Sum0,
        _: OpenPacket<W, ClassOfSource, P>,
        _: &W::FillToken,
    ) -> Supplied<W, ClassOfSource, P>
    where
        W: PacketWriting,
        W::Attempt: sakuya_recovery_v1::send_journals::PacketSendAttempt<Summary = S>,
        P: PacketPosition,
    {
        match item {}
    }
}

/// Handing a summary back to the frame source of its kind: implemented for
/// every list of kinds that implement [`FindFrameSource`].
///
/// `Hs` holds, for each kind, the positions of its impl.
pub trait FeedFrameSources<T: ConnectionChoices, L, V, Hs>: FrameSourceKinds {
    /// The packet of `space` that the frame of `summary` was written into
    /// was acknowledged; see [`FrameSource::delivered`].
    fn delivered(
        lineage: &mut Lineage<'_, V>,
        now: InstantOf<T>,
        space: PacketNumberSpaceKind,
        summary: Self::Summaries<InstantOf<T>>,
    );

    /// The packet of `space` that the frame of `summary` was written into
    /// was declared lost; see [`FrameSource::lost`].
    fn lost(
        lineage: &mut Lineage<'_, V>,
        now: InstantOf<T>,
        space: PacketNumberSpaceKind,
        summary: &Self::Summaries<InstantOf<T>>,
    );

    /// The intent that `item` stands for was not fulfilled for `cause`;
    /// see [`FrameSource::unfulfilled`].
    fn unfulfilled(
        lineage: &mut Lineage<'_, V>,
        now: InstantOf<T>,
        item: Self::Items<'_>,
        cause: Unfulfilled,
    );
}

impl<T: ConnectionChoices, L, V> FeedFrameSources<T, L, V, List0> for List0 {
    fn delivered(_: &mut Lineage<'_, V>, _: InstantOf<T>, _: PacketNumberSpaceKind, summary: Sum0) {
        match summary {}
    }

    fn lost(_: &mut Lineage<'_, V>, _: InstantOf<T>, _: PacketNumberSpaceKind, summary: &Sum0) {
        match *summary {}
    }

    fn unfulfilled(_: &mut Lineage<'_, V>, _: InstantOf<T>, item: Sum0, _: Unfulfilled) {
        match item {}
    }
}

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

        impl<T, L, V, S, $($kind, $need, $index,)+ R, Hs>
            SupplyFrameSources<T, L, V, S, $list<$(($need, $index),)+ Hs>>
                for $list<$($kind,)+ R>
        where
            T: ConnectionChoices,
            $($kind: FindFrameSource<T, L, V, $need>,
              S: InjectSummary<$kind::Summary<InstantOf<T>>, $index>,)+
            Hs: FullList,
            R: FullFrameSourceKinds + SupplyFrameSources<T, L, V, S, Hs>,
            for<'a> R: FrameSourceKinds<Items<'a> = R::TailItems<'a>>,
        {
            fn supply<W, P>(
                lineage: &mut Lineage<'_, V>,
                now: InstantOf<T>,
                item: Self::Items<'_>,
                packet: OpenPacket<W, ClassOfSource, P>,
                fill: &W::FillToken,
            ) -> Supplied<W, ClassOfSource, P>
            where
                W: PacketWriting,
                W::Attempt: sakuya_recovery_v1::send_journals::PacketSendAttempt<Summary = S>,
                P: PacketPosition,
            {
                match item {
                    $($sum::$variant(item) => driver::PacketForFrameSource::new(packet, fill)
                        .supply::<_, $index>(&mut $kind::find(lineage, now), item),)+
                    $sum::Next(rest) => R::supply(lineage, now, rest, packet, fill),
                }
            }
        }

        impl<T, L, V, $($kind, $need,)+ R, Hs>
            FeedFrameSources<T, L, V, $list<$($need,)+ Hs>> for $list<$($kind,)+ R>
        where
            T: ConnectionChoices,
            $($kind: FrameSourceKind,
              $kind::Feedback: for<'a> FindFrameSource<
                  T,
                  L,
                  V,
                  $need,
                  Item<'a> = $kind::Item<'a>,
                  Summary<InstantOf<T>> = $kind::Summary<InstantOf<T>>,
              >,)+
            Hs: FullList,
            R: FullFrameSourceKinds + FeedFrameSources<T, L, V, Hs>
                + FrameSourceKinds<Summaries<InstantOf<T>> = R::TailSummaries<InstantOf<T>>>,
            for<'a> R: FrameSourceKinds<Items<'a> = R::TailItems<'a>>,
        {
            fn delivered(
                lineage: &mut Lineage<'_, V>,
                now: InstantOf<T>,
                space: PacketNumberSpaceKind,
                summary: Self::Summaries<InstantOf<T>>,
            ) {
                match summary {
                    $($sum::$variant(summary) =>
                        $kind::Feedback::find(lineage, now).delivered(space, summary),)+
                    $sum::Next(rest) => R::delivered(lineage, now, space, rest),
                }
            }

            fn lost(
                lineage: &mut Lineage<'_, V>,
                now: InstantOf<T>,
                space: PacketNumberSpaceKind,
                summary: &Self::Summaries<InstantOf<T>>,
            ) {
                match summary {
                    $($sum::$variant(summary) =>
                        $kind::Feedback::find(lineage, now).lost(space, summary),)+
                    $sum::Next(rest) => R::lost(lineage, now, space, rest),
                }
            }

            fn unfulfilled(
                lineage: &mut Lineage<'_, V>,
                now: InstantOf<T>,
                item: Self::Items<'_>,
                cause: Unfulfilled,
            ) {
                match item {
                    $($sum::$variant(item) =>
                        $kind::Feedback::find(lineage, now).unfulfilled(item, cause),)+
                    $sum::Next(rest) => R::unfulfilled(lineage, now, rest, cause),
                }
            }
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

/// What one part's own components have to send on a link path at this
/// moment (`DriverContentPart`), read from a lineage: implemented by the
/// marker type of the part. A part whose content is all published through
/// the intake has none.
///
/// `T` is the choices, `L` the composition's list of parts, `V` the list
/// of the lineage and `H` what the impl infers the positions of what it
/// reads by.
pub trait DriverContentPart<T: ConnectionChoices, L: LogicalPathKeys, V, H>:
    SendIntentPart
{
    /// Put what the part's components in `lineage` have to send on
    /// `link_path` now into `out`: each intent made a value of the
    /// composition's sum by `inject`, and the facts of the link path's
    /// sealed close packet if the part keeps it.
    fn pending<J>(
        lineage: &Lineage<'_, V>,
        link_path: &LinkPathIdentifierOf<T, L>,
        out: &mut DriverContent<J>,
        inject: impl Fn(Self::SendIntents) -> J,
    );
}

/// What the own components of a list of parts have to send on a link path
/// at this moment, part by part ([`DriverContentPart`]); `Hs` holds, for
/// each part, the positions of its impl.
pub trait DriverContentOf<T: ConnectionChoices, L: LogicalPathKeys, V, Hs>: SendIntentsOf {
    /// Put what every part's components in `lineage` have to send on
    /// `link_path` now into `out`, each intent made a value of `J` by
    /// `inject`.
    fn pending<J>(
        lineage: &Lineage<'_, V>,
        link_path: &LinkPathIdentifierOf<T, L>,
        out: &mut DriverContent<J>,
        inject: impl Fn(Self::SendIntents) -> J,
    );
}

impl<T: ConnectionChoices, L: LogicalPathKeys, V> DriverContentOf<T, L, V, List0> for List0 {
    fn pending<J>(
        _: &Lineage<'_, V>,
        _: &LinkPathIdentifierOf<T, L>,
        _: &mut DriverContent<J>,
        _: impl Fn(Sum0) -> J,
    ) {
    }
}

// ---- what the frame sources find of the established layer ----

/// The components of the established layer the part's frame sources find in
/// a lineage (`EstablishedSourceComponentsPart`): a list of component
/// types, `List0` when they find none there.
///
/// The established layer is no node of a link path's or a logical path's
/// lineage; a lend that hands frames or their summaries to frame sources
/// borrows the components of the whole composition from it and appends
/// them to the lineage, each as a borrow that is `None` while there is no
/// such layer ([`OptionalRefs`]).
///
/// `T` is the choices of the composition, `L` the full list of parts.
pub trait EstablishedSourceComponentsPart<T, L> {
    /// The component types, in the order they are appended.
    type Components;
}

/// The components of the established layer the frame sources of a list of
/// parts find in a lineage: each part's, joined in the order of the list
/// ([`EstablishedSourceComponentsPart`]). `L` is the full list of parts.
///
pub trait EstablishedSourceComponentsOf<T, L> {
    /// The component types, in the order they are appended.
    type Components: OptionalRefs;
}

impl<T, L> EstablishedSourceComponentsOf<T, L> for List0 {
    type Components = List0;
}

type LocalComponents<T, L, P> =
    <<P as NonEmpty>::Head as EstablishedSourceComponentsPart<T, L>>::Components;
type RemainingComponents<T, L, P> =
    <<P as NonEmpty>::Tail as EstablishedSourceComponentsOf<T, L>>::Components;

macro_rules! established_source_components {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $(($ty:ident $value:ident))+) => {
        impl<T, L, $($ty,)+ $r: FullList> EstablishedSourceComponentsOf<T, L>
            for $krate::list::$shape<$($ty,)+ $r>
        where
            Self: NonEmpty<
                Head: EstablishedSourceComponentsPart<T, L>,
                Tail: EstablishedSourceComponentsOf<T, L>,
            >,
            LocalComponents<T, L, Self>: AppendEach<RemainingComponents<T, L, Self>, Out: OptionalRefs>,
        {
            type Components = <LocalComponents<T, L, Self> as
                AppendEach<RemainingComponents<T, L, Self>>>::Out;
        }
    };
}

for_list_shapes!(established_source_components);

/// The components of the established layer the frame sources of the list
/// of parts `L` of the choices `T` find in a lineage.
pub type EstablishedSourceComponentsOfParts<T, L> =
    <L as EstablishedSourceComponentsOf<T, L>>::Components;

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

/// Handing an item of a list of parts to the frame source it belongs to,
/// among those its part lists.
///
/// It is implemented for every list whose parts' lists of frame sources
/// implement [`SupplyFrameSources`]; `T` is the choices, `L` the whole
/// composition, `V` the list of the lineage the sending call finds the
/// frame sources in, `S` the summary of the composition's send attempts,
/// and `Hs` the positions of each part's impl.
pub trait PartsFrameSourceDispatch<T: ConnectionChoices, L, K: PacketKind, V, S, Hs>:
    Sized
where
    PartsFrameSources<K, Self>: FrameSourceSet,
{
    /// Give `item` to its frame source in `lineage` at `now`, setting the
    /// packet's class to that source's, and hand back what the source
    /// handed back.
    fn supply<W, P>(
        lineage: &mut Lineage<'_, V>,
        now: InstantOf<T>,
        item: <PartsFrameSources<K, Self> as FrameSourceSet>::Item<'_>,
        packet: OpenPacket<W, ClassOfSource, P>,
        fill: &W::FillToken,
    ) -> Supplied<W, ClassOfSource, P>
    where
        W: PacketWriting,
        W::Attempt: sakuya_recovery_v1::send_journals::PacketSendAttempt<Summary = S>,
        P: PacketPosition;
}

impl<T: ConnectionChoices, L, K: PacketKind, V, S> PartsFrameSourceDispatch<T, L, K, V, S, List0>
    for List0
{
    fn supply<W, P>(
        _: &mut Lineage<'_, V>,
        _: InstantOf<T>,
        item: Sum0,
        _: OpenPacket<W, ClassOfSource, P>,
        _: &W::FillToken,
    ) -> Supplied<W, ClassOfSource, P>
    where
        W: PacketWriting,
        W::Attempt: sakuya_recovery_v1::send_journals::PacketSendAttempt<Summary = S>,
        P: PacketPosition,
    {
        match item {}
    }
}

mod protocol_sources;
