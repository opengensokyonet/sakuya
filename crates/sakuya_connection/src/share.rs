//! What each part holds in each layer, and the flat views of a node's data.
//!
//! A composition is a list of parts (`sakuya_wire::parts::List![v1::Part, datagram::Part]`).
//! Every part writes a [`LayerShare`] for every layer: the data components
//! it keeps in each node of that layer and the kinds of calls it runs there,
//! `List0` where it has none. A node's data is the list of the parts' data in
//! the order of the list; a lend sees it flat, after the data of the nodes
//! above, each node's its own list ([`LineageLists`]).
use core::fmt::Debug;

use nitori_hetero::{
    list::{
        At, Concat, FullList, HeadTail, List, List0, List1, NonEmpty, ToMut, ToRef, for_list_shapes,
    },
    position::{In, Next},
};

use crate::clock::LinkIdOf;
use crate::layer::{
    Connection, Established, Layer, LinkEntry, LinkPath, LogicalPath, LogicalPathKey, Recovery,
};
use crate::take::{NodeCons, NodeNil};

/// What the part `Self` holds in each node of the layer `Lv`.
///
/// `T` is the choices of the composition, `L` the full list of parts.
pub trait LayerShare<T, L, Lv> {
    /// The data components, in the order of their positions in the node.
    type Data: SingleUnits;
    /// The units the data components are built in: a list of lists of
    /// components, joined end to end they are `Data`. By default every
    /// component is a unit of its own; a group of components built together
    /// by one [`Build`](crate::component::Build) is one unit.
    type Units = <Self::Data as SingleUnits>::Units;
    /// The kinds of calls, in the order of their positions after the data.
    type Calls;
    /// What the part needs given when the node is built, as a list; by
    /// default nothing.
    ///
    /// Only the connection layer uses it: the connection node is built from
    /// the parts' lists, in the order of the list of parts
    /// ([`ConnectionArgsOf`]). The other layers are built from structural
    /// facts, and what a part's components there need otherwise they read
    /// from the nodes above. A value only one call or component uses once
    /// is wrapped in an `Option` and taken out when it is built.
    type Args = List0;
    /// What the part keeps after the connection ended, as a value; by
    /// default nothing.
    ///
    /// Only the connection layer uses it: when the connection ends, its
    /// data components write it ([`DataComponent::remains`]) after the
    /// nodes below ended and before their own end, and the driver keeps
    /// the parts' list ([`RemainsOf`]) for the operations lent after the
    /// end ([`ConnectionDriver::lend`]), while the components themselves
    /// are dropped and give back what they hold.
    ///
    /// [`DataComponent::remains`]: crate::component::DataComponent::remains
    /// [`ConnectionDriver::lend`]: crate::driver::ConnectionDriver::lend
    type Remains: Default = List0;
}

/// A list of components, each a unit of its own.
pub trait SingleUnits: List {
    /// One list of one component for each component.
    type Units: List;
}
impl SingleUnits for List0 {
    type Units = List0;
}
type First<L> = <L as NonEmpty>::Head;
type Rest<L> = <L as NonEmpty>::Tail;
type Prepend<L, X> = <L as List>::Prepended<X>;

macro_rules! single_units {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $(($ty:ident $value:ident))+) => {
        impl<$($ty,)+ $r: FullList> SingleUnits for $krate::list::$shape<$($ty,)+ $r>
        where
            Self: NonEmpty<Tail: SingleUnits>,
        {
            type Units = Prepend<<Rest<Self> as SingleUnits>::Units, List1<First<Self>>>;
        }
    };
}
for_list_shapes!(single_units);

/// The shares of a list of parts in the layer `Lv`; `Full` is the whole list.
pub trait LayerShares<T, Full, Lv> {
    /// The data of a node: each part's data, in the order of the list.
    type Data: List;
    /// What the parts need given when a node is built: each part's list,
    /// in the order of the list.
    type Args: List;
    /// What the parts keep after the connection ended: each part's, in the
    /// order of the list.
    type Remains: Default + List;
}
impl<T, Full, Lv> LayerShares<T, Full, Lv> for List0 {
    type Data = List0;
    type Args = List0;
    type Remains = List0;
}
type PartData<T, Full, Lv, P> = <P as LayerShare<T, Full, Lv>>::Data;
type PartArgs<T, Full, Lv, P> = <P as LayerShare<T, Full, Lv>>::Args;
type PartRemains<T, Full, Lv, P> = <P as LayerShare<T, Full, Lv>>::Remains;
type SharesRemains<T, Full, Lv, L> = <L as LayerShares<T, Full, Lv>>::Remains;

macro_rules! layer_shares {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $(($ty:ident $value:ident))+) => {
        impl<T, Full, Lv, $($ty,)+ $r: FullList> LayerShares<T, Full, Lv>
            for $krate::list::$shape<$($ty,)+ $r>
        where
            Self: NonEmpty<Head: LayerShare<T, Full, Lv>, Tail: LayerShares<T, Full, Lv>>,
            Prepend<SharesRemains<T, Full, Lv, Rest<Self>>, PartRemains<T, Full, Lv, First<Self>>>: Default,
        {
            type Data = Prepend<<Rest<Self> as LayerShares<T, Full, Lv>>::Data, PartData<T, Full, Lv, First<Self>>>;
            type Args = Prepend<<Rest<Self> as LayerShares<T, Full, Lv>>::Args, PartArgs<T, Full, Lv, First<Self>>>;
            type Remains = Prepend<SharesRemains<T, Full, Lv, Rest<Self>>, PartRemains<T, Full, Lv, First<Self>>>;
        }
    };
}
for_list_shapes!(layer_shares);

/// What the connection node is built from: the list the parts declare in
/// the connection layer, one for each part in the order of the list of
/// parts `L`, as a node's data is.
pub type ConnectionArgsOf<T, L> = <L as LayerShares<T, L, Connection>>::Args;

/// What a part's arguments of the connection node hold for another part:
/// the arguments `A` of the components that part defines, which a part
/// composed of several gives once for each.
pub trait ContainsArgs<A> {
    /// The arguments `A` among these.
    fn args_mut(&mut self) -> &mut A;
}

/// What finds the arguments `A` among the parts' arguments of the
/// connection node, at the place `I` the compiler infers: the arguments of
/// the one part that holds them ([`ContainsArgs`]).
pub trait FindArgs<A, I> {
    /// The arguments `A`.
    fn find_args_mut(&mut self) -> &mut A;
}

macro_rules! find_args {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $($slots:tt)+) => {
        find_args!(@positions [$krate $shape $r] [] [0 1 2 3 4 5 6]; $($slots)+);
    };
    (@positions [$krate:ident $shape:ident $r:ident] [$($mapped:tt)*]
        [$index:literal $($indexes:literal)*]; ($ty:ident $value:ident) $($slots:tt)*
    ) => {
        find_args!(@positions [$krate $shape $r] [$($mapped)* ($ty $index)] [$($indexes)*]; $($slots)*);
    };
    (@positions [$krate:ident $shape:ident $r:ident] [$(($ty:ident $index:literal))+] [$($indexes:literal)*];) => {
        find_args!(@implement [$krate $shape $r] [$($ty),+]; $(($ty $index))+);
    };
    (@implement [$krate:ident $shape:ident $r:ident] $types:tt; $($slot:tt)+) => {
        $(find_args!(@one [$krate $shape $r] $types; $slot);)+
    };
    (@one [$krate:ident $shape:ident $r:ident] [$($types:ident),+]; ($ty:ident $index:literal)) => {
        impl<Argument, $($types,)+ $r: FullList> FindArgs<Argument, In<$index>>
            for $krate::list::$shape<$($types,)+ $r>
        where
            $ty: ContainsArgs<Argument>,
        {
            fn find_args_mut(&mut self) -> &mut Argument {
                <Self as At<In<$index>>>::at_mut(self).args_mut()
            }
        }
    };
}
for_list_shapes!(find_args);

macro_rules! find_args_tail {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $(($ty:ident $value:ident))+) => {
        impl<Argument, I, $($ty,)+ $r: FullList + FindArgs<Argument, I>> FindArgs<Argument, Next<I>>
            for $krate::list::$shape<$($ty,)+ $r>
        {
            fn find_args_mut(&mut self) -> &mut Argument {
                let Self($($value,)+ $tail) = self;
                $(let _ = $value;)+
                $tail.find_args_mut()
            }
        }
    };
}
for_list_shapes!(find_args_tail);

/// What the parts `L` keep after the connection ended: each part's, in the
/// order of the list.
pub type RemainsOf<T, L> = <L as LayerShares<T, L, Connection>>::Remains;

/// The data of a node of the layer `Lv`.
pub type NodeData<T, L, Lv> = <L as LayerShares<T, L, Lv>>::Data;
/// The data of a node of the layer `Lv`, flat: one mutable borrow for each
/// component.
pub type FlatData<'v, T, L, Lv> = <NodeData<T, L, Lv> as FlatMut<'v>>::Out;

/// A node's data borrowed flat: one list of mutable borrows, whatever part
/// owns them.
pub trait FlatMut<'a> {
    /// The flat list of borrows.
    type Out;
    /// Borrow every component.
    fn flat_mut(&'a mut self) -> Self::Out;
}
impl<'a, L: ToMut<'a>> FlatMut<'a> for L
where
    L::Output: Flatten<Mutable>,
{
    type Out = <L::Output as Flatten<Mutable>>::Output;

    #[inline]
    fn flat_mut(&'a mut self) -> Self::Out {
        self.to_mut().flatten()
    }
}

/// A node's data read-only and flat: every component of every part,
/// in order, as one list of shared borrows.
pub trait FlatRef<'a> {
    /// The flat list of borrows.
    type Out;
    /// Borrow every component.
    fn flat_ref(&'a self) -> Self::Out;
}
impl<'a, L: ToRef<'a>> FlatRef<'a> for L
where
    L::Output: Flatten<Shared>,
{
    type Out = <L::Output as Flatten<Shared>>::Output;

    #[inline]
    fn flat_ref(&'a self) -> Self::Out {
        self.to_ref().flatten()
    }
}

#[doc(hidden)]
pub enum Mutable {}
#[doc(hidden)]
pub enum Shared {}

#[doc(hidden)]
pub trait BorrowedRow<Mode> {
    type Output: List;
    fn borrow_row(self) -> Self::Output;
}

impl<'a, L: ToMut<'a>> BorrowedRow<Mutable> for &'a mut L {
    type Output = L::Output;
    fn borrow_row(self) -> Self::Output {
        self.to_mut()
    }
}

impl<'a, L: ToRef<'a>> BorrowedRow<Shared> for &'a L {
    type Output = L::Output;
    fn borrow_row(self) -> Self::Output {
        self.to_ref()
    }
}

#[doc(hidden)]
pub trait Flatten<Mode> {
    type Output: List;
    fn flatten(self) -> Self::Output;
}

impl<Mode> Flatten<Mode> for List0 {
    type Output = List0;
    fn flatten(self) -> List0 {
        List0
    }
}

type Flattened<Mode, L> = <L as Flatten<Mode>>::Output;
type Row<Mode, L> = <L as BorrowedRow<Mode>>::Output;

macro_rules! flatten_rows {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $(($ty:ident $value:ident))+) => {
        impl<Mode, $($ty,)+ $r: FullList> Flatten<Mode> for $krate::list::$shape<$($ty,)+ $r>
        where
            Self: NonEmpty<Head: BorrowedRow<Mode>, Tail: Flatten<Mode>>,
            Row<Mode, First<Self>>: Concat<Flattened<Mode, Rest<Self>>>,
        {
            type Output = <Row<Mode, First<Self>> as Concat<Flattened<Mode, Rest<Self>>>>::Output;

            fn flatten(self) -> Self::Output {
                let HeadTail { head, tail } = self.pop_head();
                head.borrow_row().concat(tail.flatten())
            }
        }
    };
}
for_list_shapes!(flatten_rows);

/// What a part adds to the key of a logical path.
///
/// A part whose logical paths need no key of their own, as QUIC version 1
/// with its one logical path, adds `List0`.
pub trait LogicalPathKeyShare {
    /// The fields the part adds, as a list.
    type Fields: List;
}

/// The key of a logical path, from the fields the parts add.
pub trait LogicalPathKeys {
    /// The fields of all parts, joined.
    type Fields: List;
    /// The key: [`SoleLogicalPath`] when no part adds a field, otherwise the
    /// list of fields.
    type Key: LogicalPathKey;
    /// What identifies a link path where one link path is told from another
    /// beyond the tree, such as where an acknowledgment came back from,
    /// given the identity of a link `Id`: `Id` when no part adds a field,
    /// otherwise the key and the logical link.
    type LinkPathIdentifier<Id: Clone + Eq + Debug + 'static>: Clone + Eq + Debug + 'static;
    /// The identifier of the link path of the logical path `path` over the
    /// logical link `link`.
    fn link_path_identifier<Id: Clone + Eq + Debug + 'static>(
        path: &Self::Key,
        link: &Id,
    ) -> Self::LinkPathIdentifier<Id>;
}
impl LogicalPathKeys for List0 {
    type Fields = List0;
    type Key = SoleLogicalPath;
    type LinkPathIdentifier<Id: Clone + Eq + Debug + 'static> = Id;
    fn link_path_identifier<Id: Clone + Eq + Debug + 'static>(
        _: &SoleLogicalPath,
        link: &Id,
    ) -> Id {
        link.clone()
    }
}
type FieldsOf<L> = <L as LogicalPathKeys>::Fields;
type PartFields<P> = <P as LogicalPathKeyShare>::Fields;
type JoinedFields<L> = <PartFields<First<L>> as Concat<FieldsOf<Rest<L>>>>::Output;

macro_rules! logical_path_keys {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $(($ty:ident $value:ident))+) => {
        impl<$($ty,)+ $r: FullList> LogicalPathKeys for $krate::list::$shape<$($ty,)+ $r>
        where
            Self: NonEmpty<Head: LogicalPathKeyShare, Tail: LogicalPathKeys>,
            PartFields<First<Self>>: Concat<FieldsOf<Rest<Self>>>,
            JoinedFields<Self>: KeyOfFields,
        {
            type Fields = JoinedFields<Self>;
            type Key = <Self::Fields as KeyOfFields>::Key;
            type LinkPathIdentifier<Id: Clone + Eq + Debug + 'static> =
                <Self::Fields as KeyOfFields>::LinkPathIdentifier<Id>;

            fn link_path_identifier<Id: Clone + Eq + Debug + 'static>(
                path: &Self::Key,
                link: &Id,
            ) -> Self::LinkPathIdentifier<Id> {
                <Self::Fields as KeyOfFields>::link_path_identifier(path, link)
            }
        }
    };
}
for_list_shapes!(logical_path_keys);

/// The key of a logical path made of a list of fields.
pub trait KeyOfFields {
    /// The key.
    type Key: LogicalPathKey;
    /// The identifier of a link path, given the identity of a link `Id`.
    type LinkPathIdentifier<Id: Clone + Eq + Debug + 'static>: Clone + Eq + Debug + 'static;
    /// The identifier of the link path of the logical path `key` over the
    /// logical link `link`.
    fn link_path_identifier<Id: Clone + Eq + Debug + 'static>(
        key: &Self::Key,
        link: &Id,
    ) -> Self::LinkPathIdentifier<Id>;
}
impl KeyOfFields for List0 {
    type Key = SoleLogicalPath;
    type LinkPathIdentifier<Id: Clone + Eq + Debug + 'static> = Id;
    fn link_path_identifier<Id: Clone + Eq + Debug + 'static>(
        _: &SoleLogicalPath,
        link: &Id,
    ) -> Id {
        link.clone()
    }
}
macro_rules! key_of_fields {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $(($ty:ident $value:ident))+) => {
        impl<$($ty,)+ $r: FullList> KeyOfFields for $krate::list::$shape<$($ty,)+ $r>
        where
            Self: LogicalPathKey,
        {
            type Key = Self;
            type LinkPathIdentifier<Id: Clone + Eq + Debug + 'static> = (Self, Id);

            fn link_path_identifier<Id: Clone + Eq + Debug + 'static>(
                key: &Self,
                link: &Id,
            ) -> Self::LinkPathIdentifier<Id> {
                (key.clone(), link.clone())
            }
        }
    };
}
for_list_shapes!(key_of_fields);

/// The key of the one logical path of a connection whose parts add no field
/// to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SoleLogicalPath;

/// The key of a logical path of the list of parts `L`.
pub type PathKey<L> = <L as LogicalPathKeys>::Key;
/// The identifier of a link path of the choices `T` and the list of parts
/// `L`.
pub type LinkPathIdentifierOf<T, L> = <L as LogicalPathKeys>::LinkPathIdentifier<LinkIdOf<T>>;

/// A list of parts with a share in every layer.
pub trait PartList<T>:
    LayerShares<T, Self, Connection>
    + LayerShares<T, Self, LinkEntry>
    + LayerShares<T, Self, LogicalPath>
    + LayerShares<T, Self, LinkPath>
    + LayerShares<T, Self, Established>
    + LayerShares<T, Self, Recovery>
    + LogicalPathKeys
    + Sized
    + 'static
{
}
impl<T, L> PartList<T> for L where
    L: LayerShares<T, L, Connection>
        + LayerShares<T, L, LinkEntry>
        + LayerShares<T, L, LogicalPath>
        + LayerShares<T, L, LinkPath>
        + LayerShares<T, L, Established>
        + LayerShares<T, L, Recovery>
        + LogicalPathKeys
        + 'static
{
}

/// The lists a lend of each layer sees: a node's data after the data of the
/// nodes above it, one flat list for each node in [`NodeCons`] cells (the
/// connection's alone is one flat list), so that the positions of the
/// components of the nodes below do not count those of the nodes above.
///
/// Implemented for every list of parts whose data can be borrowed flat.
pub trait LineageLists<'v, T>: PartList<T> {
    /// A lend of the connection node.
    type Connection;
    /// A lend of a logical link entry: the connection, the entry.
    type LinkEntry;
    /// A lend of a logical path: the connection, the logical path.
    type LogicalPath;
    /// What a link path is built from: the connection, its entry, its
    /// logical path.
    type LinkPathParents;
    /// A lend of a link path: its parents, the link path.
    type LinkPath;
    /// A lend of the established layer: the connection, the layer.
    type Established;
    /// A lend of a recovery layer: the link path's lineage, the layer.
    type Recovery;
    /// The connection.
    fn connection(c: &'v mut NodeData<T, Self, Connection>) -> Self::Connection;
    /// An entry.
    fn link_entry(
        c: &'v mut NodeData<T, Self, Connection>,
        e: &'v mut NodeData<T, Self, LinkEntry>,
    ) -> Self::LinkEntry;
    /// A logical path.
    fn logical_path(
        c: &'v mut NodeData<T, Self, Connection>,
        l: &'v mut NodeData<T, Self, LogicalPath>,
    ) -> Self::LogicalPath;
    /// A link path's parents.
    fn link_path_parents(
        c: &'v mut NodeData<T, Self, Connection>,
        e: &'v mut NodeData<T, Self, LinkEntry>,
        l: &'v mut NodeData<T, Self, LogicalPath>,
    ) -> Self::LinkPathParents;
    /// A link path.
    fn link_path(
        c: &'v mut NodeData<T, Self, Connection>,
        e: &'v mut NodeData<T, Self, LinkEntry>,
        l: &'v mut NodeData<T, Self, LogicalPath>,
        k: &'v mut NodeData<T, Self, LinkPath>,
    ) -> Self::LinkPath;
    /// The established layer.
    fn established(
        c: &'v mut NodeData<T, Self, Connection>,
        s: &'v mut NodeData<T, Self, Established>,
    ) -> Self::Established;
    /// A recovery layer.
    fn recovery(
        c: &'v mut NodeData<T, Self, Connection>,
        e: &'v mut NodeData<T, Self, LinkEntry>,
        l: &'v mut NodeData<T, Self, LogicalPath>,
        k: &'v mut NodeData<T, Self, LinkPath>,
        r: &'v mut NodeData<T, Self, Recovery>,
    ) -> Self::Recovery;
}

/// A list of parts whose data can be borrowed flat for any lifetime: one
/// bound in place of `for<'v> L: LineageLists<'v, T>`, which comes with it.
pub trait LineagePartList<T>: for<'v> LineageLists<'v, T> {}
impl<T, L> LineagePartList<T> for L where L: for<'v> LineageLists<'v, T> {}

impl<'v, T, L: PartList<T>> LineageLists<'v, T> for L
where
    NodeData<T, L, Connection>: FlatMut<'v> + 'v,
    NodeData<T, L, LinkEntry>: FlatMut<'v> + 'v,
    NodeData<T, L, LogicalPath>: FlatMut<'v> + 'v,
    NodeData<T, L, LinkPath>: FlatMut<'v> + 'v,
    NodeData<T, L, Established>: FlatMut<'v> + 'v,
    NodeData<T, L, Recovery>: FlatMut<'v> + 'v,
{
    type Connection = FlatData<'v, T, L, Connection>;
    type LinkEntry =
        NodeCons<FlatData<'v, T, L, Connection>, NodeCons<FlatData<'v, T, L, LinkEntry>, NodeNil>>;
    type LogicalPath = NodeCons<
        FlatData<'v, T, L, Connection>,
        NodeCons<FlatData<'v, T, L, LogicalPath>, NodeNil>,
    >;
    type LinkPathParents = NodeCons<
        FlatData<'v, T, L, Connection>,
        NodeCons<FlatData<'v, T, L, LinkEntry>, NodeCons<FlatData<'v, T, L, LogicalPath>, NodeNil>>,
    >;
    type LinkPath = NodeCons<
        FlatData<'v, T, L, Connection>,
        NodeCons<
            FlatData<'v, T, L, LinkEntry>,
            NodeCons<
                FlatData<'v, T, L, LogicalPath>,
                NodeCons<FlatData<'v, T, L, LinkPath>, NodeNil>,
            >,
        >,
    >;
    type Established = NodeCons<
        FlatData<'v, T, L, Connection>,
        NodeCons<FlatData<'v, T, L, Established>, NodeNil>,
    >;
    type Recovery = NodeCons<
        FlatData<'v, T, L, Connection>,
        NodeCons<
            FlatData<'v, T, L, LinkEntry>,
            NodeCons<
                FlatData<'v, T, L, LogicalPath>,
                NodeCons<
                    FlatData<'v, T, L, LinkPath>,
                    NodeCons<FlatData<'v, T, L, Recovery>, NodeNil>,
                >,
            >,
        >,
    >;
    #[inline]
    fn connection(c: &'v mut NodeData<T, L, Connection>) -> Self::Connection {
        c.flat_mut()
    }
    #[inline]
    fn link_entry(
        c: &'v mut NodeData<T, L, Connection>,
        e: &'v mut NodeData<T, L, LinkEntry>,
    ) -> Self::LinkEntry {
        two_nodes(c.flat_mut(), e.flat_mut())
    }
    #[inline]
    fn logical_path(
        c: &'v mut NodeData<T, L, Connection>,
        l: &'v mut NodeData<T, L, LogicalPath>,
    ) -> Self::LogicalPath {
        two_nodes(c.flat_mut(), l.flat_mut())
    }
    #[inline]
    fn link_path_parents(
        c: &'v mut NodeData<T, L, Connection>,
        e: &'v mut NodeData<T, L, LinkEntry>,
        l: &'v mut NodeData<T, L, LogicalPath>,
    ) -> Self::LinkPathParents {
        NodeCons {
            head: c.flat_mut(),
            tail: two_nodes(e.flat_mut(), l.flat_mut()),
        }
    }
    #[inline]
    fn link_path(
        c: &'v mut NodeData<T, L, Connection>,
        e: &'v mut NodeData<T, L, LinkEntry>,
        l: &'v mut NodeData<T, L, LogicalPath>,
        k: &'v mut NodeData<T, L, LinkPath>,
    ) -> Self::LinkPath {
        NodeCons {
            head: c.flat_mut(),
            tail: NodeCons {
                head: e.flat_mut(),
                tail: two_nodes(l.flat_mut(), k.flat_mut()),
            },
        }
    }
    #[inline]
    fn established(
        c: &'v mut NodeData<T, L, Connection>,
        s: &'v mut NodeData<T, L, Established>,
    ) -> Self::Established {
        two_nodes(c.flat_mut(), s.flat_mut())
    }
    #[inline]
    fn recovery(
        c: &'v mut NodeData<T, L, Connection>,
        e: &'v mut NodeData<T, L, LinkEntry>,
        l: &'v mut NodeData<T, L, LogicalPath>,
        k: &'v mut NodeData<T, L, LinkPath>,
        r: &'v mut NodeData<T, L, Recovery>,
    ) -> Self::Recovery {
        NodeCons {
            head: c.flat_mut(),
            tail: NodeCons {
                head: e.flat_mut(),
                tail: NodeCons {
                    head: l.flat_mut(),
                    tail: two_nodes(k.flat_mut(), r.flat_mut()),
                },
            },
        }
    }
}

#[inline]
/// The borrows of a lineage of two nodes.
fn two_nodes<A, B>(a: A, b: B) -> NodeCons<A, NodeCons<B, NodeNil>> {
    NodeCons {
        head: a,
        tail: NodeCons {
            head: b,
            tail: NodeNil,
        },
    }
}

/// The lists a layer's lends and builds see.
pub trait LayerLineage: Layer {
    /// The flat list a lend of a node of this layer sees.
    type List<'v, T, L: LineageLists<'v, T>>;
    /// The flat list a node of this layer is built from and ended with: the
    /// data of the nodes above it.
    type Parents<'v, T, L: LineageLists<'v, T>>;
    /// How many of the layers above, from the connection down, a lend of
    /// this layer sees before its own data, as layer indices.
    #[doc(hidden)]
    const ABOVE: &'static [usize];
}
impl LayerLineage for Connection {
    type List<'v, T, L: LineageLists<'v, T>> = L::Connection;
    type Parents<'v, T, L: LineageLists<'v, T>> = List0;
    const ABOVE: &'static [usize] = &[];
}
impl LayerLineage for LinkEntry {
    type List<'v, T, L: LineageLists<'v, T>> = L::LinkEntry;
    type Parents<'v, T, L: LineageLists<'v, T>> = L::Connection;
    const ABOVE: &'static [usize] = &[0];
}
impl LayerLineage for LogicalPath {
    type List<'v, T, L: LineageLists<'v, T>> = L::LogicalPath;
    type Parents<'v, T, L: LineageLists<'v, T>> = L::Connection;
    const ABOVE: &'static [usize] = &[0];
}
impl LayerLineage for LinkPath {
    type List<'v, T, L: LineageLists<'v, T>> = L::LinkPath;
    type Parents<'v, T, L: LineageLists<'v, T>> = L::LinkPathParents;
    const ABOVE: &'static [usize] = &[0, 1, 2];
}
impl LayerLineage for Established {
    type List<'v, T, L: LineageLists<'v, T>> = L::Established;
    type Parents<'v, T, L: LineageLists<'v, T>> = L::Connection;
    const ABOVE: &'static [usize] = &[0];
}
impl LayerLineage for Recovery {
    type List<'v, T, L: LineageLists<'v, T>> = L::Recovery;
    type Parents<'v, T, L: LineageLists<'v, T>> = L::LinkPath;
    const ABOVE: &'static [usize] = &[0, 1, 2, 3];
}
