//! What each protocol part contributes to a connection and its logical paths.
//!
//! A composition uses the connection arguments of each part in protocol order
//! ([`ConnectionArgsOf`]). A part may also contribute to the identity of a
//! logical path ([`LogicalPathKeyShare`]).
use core::fmt::Debug;

use nitori_hetero::list::{Concat, FullList, List, List0, List1, NonEmpty, for_list_shapes};

use crate::clock::LinkIdOf;
use crate::layer::{
    Connection, Established, LinkEntry, LinkPath, LogicalPath, LogicalPathKey, Recovery,
};

/// What the part `Self` holds in each node of the layer `Lv`.
///
/// `T` is the choices of the composition, `L` the full list of parts.
pub trait LayerShare<T, L, Lv> {
    /// The data components, in the order of their positions in the node.
    type Data: SingleUnits;
    /// The units the data components are built in. Concatenating their
    /// component lists gives `Data`. Each component is a unit by default.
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
    /// Only the connection layer uses it.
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
