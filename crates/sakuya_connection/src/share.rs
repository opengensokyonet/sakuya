//! What each protocol part contributes to a connection's logical paths.
//!
//! A part may contribute fields to the identity of a logical path
//! ([`LogicalPathKeyShare`]).
use core::fmt::Debug;

use nitori_hetero::list::{Concat, FullList, List, List0, NonEmpty, for_list_shapes};

use crate::clock::LinkIdOf;
use crate::layer::LogicalPathKey;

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
type First<L> = <L as NonEmpty>::Head;
type Rest<L> = <L as NonEmpty>::Tail;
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
