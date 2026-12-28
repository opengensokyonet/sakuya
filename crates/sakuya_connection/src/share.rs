//! How a composition keys its logical paths and identifies its link paths,
//! from the folded [`Protocol::LogicalPath`].
use core::fmt::Debug;

use crate::{
    clock::LinkIdOf,
    layer::LogicalPathKey,
    protocol::{Protocol, ProtocolList, ProtocolOf},
};

/// A connection's check when it handles a request to construct a path.
/// The check runs before the path's components allocate any resources.
pub trait PathAdmission<K>: Default + 'static {
    /// Consume permission to build this path. A stale request returns false.
    fn admit(&mut self, key: &K) -> bool;
}

/// Compositions without a reservation protocol need no additional state.
impl<K> PathAdmission<K> for () {
    fn admit(&mut self, _: &K) -> bool {
        true
    }
}

/// How a folded [`Protocol`] defines the key of a logical path, its initial
/// key, and the identifier of a link path.
pub trait LogicalPathSpec: 'static {
    /// The key of a logical path.
    type Key: LogicalPathKey;
    /// State for checking deferred path creation requests.
    type Admission: PathAdmission<Self::Key> = ();
    /// What identifies a link path where one link path is told from another
    /// beyond the tree, such as where an acknowledgment came back from,
    /// given the identity of a link `Id`.
    type LinkPathIdentifier<Id: Clone + Eq + Debug + 'static>: Clone + Eq + Debug + 'static;

    /// The key of the connection's initial logical path.
    fn initial_key() -> Self::Key;

    /// The identifier of the link path of the logical path `path` over the
    /// logical link `link`.
    fn link_path_identifier<Id: Clone + Eq + Debug + 'static>(
        path: &Self::Key,
        link: &Id,
    ) -> Self::LinkPathIdentifier<Id>;
}

/// The logical path specification of a single-path connection: its only
/// logical path key is [`SoleLogicalPath`], and a link path is identified by
/// its logical link identity alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SingleLogicalPath;

impl LogicalPathSpec for SingleLogicalPath {
    type Key = SoleLogicalPath;
    type LinkPathIdentifier<Id: Clone + Eq + Debug + 'static> = Id;

    fn initial_key() -> SoleLogicalPath {
        SoleLogicalPath
    }

    fn link_path_identifier<Id: Clone + Eq + Debug + 'static>(
        _: &SoleLogicalPath,
        link: &Id,
    ) -> Id {
        link.clone()
    }
}

/// The key of a logical path, from the folded [`Protocol::LogicalPath`].
pub trait LogicalPathKeys {
    /// Connection-wide QUIC Bit rules used when adding a link path.
    type QuicBit: crate::protocol::QuicBitSpec;
    /// The key of a logical path.
    type Key: LogicalPathKey;
    /// State for checking deferred path creation requests.
    type Admission: PathAdmission<Self::Key> = ();
    /// What identifies a link path where one link path is told from another
    /// beyond the tree, such as where an acknowledgment came back from,
    /// given the identity of a link `Id`: `Id` when the connection has a
    /// single logical path, otherwise the key and the logical link.
    type LinkPathIdentifier<Id: Clone + Eq + Debug + 'static>: Clone + Eq + Debug + 'static;
    /// The identifier of the link path of the logical path `path` over the
    /// logical link `link`.
    fn link_path_identifier<Id: Clone + Eq + Debug + 'static>(
        path: &Self::Key,
        link: &Id,
    ) -> Self::LinkPathIdentifier<Id>;
}

impl<L: ProtocolList> LogicalPathKeys for L {
    type QuicBit = <ProtocolOf<L> as Protocol>::QuicBit;
    type Key = <<ProtocolOf<L> as Protocol>::LogicalPath as LogicalPathSpec>::Key;
    type Admission = <<ProtocolOf<L> as Protocol>::LogicalPath as LogicalPathSpec>::Admission;
    type LinkPathIdentifier<Id: Clone + Eq + Debug + 'static> =
        <<ProtocolOf<L> as Protocol>::LogicalPath as LogicalPathSpec>::LinkPathIdentifier<Id>;

    fn link_path_identifier<Id: Clone + Eq + Debug + 'static>(
        path: &Self::Key,
        link: &Id,
    ) -> Self::LinkPathIdentifier<Id> {
        <<ProtocolOf<L> as Protocol>::LogicalPath as LogicalPathSpec>::link_path_identifier(
            path, link,
        )
    }
}

/// A list of protocol parts whose initial logical path key can be constructed
/// without assuming [`SoleLogicalPath`].
pub trait InitialLogicalPathKey: LogicalPathKeys {
    /// The key of the connection's initial logical path.
    fn initial_key() -> Self::Key;
}

impl<L: ProtocolList> InitialLogicalPathKey for L {
    fn initial_key() -> Self::Key {
        <<ProtocolOf<L> as Protocol>::LogicalPath as LogicalPathSpec>::initial_key()
    }
}

/// The key of the one logical path of a connection with a single logical path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SoleLogicalPath;

/// The key of a logical path of the list of parts `L`.
pub type PathKey<L> = <L as LogicalPathKeys>::Key;
/// The identifier of a link path of the choices `T` and the list of parts
/// `L`.
pub type LinkPathIdentifierOf<T, L> = <L as LogicalPathKeys>::LinkPathIdentifier<LinkIdOf<T>>;
