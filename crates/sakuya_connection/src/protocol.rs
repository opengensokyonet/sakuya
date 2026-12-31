//! Left-folded protocol capabilities of a composition's list of parts.
//!
//! A composition lists QUIC version 1 ([`v1::Part`](crate::v1::Part)) first,
//! followed by zero or more extensions. Each part transforms the accumulated
//! [`Protocol`] from [`Empty`] via [`ProtocolStep`], folded from left to
//! right by [`ProtocolFold`] into [`ProtocolOf`].
//!
//! Because [`v1::Part`](crate::v1::Part) implements [`ProtocolStep<Empty>`]
//! only, and extensions implement [`ProtocolStep<Prev>`] only for
//! `Prev: Protocol`, the type system rejects missing bases, extensions ordered
//! before the base, and duplicate bases at compile time:
//!
//! A valid list starting with version 1 satisfies [`ProtocolList`]:
//!
//! ```
//! use sakuya_connection::{
//!     protocol::{Protocol, ProtocolList, ProtocolStep},
//!     v1,
//! };
//! use sakuya_wire::parts::List;
//!
//! struct ExtPart;
//! impl<Prev: Protocol> ProtocolStep<Prev> for ExtPart {
//!     type Output = Prev;
//! }
//!
//! fn requires_protocol_list<L: ProtocolList>() {}
//! requires_protocol_list::<List![v1::Part, ExtPart]>();
//! ```
//!
//! An empty list (missing base) fails [`ProtocolList`]:
//!
//! ```compile_fail,E0277
//! use nitori_hetero::list::List0;
//! use sakuya_connection::protocol::ProtocolList;
//!
//! fn requires_protocol_list<L: ProtocolList>() {}
//! requires_protocol_list::<List0>();
//! ```
//!
//! An extension placed before [`v1::Part`](crate::v1::Part) fails [`ProtocolList`]:
//!
//! ```compile_fail,E0277
//! use sakuya_connection::{
//!     protocol::{Protocol, ProtocolList, ProtocolStep},
//!     v1,
//! };
//! use sakuya_wire::parts::List;
//!
//! struct ExtPart;
//! impl<Prev: Protocol> ProtocolStep<Prev> for ExtPart {
//!     type Output = Prev;
//! }
//!
//! fn requires_protocol_list<L: ProtocolList>() {}
//! requires_protocol_list::<List![ExtPart, v1::Part]>();
//! ```
//!
//! Listing [`v1::Part`](crate::v1::Part) twice fails [`ProtocolList`]:
//!
//! ```compile_fail,E0277
//! use sakuya_connection::{protocol::ProtocolList, v1};
//! use sakuya_wire::parts::List;
//!
//! fn requires_protocol_list<L: ProtocolList>() {}
//! requires_protocol_list::<List![v1::Part, v1::Part]>();
//! ```
//!
//! Pairing a multi-path [`LogicalPathSpec`]
//! key with [`SingleSpaceOneRttSpec`](crate::v1::keys::SingleSpaceOneRttSpec)
//! fails [`Protocol`] at compile time:
//!
//! ```compile_fail,E0277
//! use core::fmt::Debug;
//! use sakuya_connection::{
//!     connection_id::Rfc9000ConnectionIdFrames,
//!     protocol::Protocol,
//!     share::LogicalPathSpec,
//!     v1::{V1VersionSpec, keys::SingleSpaceOneRttSpec, send::Rfc9000ApplicationAck},
//! };
//! use sakuya_stream_sets::resets::Rfc9000StreamResets;
//!
//! struct MultiPathSpec;
//! impl LogicalPathSpec for MultiPathSpec {
//!     type Key = u32;
//!     type LinkPathIdentifier<Id: Clone + Eq + Debug + 'static> = (u32, Id);
//!     fn initial_key() -> u32 {
//!         0
//!     }
//!     fn link_path_identifier<Id: Clone + Eq + Debug + 'static>(path: &u32, link: &Id) -> (u32, Id) {
//!         (*path, link.clone())
//!     }
//! }
//!
//! struct InvalidProtocol;
//! impl Protocol for InvalidProtocol {
//!     type Version = V1VersionSpec;
//!     type StreamResets = Rfc9000StreamResets;
//!     type LogicalPath = MultiPathSpec;
//!     type OneRttProtection = SingleSpaceOneRttSpec;
//!     type ApplicationAck = Rfc9000ApplicationAck;
//!     type ConnectionIdFrames = Rfc9000ConnectionIdFrames;
//!     type QuicBit = sakuya_connection::protocol::FixedQuicBit;
//! }
//! ```

use core::fmt;

use nitori_driver::id::Numbered;
use nitori_hetero::list::{FullList, for_list_shapes};
use sakuya_packet_protection_v1::{backend::CryptoBackend, version::VersionProtection};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_wire_v1::header::{LongHeaderVersion, VersionRecognizer};

use crate::{
    connection_id::ConnectionIdFramesSpec,
    share::LogicalPathSpec,
    v1::{
        keys::{InitialKeyStore, OneRttProtectionSpec},
        send::ApplicationAckSpec,
    },
};

/// The zero-sized starting accumulator before the base protocol part.
///
/// `Empty` intentionally does not implement [`Protocol`], so only a base
/// protocol part (such as [`v1::Part`](crate::v1::Part)) can step out of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Empty;

/// One step of the left fold over a composition's protocol parts.
///
/// Base protocol parts implement `ProtocolStep<Empty>`. Extensions implement
/// `ProtocolStep<Prev>` for `Prev: Protocol`.
pub trait ProtocolStep<Prev> {
    /// The accumulated protocol capabilities after this part.
    type Output;
}

/// Left fold of a list of protocol parts starting from `Acc`.
pub trait ProtocolFold<Acc> {
    /// The accumulated output after folding every part in this list from left
    /// to right.
    type Output;
}

macro_rules! protocol_fold {
    (empty $list:path) => {
        impl<Acc> ProtocolFold<Acc> for $list {
            type Output = Acc;
        }
    };
    (segment $root:tt::list::$list:ident; $rest:ident $tail:ident; $(($item:ident $value:ident))+) => {
        protocol_fold!(@impl $root $list; $rest; [$($item)+]; []; Acc; [$($item)+]);
    };
    (@impl $root:tt $list:ident; $rest:ident; [$($all_items:ident)+]; [$($bounds:tt)*]; $cur_acc:ty; [$head:ident $($tail:ident)*]) => {
        protocol_fold!(
            @impl
            $root $list;
            $rest;
            [$($all_items)+];
            [$($bounds)* $head: ProtocolStep<$cur_acc>,];
            <$head as ProtocolStep<$cur_acc>>::Output;
            [$($tail)*]
        );
    };
    (@impl $root:tt $list:ident; $rest:ident; [$($all_items:ident)+]; [$($bounds:tt)*]; $final_acc:ty; []) => {
        impl<Acc, $($all_items,)+ $rest> ProtocolFold<Acc> for $root::list::$list<$($all_items,)+ $rest>
        where
            $($bounds)*
            $rest: FullList + ProtocolFold<$final_acc>,
        {
            type Output = <$rest as ProtocolFold<$final_acc>>::Output;
        }
    };
}

for_list_shapes!(protocol_fold);

/// The folded [`Protocol`] of the list of parts `L`.
pub type ProtocolOf<L> = <L as ProtocolFold<Empty>>::Output;

/// Version-dependent long-header recognition and packet protection types for a
/// [`Protocol`].
pub trait PacketVersionSpec: 'static {
    /// Version policy retained by the external handshake. Fixed versions
    /// need no per-connection negotiation settings.
    type HandshakeParameters: 'static = ();

    /// Recognized QUIC version tag type.
    type Version: LongHeaderVersion + Copy + Eq + fmt::Debug + 'static;

    /// Stateless recognizer mapping 32-bit wire versions to [`Self::Version`].
    type Recognizer: VersionRecognizer<Version = Self::Version> + Default + Copy + 'static;

    /// Initial key store holding per-version Initial packet keys.
    type InitialKeys<B: CryptoBackend + 'static>: InitialKeyStore<B, Self::Version>
        + Numbered
        + 'static
    where
        Self::Version: VersionProtection<B>;
}

/// The protocol capabilities accumulated by folding a valid composition's
/// parts.
pub trait Protocol: 'static {
    /// Receive commitment and per-packet QUIC Bit selection.
    type QuicBit: QuicBitSpec;
    /// How the composition recognizes long-header versions and tracks Initial
    /// keys.
    type Version: PacketVersionSpec;

    /// How the streams of the composition are reset.
    type StreamResets: StreamResets;

    /// How the composition keys its logical paths and identifies link paths.
    type LogicalPath: LogicalPathSpec;

    /// How 1-RTT packet payloads are protected for each logical path.
    type OneRttProtection: OneRttProtectionSpec<
            <Self::LogicalPath as LogicalPathSpec>::Key,
            <Self::Version as PacketVersionSpec>::Version,
        >;

    /// How 1-RTT application acknowledgments are formatted and tracked.
    type ApplicationAck: ApplicationAckSpec;

    /// How connection ID disclosure and retirement frames are formatted and
    /// tracked.
    type ConnectionIdFrames: ConnectionIdFramesSpec;
}

/// The version specification of a [`ProtocolList`], derived from
/// [`Protocol::Version`].
pub type VersionSpecOf<L> = <ProtocolOf<L> as Protocol>::Version;

/// The QUIC long-header version tag type of a [`ProtocolList`].
pub type VersionOf<L> = <VersionSpecOf<L> as PacketVersionSpec>::Version;

/// The version recognizer type of a [`ProtocolList`].
pub type VersionRecognizerOf<L> = <VersionSpecOf<L> as PacketVersionSpec>::Recognizer;

/// The Initial key store type of crypto backend `B` and [`ProtocolList`] `L`.
pub type InitialKeysOf<B, L> = <VersionSpecOf<L> as PacketVersionSpec>::InitialKeys<B>;

/// The 1-RTT packet protection key type of crypto backend `B` and
/// [`ProtocolList`] `L`.
pub type OneRttKeyOf<B, L> =
    <<ProtocolOf<L> as Protocol>::OneRttProtection as OneRttProtectionSpec<
        <<ProtocolOf<L> as Protocol>::LogicalPath as LogicalPathSpec>::Key,
        VersionOf<L>,
    >>::Key<B>;

/// A list of protocol parts whose left fold from [`Empty`] yields a
/// [`Protocol`].
pub trait ProtocolList: ProtocolFold<Empty, Output: Protocol> + 'static {}

impl<L> ProtocolList for L where L: ProtocolFold<Empty, Output: Protocol> + 'static {}

/// The stream reset kind of a [`ProtocolList`], derived from
/// [`Protocol::StreamResets`].
pub trait StreamResetsOf: ProtocolList {
    /// The stream reset kind.
    type StreamResets: StreamResets;
}

impl<L: ProtocolList> StreamResetsOf for L {
    type StreamResets = <ProtocolOf<L> as Protocol>::StreamResets;
}

/// The stream reset kind of the list of parts `L`.
pub type StreamResetsOfParts<L> = <L as StreamResetsOf>::StreamResets;

/// The failure of a `RESET_STREAM` frame of the list of parts `L`.
pub type OnResetStreamErrorOf<L> = <StreamResetsOfParts<L> as StreamResets>::OnResetStreamError;

#[cfg(test)]
mod tests {
    use core::marker::PhantomData;

    use nitori_hetero::List;
    use sakuya_stream_sets::resets::Rfc9000StreamResets;

    use super::*;
    use crate::v1;

    struct PassThrough;
    impl<Prev: Protocol> ProtocolStep<Prev> for PassThrough {
        type Output = Prev;
    }

    struct Wrapped<Prev>(PhantomData<fn() -> Prev>);
    impl<Prev: Protocol> Protocol for Wrapped<Prev> {
        type Version = Prev::Version;
        type StreamResets = Prev::StreamResets;
        type LogicalPath = Prev::LogicalPath;
        type OneRttProtection = Prev::OneRttProtection;
        type ApplicationAck = Prev::ApplicationAck;
        type ConnectionIdFrames = Prev::ConnectionIdFrames;
        type QuicBit = Prev::QuicBit;
    }

    struct Wrapper;
    impl<Prev: Protocol> ProtocolStep<Prev> for Wrapper {
        type Output = Wrapped<Prev>;
    }

    fn assert_protocol_list<L: ProtocolList>() {}

    #[test]
    fn folds_up_to_eight_parts_left_to_right() {
        assert_protocol_list::<List![v1::Part]>();
        assert_protocol_list::<
            List![
                v1::Part,
                PassThrough,
                Wrapper,
                PassThrough,
                Wrapper,
                PassThrough,
                Wrapper,
                PassThrough,
            ],
        >();
        let _: fn() -> StreamResetsOfParts<List![v1::Part, Wrapper]> = || Rfc9000StreamResets;
    }
}

mod releases;
pub use releases::{Releases, Retired};
mod quic_bit;
pub use quic_bit::*;
