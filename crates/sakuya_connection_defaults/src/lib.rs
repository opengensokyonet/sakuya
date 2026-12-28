//! One-stop host choices and defaults macros for `sakuya` connections.
//!
//! The host declares its choices once with [`host_choices!`] (covering core
//! [`CommonHostChoices`], [`StateHostChoices`],
//! and any enabled official extension traits) or [`extension_choices!`] (for
//! enabled official extensions only), independently of the protocol lists and
//! roles that use them.
#![no_std]
#![forbid(unsafe_code)]
#![feature(decl_macro)]
#![warn(missing_docs)]
#![expect(unused_macros, reason = "private helpers expand in the host crate")]

#[doc(hidden)]
pub mod core_groups;
#[doc(hidden)]
pub mod extension_groups;
#[doc(hidden)]
pub mod parse;

use sakuya_connection::{
    clock::ConnectionChoices,
    v1::{
        close::ApplicationClose,
        common_choices::CommonHostChoices,
        state_choices::{StateHostChoices, StateMakerChoices},
    },
};
#[cfg(feature = "datagram")]
use sakuya_connection_datagram::DatagramChoices;
#[cfg(feature = "grease_quic_bit")]
use sakuya_connection_grease_quic_bit::GreaseQuicBitChoices;
#[cfg(feature = "multipath")]
use sakuya_connection_multipath::MultipathChoices;
#[cfg(feature = "reset_stream_at")]
use sakuya_connection_reset_stream_at::ResetStreamAtChoices;

#[doc(hidden)]
pub mod __private {
    pub use sakuya_connection;
    #[cfg(feature = "datagram")]
    pub use sakuya_connection_datagram;
    #[cfg(feature = "grease_quic_bit")]
    pub use sakuya_connection_grease_quic_bit;
    #[cfg(feature = "multipath")]
    pub use sakuya_connection_multipath;
    #[cfg(feature = "reset_stream_at")]
    pub use sakuya_connection_reset_stream_at;
}

/// The state and extension defaults for a host `H`. The host remains the type
/// on which the connection is composed.
pub struct WithDefaults<H>(core::marker::PhantomData<fn() -> H>);

impl<T: StateMakerChoices + ?Sized, H: 'static> StateHostChoices<T> for WithDefaults<H> {}

#[cfg(feature = "datagram")]
impl<H: 'static> DatagramChoices for WithDefaults<H> {}

#[cfg(feature = "reset_stream_at")]
impl<H: 'static> ResetStreamAtChoices for WithDefaults<H> {}
#[cfg(feature = "grease_quic_bit")]
impl<H: 'static> GreaseQuicBitChoices for WithDefaults<H> {}

#[cfg(feature = "multipath")]
impl<H: 'static> MultipathChoices for WithDefaults<H> {}

/// Internal fallback provider for [`CommonHostChoices`] items other than
/// `ApplicationError`.
#[doc(hidden)]
pub struct DefaultCommon<A>(core::marker::PhantomData<fn() -> A>);

impl<T: ConnectionChoices + ?Sized, A: ApplicationClose + 'static> CommonHostChoices<T>
    for DefaultCommon<A>
{
    type ApplicationError = A;
}

/// Implement core host choices and enabled official extension choices on a
/// concrete non-generic local host type.
///
/// The `$host` type must be a concrete non-generic type; generic host types
/// require manual trait implementations.
///
/// Groups may appear in any order: `common`, `state`, `datagram`,
/// `reset_stream_at`, `grease_quic_bit`, and `multipath`.
///
/// - `common { ... }`: when present, `type ApplicationError = ...;` is required;
///   any of `ImmediateClosePolicy`, `ResumedParametersPolicy`,
///   `SendStrategy<I>`, `Streams`, and `Events<L>` left out takes its default.
///   When `common` is omitted, `CommonHostChoices` is not generated.
/// - `state { ... }`: when omitted or partially specified, omitted items of
///   `StateHostChoices` (`CryptoReceiveBuffer`, `CryptoSendBuffer`,
///   `Recovery<V>`, `AckObligation`, `SendJournals<S, P>`,
///   `ConnectionIdFactory`, `NoViablePathPolicy<K>`, `MigrationPolicy`) take
///   their defaults.
/// - `datagram { ... }`, `reset_stream_at { ... }`, `grease_quic_bit { ... }`, `multipath { ... }`: require
///   the matching crate feature when written; when omitted, enabled extensions
///   still take all of their defaults.
///
/// For GAT overrides, callers may omit the trait's parameter bounds (for
/// example `type Recovery<V> = MyRecovery<V>;`) or spell them out explicitly.
///
/// ```
/// use sakuya_connection::v1::close::ApplicationClose;
/// use sakuya_connection_defaults::host_choices;
/// use sakuya_wire_v1::application_error::ApplicationErrorCode;
///
/// struct AppErr;
/// impl ApplicationClose for AppErr {
///     fn code(&self) -> ApplicationErrorCode {
///         ApplicationErrorCode::default()
///     }
/// }
///
/// struct Host;
/// host_choices!(impl for Host {
///     common {
///         type ApplicationError = AppErr;
///     }
/// });
/// ```
///
/// Omitting `common` leaves `CommonHostChoices` to the caller while still
/// implementing `StateHostChoices` and every enabled extension.
///
/// ```
/// use sakuya_connection_defaults::host_choices;
///
/// struct Host;
/// host_choices!(impl for Host {});
/// ```
///
/// Duplicate groups are rejected:
///
/// ```compile_fail
/// use sakuya_connection_defaults::host_choices;
///
/// struct Host;
/// host_choices!(impl for Host { state {} state {} });
/// ```
///
/// Duplicate items inside a group are rejected:
///
/// ```compile_fail
/// use sakuya_connection_defaults::host_choices;
///
/// struct Host;
/// host_choices!(impl for Host {
///     state {
///         type MigrationPolicy = sakuya_connection::v1::migration::Rfc9000MigrationPolicy;
///         type MigrationPolicy = sakuya_connection::v1::migration::Rfc9000MigrationPolicy;
///     }
/// });
/// ```
///
/// Unknown groups and unknown associated types are rejected:
///
/// ```compile_fail
/// use sakuya_connection_defaults::host_choices;
///
/// struct Host;
/// host_choices!(impl for Host { unknown {} });
/// ```
///
/// ```compile_fail
/// use sakuya_connection_defaults::host_choices;
///
/// struct Host;
/// host_choices!(impl for Host { state { type Unknown = (); } });
/// ```
///
/// The `common` group requires `type ApplicationError = ...;`:
///
/// ```compile_fail
/// use sakuya_connection_defaults::host_choices;
///
/// struct Host;
/// host_choices!(impl for Host { common {} });
/// ```
///
/// Choices must satisfy the trait bounds required by `sakuya_connection`:
///
/// ```compile_fail,E0277
/// use sakuya_connection_defaults::host_choices;
///
/// struct Host;
/// host_choices!(impl for Host {
///     common {
///         type ApplicationError = ();
///     }
/// });
/// ```
#[cfg_attr(
    not(feature = "datagram"),
    doc = r#"
The `datagram` group requires the `datagram` feature:

```compile_fail
use sakuya_connection_defaults::host_choices;

struct Host;
host_choices!(impl for Host { datagram {} });
```
"#
)]
#[cfg_attr(
    not(feature = "reset_stream_at"),
    doc = r#"
The `reset_stream_at` group requires the `reset_stream_at` feature:

```compile_fail
use sakuya_connection_defaults::host_choices;

struct Host;
host_choices!(impl for Host { reset_stream_at {} });
```
"#
)]
#[cfg_attr(
    not(feature = "multipath"),
    doc = r#"
The `multipath` group requires the `multipath` feature:

```compile_fail
use sakuya_connection_defaults::host_choices;

struct Host;
host_choices!(impl for Host { multipath {} });
```
"#
)]
pub macro host_choices {
    (impl for $host:ty { $($groups:tt)* }) => {
        parse::parse_host_groups!($host, [[none], [none], [none], [none], [none], [none]], $($groups)*);
    },
}

/// Implement the choices of every enabled official extension on a concrete
/// non-generic local host type, without generating `CommonHostChoices` or
/// `StateHostChoices`.
///
/// The `$host` type must be a concrete non-generic type; generic host types
/// require manual trait implementations.
///
/// Groups (`datagram`, `reset_stream_at`, `grease_quic_bit`, `multipath`) may appear in any order;
/// omit a group to take all of its defaults. The connection's protocol list
/// still determines which extensions take part.
///
/// ```
/// use sakuya_connection_defaults::extension_choices;
/// struct Host;
/// extension_choices!(impl for Host {});
/// ```
///
/// A group cannot be specified twice.
///
/// ```compile_fail
/// use sakuya_connection_defaults::extension_choices;
/// struct Host;
/// extension_choices!(impl for Host { datagram {} datagram {} });
/// ```
///
/// Groups outside the official extensions (such as `common` or `state`) are
/// rejected; use [`host_choices!`] instead:
///
/// ```compile_fail
/// use sakuya_connection_defaults::extension_choices;
/// struct Host;
/// extension_choices!(impl for Host { state {} });
/// ```
#[cfg_attr(
    feature = "datagram",
    doc = r#"
Use a different queue family while keeping the default resumption policy.

```
use sakuya_connection_defaults::extension_choices;
use sakuya_connection_datagram::locked::LockedDatagramQueuesFamily;
struct Host;
extension_choices!(impl for Host {
    datagram { type DatagramQueues = LockedDatagramQueuesFamily; }
});
```

A choice must implement the trait required by the extension.

```compile_fail,E0277
use sakuya_connection_defaults::extension_choices;
struct Host;
extension_choices!(impl for Host {
    datagram { type DatagramQueues = (); }
});
```
"#
)]
#[cfg_attr(
    not(feature = "datagram"),
    doc = r#"
A disabled group cannot take overrides.

```compile_fail
use sakuya_connection_defaults::extension_choices;
struct Host;
extension_choices!(impl for Host { datagram {} });
```
"#
)]
#[cfg_attr(
    not(feature = "reset_stream_at"),
    doc = r#"
The reliable reset group requires the `reset_stream_at` feature.

```compile_fail
use sakuya_connection_defaults::extension_choices;
struct Host;
extension_choices!(impl for Host { reset_stream_at {} });
```
"#
)]
#[cfg_attr(
    not(feature = "multipath"),
    doc = r#"
The multipath group requires the `multipath` feature.

```compile_fail
use sakuya_connection_defaults::extension_choices;
struct Host;
extension_choices!(impl for Host { multipath {} });
```
"#
)]
pub macro extension_choices {
    (impl for $host:ty { $($groups:tt)* }) => {
        parse::parse_extension_groups!($host, [[none], [none], [none], [none]], $($groups)*);
    },
}
