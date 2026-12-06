//! Declare a connection composition for the nitori driver.

// Dependencies used by exported driver declarations.
#[doc(hidden)]
pub mod __private {
    pub use {nitori_driver, nitori_driver_timer, sakuya_link};
}

/// The declaration names the role and lists the protocol
/// parts in protocol order, each by the path of its type:
/// `composition!(impl Send for Mine: server Choices, [v1::Part, datagram::Part])`,
/// and `client` for a client's choices. It implements
/// [`NativeComposition`](crate::connection_driver::NativeComposition); see
/// the [host module](crate::connection_driver) for what it writes.
#[macro_export]
#[allow_internal_unstable(impl_trait_in_assoc_type)]
macro_rules! composition {
    // Resolve an unqualified choice type in the host module, where the
    // generated composition's own `Choices` alias cannot shadow it.
    (impl for $c:ty: $role:ident $t:ident, [$($parts:tt)*]) => {
        $crate::composition! { impl for $c: $role super::$t, [$($parts)*] }
    };
    (impl Send for $c:ty: $role:ident $t:ident, [$($parts:tt)*]) => {
        $crate::composition! { impl Send for $c: $role super::$t, [$($parts)*] }
    };
    (impl for $c:ty: server $t:ty, [$($parts:tt)*]) => {
        $crate::__native_composition! { @next [[] [$c] [server] [$t]] [[] [] []] [$($parts)*] }
    };
    (impl for $c:ty: client $t:ty, [$($parts:tt)*]) => {
        $crate::__native_composition! { @next [[] [$c] [client] [$t]] [[] [] []] [$($parts)*] }
    };
    (impl Send for $c:ty: server $t:ty, [$($parts:tt)*]) => {
        $crate::__native_composition! { @next [[Send] [$c] [server] [$t]] [[] [] []] [$($parts)*] }
    };
    (impl for $c:ty: $t:ty => $($family:ident)::+) => {
        $crate::__native_composition! { @bind [[] [$c] [$t] [$($family)::+]] }
    };
    (impl Send for $c:ty: $t:ty => $($family:ident)::+) => {
        $crate::__native_composition! { @bind [[Send] [$c] [$t] [$($family)::+]] }
    };
    (impl Send for $c:ty: client $t:ty, [$($parts:tt)*]) => {
        $crate::__native_composition! { @next [[Send] [$c] [client] [$t]] [[] [] []] [$($parts)*] }
    };
}
