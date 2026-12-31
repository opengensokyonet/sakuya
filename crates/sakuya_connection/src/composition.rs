//! Declare a connection composition for the nitori driver.

// Dependencies used by exported driver declarations.
#[doc(hidden)]
pub mod __private {
    pub use sakuya_wire_v1::assert_frame_types_disjoint;
    pub use {nitori_driver, nitori_driver_timer, sakuya_link};
}

/// The declaration names the role and lists the protocol
/// parts in protocol order, each by the path of its type:
/// `composition!(impl Send for Mine: server Choices, [v1::Part, datagram::Part])`,
/// and `client` for a client's choices. It implements
/// [`ConnectionComposition`](crate::connection_driver::ConnectionComposition); see
/// the [host module](crate::connection_driver) for what it writes.
/// The declaration checks at compile time that the protocol parts claim
/// disjoint Frame Type ranges.
#[macro_export]
#[allow_internal_unstable(impl_trait_in_assoc_type)]
macro_rules! composition {
    (impl for $c:ty: server $t:ty, [$($parts:tt)*]) => {
        $crate::__native_composition! { @next [[] [$c] [server] [$t]] [[] []] [$($parts)*] }
    };
    (impl for $c:ty: client $t:ty, [$($parts:tt)*]) => {
        $crate::__native_composition! { @next [[] [$c] [client] [$t]] [[] []] [$($parts)*] }
    };
    (impl Send for $c:ty: server $t:ty, [$($parts:tt)*]) => {
        $crate::__native_composition! { @next [[Send] [$c] [server] [$t]] [[] []] [$($parts)*] }
    };
    (impl Send for $c:ty: client $t:ty, [$($parts:tt)*]) => {
        $crate::__native_composition! { @next [[Send] [$c] [client] [$t]] [[] []] [$($parts)*] }
    };
    (impl for $c:ty: $t:ty => :: $($family:ident)::+) => {
        $crate::__native_composition! { @bind [[] [$c] [$t] [:: $($family)::+]] }
    };
    (impl Send for $c:ty: $t:ty => :: $($family:ident)::+) => {
        $crate::__native_composition! { @bind [[Send] [$c] [$t] [:: $($family)::+]] }
    };
    (impl for $c:ty: $t:ty => $($family:ident)::+) => {
        $crate::__native_composition! { @bind [[] [$c] [$t] [$($family)::+]] }
    };
    (impl Send for $c:ty: $t:ty => $($family:ident)::+) => {
        $crate::__native_composition! { @bind [[Send] [$c] [$t] [$($family)::+]] }
    };
    (impl for $c:ty: $role:ident $t:ty, [$($parts:tt)*]) => {
        $crate::__native_composition! { @next [[] [$c] [$role] [$t]] [[] []] [$($parts)*] }
    };
    (impl Send for $c:ty: $role:ident $t:ty, [$($parts:tt)*]) => {
        $crate::__native_composition! { @next [[Send] [$c] [$role] [$t]] [[] []] [$($parts)*] }
    };
}
