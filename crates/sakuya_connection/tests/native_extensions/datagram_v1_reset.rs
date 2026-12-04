#![feature(impl_trait_in_assoc_type, type_alias_impl_trait, yield_expr)]
#![recursion_limit = "2048"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domains run on one thread"
)]

include!("fixtures.rs");

formal_pair!(
    before [datagram]; after [reset];
    retained [::sakuya_connection_datagram::driver::DatagramRetainedFeedback<Choices, Protocol>];
);

mod link;

mod resumption;
