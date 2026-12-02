//! The driver part's numbered declaration. Its position is independent of
//! changes to the rest of the version 1 implementation.

/// QUIC version 1, one part of a composition.
#[derive(Debug, nitori_driver::id::Numbered)]
pub struct Part;
