//! The nodes of a connection's tree that ended, until they are dropped.

use alloc::vec::Vec;
use core::mem::ManuallyDrop;

use nitori_driver::{
    call::Composition,
    driver::{Driver, EndedNodes},
};

use super::ConnectionComposition;

/// The nodes that ended in one entry and are not dropped yet.
///
/// Generic over the whole composition: where its root is known to be a
/// connection, a drop of [`EndedNodes`] would ask for the proof of the root's
/// kind again.
pub struct EndedInEntry<Q: Composition>(Option<ManuallyDrop<EndedNodes<Q>>>);

impl<Q: Composition> EndedInEntry<Q> {
    /// Those that ended in the last entry into `driver`, if any did.
    pub(super) fn take_from(driver: &mut Driver<Q>) -> Option<Self> {
        let ended = driver.take_ended()?;
        Some(Self(Some(ManuallyDrop::new(ended))))
    }
}

impl<Q: Composition> Drop for EndedInEntry<Q> {
    fn drop(&mut self) {
        if let Some(ended) = self.0.take() {
            drop(ManuallyDrop::into_inner(ended));
        }
    }
}

/// The nodes of a connection's tree that ended in one entry or in several, in
/// the order they ended.
pub(crate) type EndedNodesOf<C> = Vec<EndedInEntry<<C as ConnectionComposition>::Driver>>;
