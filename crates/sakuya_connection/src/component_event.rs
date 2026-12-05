//! The event types returned by changes to connection components.
//! The connection's records use [`v1::events`](crate::v1::events).
use core::marker::PhantomData;

use crate::layer::Layer;

/// Something that happened in a node of the layer [`Layer`](Self::Layer).
pub trait ComponentEvent: 'static {
    /// The layer of the node it happens in.
    type Layer: Layer;
}

/// The event `E` happened: what a method that changes a component returns,
/// for whoever called it to publish in its lend.
#[must_use = "what happened is to be published in the lend"]
pub struct Happened<E>(PhantomData<fn() -> E>);

impl<E: ComponentEvent> Happened<E> {
    /// `E` happened.
    #[inline]
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

impl<E: ComponentEvent> Default for Happened<E> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<E> core::fmt::Debug for Happened<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Happened<{}>", core::any::type_name::<E>())
    }
}
