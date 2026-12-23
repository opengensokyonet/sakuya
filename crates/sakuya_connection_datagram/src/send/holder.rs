//! How a datagram's ticket is held ([`TicketHolder`]): alone
//! ([`Exclusive`]), or by several copies that count themselves
//! ([`RcCounted`], [`ArcCounted`]).
//!
//! The queues give a ticket out once, held alone. The ticket that
//! [`IntoShared`](nitori_sync::IntoShared) makes of it can be cloned: the
//! copies share a count. Whichever is let go last gives the datagram up,
//! exactly one of them, on whatever thread.

use alloc::{rc::Rc, sync::Arc};

mod sealed {
    /// What a ticket asks of the way it is held.
    pub trait Holder: Sized {
        /// Let go; whether nobody holds the ticket any more. Of the copies
        /// let go at once, one gets `true`.
        fn let_go(self) -> bool;

        /// Whether no other copy holds the ticket.
        fn is_exclusive(&self) -> bool;
    }
}

pub(crate) use sealed::Holder;

/// How a datagram's ticket is held (`TicketHolder`): [`Exclusive`],
/// [`RcCounted`] or [`ArcCounted`], and nothing else.
pub trait TicketHolder: sealed::Holder {}

/// One ticket holds the datagram (`Exclusive`), as the queues give it out.
#[derive(Debug, Default)]
pub struct Exclusive(());

/// Copies on one thread hold the datagram (`RcCounted`), counted with an
/// [`Rc`].
#[derive(Debug, Clone)]
pub struct RcCounted(Rc<()>);

/// Copies on any thread hold the datagram (`ArcCounted`), counted with an
/// [`Arc`].
#[derive(Debug, Clone)]
pub struct ArcCounted(Arc<()>);

impl From<Exclusive> for RcCounted {
    fn from(Exclusive(alone): Exclusive) -> Self {
        Self(Rc::new(alone))
    }
}

impl From<Exclusive> for ArcCounted {
    fn from(Exclusive(alone): Exclusive) -> Self {
        Self(Arc::new(alone))
    }
}

impl TicketHolder for Exclusive {}
impl TicketHolder for RcCounted {}
impl TicketHolder for ArcCounted {}

impl Holder for Exclusive {
    fn let_go(self) -> bool {
        true
    }

    fn is_exclusive(&self) -> bool {
        true
    }
}

impl Holder for RcCounted {
    fn let_go(self) -> bool {
        Rc::into_inner(self.0).is_some()
    }

    fn is_exclusive(&self) -> bool {
        Rc::strong_count(&self.0) == 1
    }
}

impl Holder for ArcCounted {
    fn let_go(self) -> bool {
        Arc::into_inner(self.0).is_some()
    }

    fn is_exclusive(&self) -> bool {
        Arc::strong_count(&self.0) == 1
    }
}
