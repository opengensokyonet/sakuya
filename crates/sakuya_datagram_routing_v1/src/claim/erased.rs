//! Erased deliverers for route tables that hold different deliverer types
//!
//! This is the one deliberate erasure boundary of the crate. A route table
//! stores deliverers of different Rust types side by side, chosen at run time
//! by whoever registers them, so the table cannot name them in its type. The
//! erasure happens at registration, by coercing `Arc<Deliverer>` into one of
//! the trait objects below; what is erased is the concrete deliverer together
//! with its `deliver`. Candidates name only the datagram and the routing
//! domain's handoff, never the deliverer, so routing builds them without
//! knowing the concrete type and passes them through the erased object. No
//! route key is used to recover a type.
//!
//! Both trait objects name the [handoff](DatagramDeliverer::Handoff) of their
//! routing domain, which defaults to [`ReleaseUnclaimed`]; every deliverer in
//! one table uses it.
//!
//! Erasure keeps instance identity: each `Arc` is its own target, so two
//! deliverers of the same Rust type stay two targets.

use sakuya_link::Link;

use super::deliverer::DatagramDeliverer;
use super::finish::{ReleaseUnclaimed, UnclaimedHandoff};

pub(super) mod sealed {
    use sakuya_link::{Link, ReceivedDatagram};

    use super::super::candidate::DatagramClaimCandidate;
    use super::super::finish::UnclaimedHandoff;

    /// Dispatch into the concrete deliverer behind an erased one.
    pub trait DispatchDelivery<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> {
        /// Delivers through the concrete deliverer's `deliver`.
        fn dispatch_delivery(
            &self,
            datagram: &ReceivedDatagram<&[u8], L>,
            candidate: DatagramClaimCandidate<Inner, L::Local, Handoff>,
        );
    }
}

impl<Inner, L: Link, Deliverer: DatagramDeliverer<Inner, L>>
    sealed::DispatchDelivery<Inner, L, Deliverer::Handoff> for Deliverer
{
    fn dispatch_delivery(
        &self,
        datagram: &sakuya_link::ReceivedDatagram<&[u8], L>,
        candidate: super::candidate::DatagramClaimCandidate<Inner, L::Local, Deliverer::Handoff>,
    ) {
        self.deliver(datagram, candidate);
    }
}

/// A deliverer of any type, for a route table used on one thread.
///
/// Every [`DatagramDeliverer`] implements it for its
/// [handoff](DatagramDeliverer::Handoff); use it only as a trait object,
/// `Arc<dyn ErasedDatagramDeliverer<Inner, L, Handoff> + 'a>`, obtained by
/// coercing an `Arc` of the concrete deliverer. It adds no requirement to the
/// deliverer: local `Rc` state and borrowed deliverers erase as well. The
/// trait object is neither `Send` nor `Sync`, and nothing can make it so
/// afterwards; a route table shared between threads uses
/// [`SendDatagramDeliverer`] instead.
///
/// ```
/// # use std::cell::RefCell;
/// # use std::rc::Rc;
/// # use std::sync::Arc;
/// # use sakuya_datagram_routing_v1::claim::deliverer::DatagramDeliverer;
/// # use sakuya_datagram_routing_v1::claim::candidate::DatagramClaimCandidate;
/// # use sakuya_datagram_routing_v1::claim::erased::ErasedDatagramDeliverer;
/// # use sakuya_datagram_routing_v1::claim::finish::ReleaseUnclaimed;
/// # use sakuya_link::{Link, ReceivedDatagram};
/// // A deliverer that keeps copies of its datagrams in local storage.
/// struct Local(Rc<RefCell<Vec<Vec<u8>>>>);
///
/// impl<L: Link> DatagramDeliverer<Vec<u8>, L> for Local {
///     fn deliver(
///         &self,
///         datagram: &ReceivedDatagram<&[u8], L>,
///         _candidate: DatagramClaimCandidate<Vec<u8>, L::Local, ReleaseUnclaimed>,
///     ) {
///         self.0.borrow_mut().push(datagram.payload().to_vec());
///     }
/// }
///
/// fn erase<L: Link>() -> Arc<dyn ErasedDatagramDeliverer<Vec<u8>, L>> {
///     Arc::new(Local(Rc::default()))
/// }
/// ```
pub trait ErasedDatagramDeliverer<
    Inner,
    L: Link,
    Handoff: UnclaimedHandoff<Inner> = ReleaseUnclaimed,
>: sealed::DispatchDelivery<Inner, L, Handoff>
{
}

impl<Inner, L: Link, Deliverer: DatagramDeliverer<Inner, L>>
    ErasedDatagramDeliverer<Inner, L, Deliverer::Handoff> for Deliverer
{
}

/// A deliverer of any type, for a route table shared between threads.
///
/// Use it only as a trait object, `Arc<dyn SendDatagramDeliverer<Inner, L,
/// Handoff> + 'a>`, which is `Send + Sync`. The coercion from
/// `Arc<Deliverer>` succeeds only where the concrete type shows that the
/// deliverer is `Send + Sync`, so that routing may call `deliver` from any
/// thread:
///
/// ```compile_fail,E0277
/// # use std::cell::RefCell;
/// # use std::rc::Rc;
/// # use std::sync::Arc;
/// # use sakuya_datagram_routing_v1::claim::deliverer::DatagramDeliverer;
/// # use sakuya_datagram_routing_v1::claim::candidate::DatagramClaimCandidate;
/// # use sakuya_datagram_routing_v1::claim::erased::SendDatagramDeliverer;
/// # use sakuya_datagram_routing_v1::claim::finish::ReleaseUnclaimed;
/// # use sakuya_link::{Link, ReceivedDatagram};
/// struct Local(Rc<RefCell<Vec<Vec<u8>>>>);
///
/// impl<L: Link> DatagramDeliverer<Vec<u8>, L> for Local {
///     fn deliver(
///         &self,
///         datagram: &ReceivedDatagram<&[u8], L>,
///         _candidate: DatagramClaimCandidate<Vec<u8>, L::Local, ReleaseUnclaimed>,
///     ) {
///         self.0.borrow_mut().push(datagram.payload().to_vec());
///     }
/// }
///
/// fn erase<L: Link>() -> Arc<dyn SendDatagramDeliverer<Vec<u8>, L>> {
///     Arc::new(Local(Rc::default()))
/// }
/// ```
///
/// Candidates do not carry the deliverer, so nothing about them is checked
/// here: routing builds each candidate on the thread that routes the
/// datagram and passes it to `deliver` on that thread. Whether a candidate
/// can move to another thread follows from its own contents, the owned
/// datagram and the handoff of its group; a deliverer that sends
/// candidates elsewhere, for example through a [queue](super::queue), is
/// `Send + Sync` only if they are `Send`.
///
/// A deliverer erased into the local trait object has lost the evidence, even
/// when its concrete type had it:
///
/// ```compile_fail,E0277
/// # use std::sync::Arc;
/// # use sakuya_datagram_routing_v1::claim::deliverer::DatagramDeliverer;
/// # use sakuya_datagram_routing_v1::claim::candidate::DatagramClaimCandidate;
/// # use sakuya_datagram_routing_v1::claim::erased::ErasedDatagramDeliverer;
/// # use sakuya_datagram_routing_v1::claim::finish::ReleaseUnclaimed;
/// # use sakuya_link::{Link, ReceivedDatagram};
/// struct Plain;
///
/// impl<L: Link> DatagramDeliverer<Vec<u8>, L> for Plain {
///     fn deliver(
///         &self,
///         _: &ReceivedDatagram<&[u8], L>,
///         _: DatagramClaimCandidate<Vec<u8>, L::Local, ReleaseUnclaimed>,
///     ) {
///     }
/// }
///
/// fn send_away<L: Link + 'static>() {
///     let local: Arc<dyn ErasedDatagramDeliverer<Vec<u8>, L>> = Arc::new(Plain);
///     std::thread::spawn(move || drop(local));
/// }
/// ```
pub trait SendDatagramDeliverer<Inner, L: Link, Handoff: UnclaimedHandoff<Inner> = ReleaseUnclaimed>:
    ErasedDatagramDeliverer<Inner, L, Handoff> + Send + Sync
{
}

impl<Inner, L: Link, Deliverer> SendDatagramDeliverer<Inner, L, Deliverer::Handoff> for Deliverer where
    Deliverer: DatagramDeliverer<Inner, L> + Send + Sync
{
}
