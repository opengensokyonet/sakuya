//! What the driver of a link binding shares with the binding's handle: the
//! binding, the inbox of new links and the set of dispatched links.

use alloc::{sync::Arc, vec::Vec};
use core::{
    fmt,
    sync::atomic::{AtomicBool, Ordering},
    task::Waker,
};

use hashbrown::HashMap;
use nitori_hetero::sum::Alternative;
use nitori_sync::SharedState as _;
use sakuya_link::LinkBinding;

use super::EndpointLinkId;
use crate::{
    domain::{BindingGeneration, BindingRegistration},
    link::{EndpointLink, LinkCore, sum::LinkSum},
    synchronization::EndpointSynchronization,
};

/// What the driver of a link binding shares with the binding's handle,
/// whose state is synchronized by `Y`.
pub struct BindingShared<B: LinkBinding, M: LinkSum, Y: EndpointSynchronization> {
    binding: B,
    pub(crate) registration: BindingRegistration,
    /// Puts a link of the binding into the sum of the endpoint's links.
    inject: fn(B::Link) -> M,
    /// The inbox, the dispatched set and the driver's waker, and what the
    /// binding's links need to admit a link beside themselves.
    registry: LinkRegistry<M, Y>,
}

/// Where the links of one binding are admitted: the inbox, the dispatched
/// set and the driver's waker, in the wrapper the host chose, one for each
/// binding, and whether the endpoint is closed.
///
/// The binding's shared state and every link of the binding hold a clone,
/// which is the same registry. A link admits the links it gets beside itself
/// ([`EndpointLink`]'s `connect_beside`) in it, as the binding's handle
/// admits the ones it connects, without the binding's type, which the link
/// does not have. A link of the dispatched set holds the registry that holds
/// it: the cycle is broken when the driver lets go of every link.
pub(crate) struct LinkRegistry<M: LinkSum, Y: EndpointSynchronization> {
    links: Y::SharedState<BindingLinks<M, Y>>,
    pub(crate) accepts_clear: bool,
    generation: BindingGeneration,
    /// Set once under the admission lock, before releasing this generation's links.
    stopped: Arc<AtomicBool>,
    /// Whether the endpoint has been closed.
    closed: Arc<AtomicBool>,
}

impl<M: LinkSum, Y: EndpointSynchronization> Clone for LinkRegistry<M, Y> {
    fn clone(&self) -> Self {
        Self {
            links: self.links.clone(),
            generation: self.generation,
            accepts_clear: self.accepts_clear,
            stopped: Arc::clone(&self.stopped),
            closed: Arc::clone(&self.closed),
        }
    }
}

/// The links of one binding that its driver and its handle share; the
/// hashers of the dispatched set, whose keys hold the peers' ends of the
/// links, are built by `Y`.
pub(crate) struct BindingLinks<M: LinkSum, Y: EndpointSynchronization> {
    /// The links admitted whose receive loops the driver has not started.
    inbox: Vec<NewLink<M, Y>>,
    /// The links with a receive loop, each with a clone of its core, by
    /// identity.
    dispatched: HashMap<EndpointLinkId<M>, LinkCore<M, Y>, Y::HashBuilder>,
    /// The driver's waker, woken when a link is put in the inbox.
    driver_waker: Option<Waker>,
}

/// The driver of the binding let go of every link, so no link is admitted
/// any more.
#[derive(Debug)]
pub(crate) struct DriverEnded;

impl<M: LinkSum, Y: EndpointSynchronization> LinkRegistry<M, Y> {
    /// The registry of a binding of `generation`, in an endpoint that is
    /// closed when `closed` is set.
    fn new(generation: BindingGeneration, closed: Arc<AtomicBool>, accepts_clear: bool) -> Self {
        Self {
            links: Y::share(BindingLinks {
                inbox: Vec::new(),
                dispatched: HashMap::with_hasher(Y::HashBuilder::default()),
                driver_waker: None,
            }),
            stopped: Arc::new(AtomicBool::new(false)),
            generation,
            accepts_clear,
            closed,
        }
    }

    /// The registry of no binding, whose driver has ended: it admits no
    /// link.
    #[cfg(test)]
    pub(crate) fn detached() -> Self {
        let registry = Self::new(BindingGeneration::default(), Arc::default(), false);
        registry.release_all();
        registry
    }

    /// The generation of the binding's registration.
    pub(crate) fn generation(&self) -> BindingGeneration {
        self.generation
    }

    /// Whether the endpoint has been closed.
    pub(crate) fn endpoint_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Whether the driver has stopped accepting new links.
    pub(crate) fn driver_ended(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// The two one-way stops checked when publishing a new receiver.
    pub(crate) fn publication_stops(&self) -> [&Arc<AtomicBool>; 2] {
        [&self.stopped, &self.closed]
    }

    /// Admits `member`, a link of the binding, and returns a use of it,
    /// made within the borrow of the dispatched set so that the receive
    /// loop cannot find it unused first.
    ///
    /// When the link is dispatched already, the use is one of the dispatched
    /// link and `member` is dropped, which does not close the link.
    /// Otherwise its core is made, put in the dispatched set and in the
    /// inbox, and the driver is woken to start its receive loop.
    ///
    /// # Errors
    ///
    /// [`DriverEnded`] once the driver let go of every link; `member` is
    /// dropped then.
    pub(crate) fn admit(
        &self,
        member: M,
        admitted: Admitted,
    ) -> Result<EndpointLink<M, Y>, DriverEnded> {
        let id = member.injected_id();
        let accepts_clear = self.accepts_clear && member.allows_any_first_byte();
        // The member is dropped, and the driver woken, outside the borrow.
        let (link, unused, waker) = self.links.with(|links| {
            if self.driver_ended() {
                return (Err(DriverEnded), Some(member), None);
            }
            if let Some(core) = links.dispatched.get(&id) {
                return (Ok(core.endpoint_link()), Some(member), None);
            }
            let core = LinkCore::on_binding(member, self.clone(), accepts_clear);
            let link = core.endpoint_link();
            links.dispatched.insert(id, core.clone());
            links.inbox.push(NewLink { core, admitted });
            (Ok(link), None, links.driver_waker.take())
        });
        drop(unused);
        if let Some(waker) = waker {
            waker.wake();
        }
        link
    }

    /// Lets go of every admitted link and of the driver's waker: nobody
    /// receives on them any more, and no link is admitted after.
    pub(crate) fn release_all(&self) {
        let released = self.links.with(|links| {
            if self.driver_ended() {
                return None;
            }
            self.stopped.store(true, Ordering::SeqCst);
            Some((
                core::mem::take(&mut links.inbox),
                core::mem::take(&mut links.dispatched),
                links.driver_waker.take(),
            ))
        });
        drop(released);
    }
}

impl<B: LinkBinding, M: LinkSum, Y: EndpointSynchronization> BindingShared<B, M, Y> {
    /// The shared state of `binding`, whose links are the member of `M` at
    /// `I`.
    #[cfg(test)]
    pub(crate) fn new<I>(binding: B) -> Self
    where
        M: Alternative<B::Link, I>,
    {
        let registration = BindingRegistration {
            id: binding.id().clone(),
            generation: Default::default(),
        };
        Self::registered::<I>(binding, registration, Arc::default(), false)
    }

    /// The shared state of `binding`, registered as `registration` in an
    /// endpoint that is closed when `closed` is set.
    pub(crate) fn registered<I>(
        binding: B,
        registration: BindingRegistration,
        closed: Arc<AtomicBool>,
        accepts_clear: bool,
    ) -> Self
    where
        M: Alternative<B::Link, I>,
    {
        Self {
            binding,
            registry: LinkRegistry::new(registration.generation, closed, accepts_clear),
            registration,
            inject: M::inject,
        }
    }

    /// The link binding.
    pub(crate) fn binding(&self) -> &B {
        &self.binding
    }

    /// Whether the driver has stopped accepting new links.
    pub(crate) fn driver_ended(&self) -> bool {
        self.registry.driver_ended()
    }

    /// Admits `member`, a link the binding gave by accepting, which is not
    /// let go before it received a datagram.
    ///
    /// When the link is dispatched already, `member` is dropped, which does
    /// not close the link. Otherwise its core is made, put in the dispatched
    /// set and in the inbox, and the driver is woken to start its receive
    /// loop. Once the driver ended, `member` is dropped.
    pub(crate) fn admit_accepted(&self, member: B::Link) {
        drop(
            self.registry
                .admit((self.inject)(member), Admitted::Accepted),
        );
    }

    /// Admits `member`, a link the binding gave by connecting, and returns a
    /// use of it, as [`LinkRegistry::admit`] does.
    ///
    /// # Errors
    ///
    /// [`DriverEnded`] once the driver let go of every link; `member` is
    /// dropped then.
    pub(crate) fn admit_connected(
        &self,
        member: B::Link,
    ) -> Result<EndpointLink<M, Y>, DriverEnded> {
        self.registry
            .admit((self.inject)(member), Admitted::Connected)
    }

    /// A use of the dispatched link `id`, if it is still dispatched.
    pub(crate) fn dispatched_link(&self, id: &EndpointLinkId<M>) -> Option<EndpointLink<M, Y>> {
        self.registry
            .links
            .with(|links| links.dispatched.get(id).map(LinkCore::endpoint_link))
    }

    /// Arranges for `waker` to be woken when a link is put in the inbox.
    pub(super) fn register_driver(&self, waker: &Waker) {
        let links = &self.registry.links;
        let registered = links.with(|links| {
            let registered = links.driver_waker.as_ref();
            registered.is_some_and(|registered| registered.will_wake(waker))
        });
        if registered {
            return;
        }
        // cloned and dropped outside the borrow: both run code of whoever
        // made the waker
        let waker = waker.clone();
        let earlier = links.with(|links| links.driver_waker.replace(waker));
        drop(earlier);
    }

    /// Whether no link waits in the inbox.
    pub(super) fn inbox_is_empty(&self) -> bool {
        self.registry.links.with(|links| links.inbox.is_empty())
    }

    /// How many links are dispatched.
    #[cfg(test)]
    pub(super) fn dispatched_count(&self) -> usize {
        self.registry.links.with(|links| links.dispatched.len())
    }

    /// Takes the links waiting in the inbox.
    pub(super) fn take_inbox(&self) -> Vec<NewLink<M, Y>> {
        self.registry
            .links
            .with(|links| core::mem::take(&mut links.inbox))
    }

    /// Takes the link `id` out of the dispatched set when it ended.
    pub(super) fn release_ended(&self, id: &EndpointLinkId<M>) {
        let removed = self
            .registry
            .links
            .with(|links| links.dispatched.remove(id));
        drop(removed);
    }

    /// Takes the link of a receive loop that saw it unused out of the
    /// dispatched set, unless somebody took a use in the meantime: then the
    /// link is returned, for its receive loop to start again.
    pub(super) fn release_unused(&self, link: LinkCore<M, Y>) -> Option<LinkCore<M, Y>> {
        // Outside the receive loop, uses are made from the dispatched core
        // within this borrow only, so a count of none cannot grow any more.
        let released = self.registry.links.with(|links| {
            if link.uses() > 0 {
                return Err(link);
            }
            let removed = links.dispatched.remove(link.id());
            Ok((link, removed))
        });
        match released {
            Err(link) => Some(link),
            Ok(released) => {
                drop(released);
                None
            }
        }
    }

    /// Lets go of every admitted link: nobody receives on them any more,
    /// and no link is admitted after.
    pub(super) fn release_all(&self) {
        self.registry.release_all();
    }
}

impl<B: LinkBinding, M: LinkSum, Y: EndpointSynchronization> fmt::Debug for BindingShared<B, M, Y> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindingShared")
            .field("binding", self.binding.id())
            .field(
                "dispatched",
                &self.registry.links.with(|links| links.dispatched.len()),
            )
            .finish_non_exhaustive()
    }
}

/// How a link was first admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Admitted {
    /// The binding gave it by accepting: as a rule because a datagram
    /// arrived, which its first receive delivers. It is not let go before
    /// that datagram, though nobody uses it until then.
    Accepted,
    /// The binding gave it by connecting, to the one that holds its first
    /// use.
    Connected,
}

/// A link admitted whose receive loop has not started.
pub(crate) struct NewLink<M: LinkSum, Y: EndpointSynchronization> {
    pub(super) core: LinkCore<M, Y>,
    pub(super) admitted: Admitted,
}
