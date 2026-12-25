//! The binding driver: the reception on one link binding.
//!
//! Each link binding of an endpoint has one [`BindingDriver`], a future the
//! host spawns. It runs the binding's accept loop, when the binding takes new
//! links, and one receive loop for each link of the binding, which is that
//! link's datagram dispatcher: it receives on the link and hands each
//! datagram to routing.
//!
//! New links come from two places that run on different tasks: the accept
//! loop in the driver, and connects made through the binding's handle on the
//! application's tasks. Both admit a link the same way: within one borrow of
//! the set of dispatched links, which with the inbox is in the wrapper of
//! the binding's state the host chose, the link is looked up by its
//! [`LinkId`]; a link
//! already dispatched is shared, and a new one is made into a link core, put
//! in the set and in an inbox, and the driver is woken to start its receive
//! loop. So each link has one receive loop, and one count of its uses,
//! however many times the binding gives it.
//!
//! The uses of a link are its [`EndpointLink`]s: the ones connections and
//! incoming and outgoing connections hold, and the one each received
//! datagram carries. The set and the receive loop hold the core, which is
//! not a use. A receive loop ends when its link ends, or when no use of the
//! link is left; a link the binding gave by accepting is kept until it
//! received its first datagram or ended, one of which its transport makes
//! happen in a finite time. The driver then takes the link out of the dispatched set, checking
//! the count again within the borrow: if somebody took a use of the link in
//! the meantime, its receive loop starts again.

use alloc::{boxed::Box, sync::Arc};
use core::{
    fmt,
    future::{Future, poll_fn},
    ops::Deref,
    pin::{Pin, pin},
    task::{Context, Poll},
};

use futures_util::{
    StreamExt,
    future::{Either, select},
    stream::FuturesUnordered,
};
use sakuya_link::{AcceptingLinkBinding, Link, LinkBinding, LinkId, ReceivedDatagram};

use self::driving::{AcceptMode, FirstDatagram, LoopEnd, RouteDatagram, StopSignal};
use self::shared::{Admitted, BindingShared, NewLink};
use self::stop_wait::StopWait;
use crate::{
    domain::BindingRegistration,
    link::{EndpointLink, LinkCore, sum::LinkSum},
    synchronization::EndpointSynchronization,
};

pub(crate) mod shared;
pub(crate) mod stop_wait;

pub use self::driving::{Accepting, ConnectOnly};

/// The identity of a link of an endpoint whose links are the sum `M`.
type EndpointLinkId<M> = LinkId<<M as LinkSum>::Local, <M as LinkSum>::Peer>;

/// Why a [`BindingDriver`] stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingStopReason<R> {
    /// The endpoint made it stop: it has been closed and nothing is
    /// registered any more.
    EndpointStopped,
    /// The binding ended ([`LinkBinding::ended`]), for the reason the
    /// binding gave.
    BindingEnded(R),
}

/// The driver of one link binding: its accept loop and the receive loop of
/// each of its links.
///
/// It is a future the host spawns. Each receive loop is the datagram
/// dispatcher of its link: it receives on the link and hands each datagram,
/// which arrives on the endpoint's link, to routing. A receive loop ends when
/// its link ends, or when no use of the link is left, though not before a
/// link the binding gave by accepting received its first datagram; the
/// endpoint then drops its core, and the transport closes the link once every
/// clone of it is gone.
///
/// The driver of a binding that takes new links runs its accept loop until
/// the binding gives no more: its links keep receiving after that. The driver
/// of a binding added only to connect does not accept, and its binding need
/// not be able to.
///
/// The driver ends when the endpoint has been closed and no registration is
/// left in its routing domain, that is when every connection is over, or
/// when the binding ends ([`LinkBinding::ended`]); its output is
/// [`BindingStopReason`], which says which. It lets go of the links and
/// takes its registration out then. Its links' receive loops end with it,
/// and dropping it before then stops them as well, which does not end the
/// binding.
#[must_use = "a binding driver receives nothing unless it is polled"]
pub struct BindingDriver<B, M, R, S, A, Y>
where
    B: LinkBinding,
    M: LinkSum,
    A: AcceptMode<B, M, R, Y>,
    Y: EndpointSynchronization,
{
    shared: Arc<BindingShared<B, M, Y>>,
    route: R,
    stop: S,
    stop_wait: StopWait,
    /// The end of the binding: not `Unpin` as such, so pinned on the heap,
    /// once for each binding.
    binding_ended: Pin<Box<B::Ended>>,
    // Only the driver withdraws the declarations for its registration.
    unregister: Option<fn(&S, &BindingRegistration)>,
    /// The accept loop, if it runs, and the receive loops.
    loops: FuturesUnordered<A::Loop>,
}

impl<B, M, R, S, A, Y> BindingDriver<B, M, R, S, A, Y>
where
    B: LinkBinding,
    M: LinkSum,
    R: RouteDatagram<EndpointLink<M, Y>> + Clone,
    A: AcceptMode<B, M, R, Y>,
    Y: EndpointSynchronization,
{
    /// The driver of the binding of `shared`, which hands the datagrams it
    /// receives to `route` and ends on `stop`; it runs the binding's accept
    /// loop when `A` is [`Accepting`](driving::Accepting), and not when it
    /// is [`ConnectOnly`](driving::ConnectOnly).
    pub(crate) fn new(shared: Arc<BindingShared<B, M, Y>>, route: R, stop: S) -> Self {
        let loops = FuturesUnordered::new();
        if let Some(accept) = A::accept_loop(Arc::clone(&shared)) {
            loops.push(accept);
        }
        let binding_ended = Box::pin(shared.binding().ended());
        let stop_wait = StopWait::new(shared.registration.clone());
        Self {
            shared,
            route,
            stop,
            stop_wait,
            binding_ended,
            unregister: None,
            loops,
        }
    }

    pub(crate) fn registered(mut self, unregister: fn(&S, &BindingRegistration)) -> Self {
        self.unregister = Some(unregister);
        self
    }

    /// Acts on the end of one loop.
    fn loop_ended(&mut self, end: LoopEnd<M, Y>) {
        match end {
            LoopEnd::AcceptEnded => {}
            LoopEnd::LinkEnded(link) => self.shared.release_ended(link.id()),
            LoopEnd::Unused(link) => {
                if let Some(link) = self.shared.release_unused(link) {
                    self.loops.push(A::receive_loop(
                        link,
                        self.route.clone(),
                        FirstDatagram::Received,
                    ));
                }
            }
        }
    }
}

impl<B, M, R, S, A, Y> Future for BindingDriver<B, M, R, S, A, Y>
where
    B: LinkBinding,
    M: LinkSum,
    R: RouteDatagram<EndpointLink<M, Y>> + Clone + Unpin,
    S: StopSignal + Unpin,
    A: AcceptMode<B, M, R, Y>,
    Y: EndpointSynchronization,
{
    type Output = BindingStopReason<B::EndReason>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.stop.poll_stop(&this.stop_wait, cx).is_ready() {
            this.loops.clear();
            this.release();
            return Poll::Ready(BindingStopReason::EndpointStopped);
        }
        if let Poll::Ready(reason) = this.binding_ended.as_mut().poll(cx) {
            this.loops.clear();
            this.release();
            return Poll::Ready(BindingStopReason::BindingEnded(reason));
        }
        this.shared.register_driver(cx.waker());
        let mut drained_after_pending = false;
        loop {
            for NewLink { core, admitted } in this.shared.take_inbox() {
                let first = match admitted {
                    Admitted::Accepted => FirstDatagram::Awaited,
                    Admitted::Connected => FirstDatagram::Received,
                };
                this.loops
                    .push(A::receive_loop(core, this.route.clone(), first));
            }
            match this.loops.poll_next_unpin(cx) {
                Poll::Ready(Some(end)) => this.loop_ended(end),
                // The accept loop of this very poll may have admitted links;
                // drain the inbox at most once more per poll so a continuously
                // ready accept loop cannot keep this poll looping without end.
                Poll::Ready(None) | Poll::Pending => {
                    if this.shared.inbox_is_empty() {
                        return Poll::Pending;
                    }
                    if drained_after_pending {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    drained_after_pending = true;
                }
            }
        }
    }
}

impl<B, M, R, S, A, Y> BindingDriver<B, M, R, S, A, Y>
where
    B: LinkBinding,
    M: LinkSum,
    A: AcceptMode<B, M, R, Y>,
    Y: EndpointSynchronization,
{
    fn release(&mut self) {
        self.shared.release_all();
        if let Some(unregister) = self.unregister.take() {
            unregister(&self.stop, &self.shared.registration);
        }
    }
}

impl<B, M, R, S, A, Y> Drop for BindingDriver<B, M, R, S, A, Y>
where
    B: LinkBinding,
    M: LinkSum,
    A: AcceptMode<B, M, R, Y>,
    Y: EndpointSynchronization,
{
    fn drop(&mut self) {
        self.loops.clear();
        self.release();
    }
}

impl<B, M, R, S, A, Y> fmt::Debug for BindingDriver<B, M, R, S, A, Y>
where
    B: LinkBinding,
    M: LinkSum,
    A: AcceptMode<B, M, R, Y>,
    Y: EndpointSynchronization,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindingDriver")
            .field("shared", &self.shared)
            .field("loops", &self.loops.len())
            .finish_non_exhaustive()
    }
}

/// How many links an accept loop admits in a row before it lets the other
/// loops of its driver run: a binding that always has a link ready would
/// otherwise keep the driver's task to itself.
const ACCEPTS_PER_TURN: usize = 32;

/// The accept loop: admits each link the binding gives, until it gives no
/// more.
async fn accept_loop<B, M, Y>(shared: Arc<BindingShared<B, M, Y>>) -> LoopEnd<M, Y>
where
    B: AcceptingLinkBinding,
    M: LinkSum,
    Y: EndpointSynchronization,
{
    let mut accepted = 0;
    loop {
        if accepted == ACCEPTS_PER_TURN {
            accepted = 0;
            yield_once().await;
        }
        let Ok(member) = shared.binding().accept().await else {
            return LoopEnd::AcceptEnded;
        };
        shared.admit_accepted(member);
        accepted += 1;
    }
}

/// The receive loop of `link`, its datagram dispatcher: receives on it and
/// hands each datagram to `route`, until the link ends or no use of it is
/// left, but not while its first datagram is `Awaited`.
async fn receive_loop<M, R, Y>(
    link: LinkCore<M, Y>,
    route: R,
    mut first: FirstDatagram,
) -> LoopEnd<M, Y>
where
    M: LinkSum,
    Y: EndpointSynchronization,
    R: RouteDatagram<EndpointLink<M, Y>>,
{
    let mut routed = 0;
    loop {
        if routed == DATAGRAMS_PER_TURN {
            routed = 0;
            yield_once().await;
        }
        let woken = match first {
            // Nobody uses a link the binding gave by accepting until its
            // first datagram, which arrives unless the link ends first.
            FirstDatagram::Awaited => match link.recv().await {
                Ok(datagram) => {
                    lend(&route, datagram);
                    Woken::Received
                }
                Err(_) => Woken::Ended,
            },
            // A receive comes first: a datagram ready is received before
            // the link is found unused.
            FirstDatagram::Received => match select(pin!(link.recv()), pin!(link.unused())).await {
                Either::Left((Ok(datagram), _)) => {
                    lend(&route, datagram);
                    Woken::Received
                }
                Either::Left((Err(_), _)) => Woken::Ended,
                Either::Right(((), _)) => Woken::Unused,
            },
        };
        match woken {
            Woken::Received => {
                first = FirstDatagram::Received;
                routed += 1;
            }
            Woken::Ended => return LoopEnd::LinkEnded(link),
            Woken::Unused => return LoopEnd::Unused(link),
        }
    }
}

/// How many datagrams a receive loop routes in a row before it lets the
/// other loops of its driver run: a link that always has a datagram ready
/// would otherwise keep the driver's task to itself.
const DATAGRAMS_PER_TURN: usize = 32;

/// Pending once, with the task woken, then ready.
async fn yield_once() {
    let mut yielded = false;
    poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

/// Hands `datagram` to `route` with its payload lent; the payload goes
/// back to the link once routing returns.
fn lend<L: Link, P: Deref<Target = [u8]>>(
    route: &impl RouteDatagram<L>,
    datagram: ReceivedDatagram<P, L>,
) {
    let (payload, arrival) = datagram.into_parts();
    route.route(ReceivedDatagram::new(&payload[..], arrival));
}

/// What woke a receive loop.
enum Woken {
    /// A datagram arrived, and was routed.
    Received,
    /// The link has ended.
    Ended,
    /// No use of the link is left.
    Unused,
}

/// What a binding driver is composed with.
pub(crate) mod driving {
    use alloc::sync::Arc;
    use core::{
        future::Future,
        task::{Context, Poll},
    };

    use sakuya_link::{AcceptingLinkBinding, Link, LinkBinding, ReceivedDatagram};

    use super::{BindingShared, StopWait, accept_loop, receive_loop};
    use crate::{
        link::{EndpointLink, LinkCore, sum::LinkSum},
        synchronization::EndpointSynchronization,
    };

    /// Whether a receive loop waits for its link's first datagram before it
    /// looks at the link's uses.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FirstDatagram {
        /// The link came from accepting and has received nothing yet.
        Awaited,
        /// The link received a datagram, or came from connecting.
        Received,
    }

    /// How one loop of a binding driver ended.
    pub enum LoopEnd<M: LinkSum, Y: EndpointSynchronization> {
        /// The binding gives no more new links.
        AcceptEnded,
        /// The link has ended.
        LinkEnded(LinkCore<M, Y>),
        /// No use of the link was left.
        Unused(LinkCore<M, Y>),
    }

    /// Where a binding driver hands the datagrams it receives over links of
    /// the type `L`.
    pub trait RouteDatagram<L: Link> {
        /// Routes `datagram`, whose bytes the link lends until this returns:
        /// whoever keeps them copies them.
        fn route(&self, datagram: ReceivedDatagram<&[u8], L>);
    }

    /// When a binding driver ends.
    pub trait StopSignal {
        /// Ready when the driver ends; otherwise arranges for the task of
        /// `cx` to be woken when it may. `wait` is the driver's own, the
        /// same at each poll.
        fn poll_stop(&self, wait: &StopWait, cx: &mut Context<'_>) -> Poll<()>;
    }

    /// Whether a binding driver runs the binding's accept loop: the type of
    /// its loops.
    pub trait AcceptMode<B: LinkBinding, M: LinkSum, R, Y: EndpointSynchronization> {
        /// The future of one loop.
        type Loop: Future<Output = LoopEnd<M, Y>>;

        /// The accept loop of the binding of `shared`, if the driver runs
        /// one.
        fn accept_loop(shared: Arc<BindingShared<B, M, Y>>) -> Option<Self::Loop>;

        /// The receive loop of `link`, which waits for the link's first
        /// datagram when `first` is [`FirstDatagram::Awaited`].
        fn receive_loop(link: LinkCore<M, Y>, route: R, first: FirstDatagram) -> Self::Loop;
    }

    /// The driver runs the binding's accept loop.
    #[derive(Debug)]
    pub enum Accepting {}

    /// The driver does not accept: the binding was added only to connect.
    #[derive(Debug)]
    pub enum ConnectOnly {}

    /// One loop of an accepting driver.
    enum AcceptingLoop<B: LinkBinding, M: LinkSum, R, Y: EndpointSynchronization> {
        Accept(Arc<BindingShared<B, M, Y>>),
        Receive(LinkCore<M, Y>, R, FirstDatagram),
    }

    impl<B, M, R, Y> AcceptMode<B, M, R, Y> for Accepting
    where
        B: AcceptingLinkBinding,
        M: LinkSum,
        R: RouteDatagram<EndpointLink<M, Y>>,
        Y: EndpointSynchronization,
    {
        type Loop = impl Future<Output = LoopEnd<M, Y>>;

        fn accept_loop(shared: Arc<BindingShared<B, M, Y>>) -> Option<Self::Loop> {
            Some(run::<B, M, R, Y>(AcceptingLoop::Accept(shared)))
        }

        fn receive_loop(link: LinkCore<M, Y>, route: R, first: FirstDatagram) -> Self::Loop {
            run::<B, M, R, Y>(AcceptingLoop::Receive(link, route, first))
        }
    }

    /// Runs one loop of an accepting driver.
    async fn run<B, M, R, Y>(task: AcceptingLoop<B, M, R, Y>) -> LoopEnd<M, Y>
    where
        B: AcceptingLinkBinding,
        M: LinkSum,
        R: RouteDatagram<EndpointLink<M, Y>>,
        Y: EndpointSynchronization,
    {
        match task {
            AcceptingLoop::Accept(shared) => accept_loop(shared).await,
            AcceptingLoop::Receive(link, route, first) => receive_loop(link, route, first).await,
        }
    }

    impl<B, M, R, Y> AcceptMode<B, M, R, Y> for ConnectOnly
    where
        B: LinkBinding,
        M: LinkSum,
        R: RouteDatagram<EndpointLink<M, Y>>,
        Y: EndpointSynchronization,
    {
        type Loop = impl Future<Output = LoopEnd<M, Y>>;

        fn accept_loop(_shared: Arc<BindingShared<B, M, Y>>) -> Option<Self::Loop> {
            // None, of the type of the receive loop, which is this mode's
            // only loop.
            None::<(LinkCore<M, Y>, R, FirstDatagram)>
                .map(|(link, route, first)| receive_loop(link, route, first))
        }

        fn receive_loop(link: LinkCore<M, Y>, route: R, first: FirstDatagram) -> Self::Loop {
            receive_loop(link, route, first)
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(all(test, target_os = "linux"))]
mod udp_tests;
