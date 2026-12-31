//! Starting a connection's driver with its first logical path, active link
//! path and recovery layer, and finding a link path's entry from a loan.

use alloc::boxed::Box;
#[cfg(any(test, feature = "test-util"))]
use nitori_driver::{
    call::{ClockOf, Composition, PartsOf},
    component::ArgsOf,
    driver::{Driver, Lend, OperateError, ScopedOperation},
    need::EmptyPos,
    structure::KindFor,
};
use nitori_driver::{
    driver::{Edit, HandlerFor},
    need::{Pos, Requests, View},
    request::NodeRequest,
    structure::{KeyAddress, KeyRoute, NodeKind},
};

use super::{
    Connection, ConnectionPriority, ConnectionRequest, LinkEntry, LinkPath, LinkPathStart,
    LogicalPath, PathEntry, SendSide, add_link_path, add_logical_path, phases,
};
use crate::{
    clock::{ConnectionChoices, LinkIdOf},
    share::{LogicalPathKeys, PathKey},
    start::{NodeStarts, PartStarts},
};

/// Requests to build the initial logical path, its active link and recovery.
#[doc(hidden)]
pub type StartInitialPath<T, P> = ::nitori_driver::nitori_hetero::List![
    Requests<NodeRequest<Connection<T, P>, Connection<T, P>>>,
    Requests<NodeRequest<Connection<T, P>, LinkPath<T, P>>>,
];

/// A one-time request made by the connection constructor. The box keeps
/// handshake and first-flight state out of the ordinary request slots.
#[doc(hidden)]
pub struct StartRequest<T: ConnectionChoices, P: LogicalPathKeys + PartStarts<T, P>>(
    Box<StartAction<T, P>>,
);

impl<T: ConnectionChoices, P: LogicalPathKeys + PartStarts<T, P>> core::fmt::Debug
    for StartRequest<T, P>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StartRequest").finish_non_exhaustive()
    }
}

enum StartAction<T: ConnectionChoices, P: LogicalPathKeys + PartStarts<T, P>> {
    Open(P::OpenStarts),
    Path {
        key: PathKey<P>,
        initial: InitialLogicalPath<T, P>,
    },
    Link {
        path: PathKey<P>,
        link: LinkIdOf<T>,
        start: LinkPathStart<T::Link>,
        initial: InitialLink<T, P>,
    },
}

pub(super) fn apply<T, L, P>(edit: &mut Edit<'_, Connection<T, L>, P>, start: StartRequest<T, L>)
where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
    P: HandlerFor<Connection<T, L>, Connection<T, L>, ConnectionPriority>,
{
    match *start.0 {
        StartAction::Open(open) => phases::start(edit, open),
        StartAction::Path { key, initial } => {
            add_logical_path(edit, key, Some(initial));
        }
        StartAction::Link {
            path,
            link,
            start,
            initial,
        } => {
            if edit
                .child::<PathEntry<T, L>, _>(&path)
                .is_some_and(|mut entry| {
                    entry.child::<LogicalPath<T, L>, _>(&()).is_some()
                        && entry.child::<SendSide<T, L>, _>(&()).is_some()
                })
            {
                add_link_path(edit, path, link, start, Some(initial.0));
            }
        }
    }
}

/// The initial path entry's two children, created together.
#[doc(hidden)]
pub struct InitialLogicalPath<T, P: PartStarts<T, P>> {
    pub(crate) path: P::InitialPathStarts,
    pub(crate) send_side: P::InitialSendSideStarts,
}

/// The inputs for the first logical link only.
#[doc(hidden)]
pub struct InitialLink<T, P: PartStarts<T, P>>(P::InitialLinkStarts);

/// The starts a caller building the first path in steps must consume.
#[doc(hidden)]
pub struct InitialPathInputs<T, P: PartStarts<T, P>> {
    /// Build the initial logical path and its send side.
    pub path: InitialLogicalPath<T, P>,
    /// Build the first link entry when adding its first link path.
    pub link: InitialLink<T, P>,
}

impl<T: ConnectionChoices, P: LogicalPathKeys + PartStarts<T, P> + 'static>
    InitialLogicalPath<T, P>
{
    test_util_pub! {
        /// Build this path exactly once.
        pub fn request(self, key: PathKey<P>) -> <Connection<T, P> as NodeKind>::Request {
            ConnectionRequest::Start(
                StartRequest(Box::new(StartAction::Path { key, initial: self })),
                super::CORE_REQUEST_SEAL,
            )
        }
    }
}

impl<T: ConnectionChoices, P: LogicalPathKeys + PartStarts<T, P> + 'static> InitialLink<T, P> {
    test_util_pub! {
        /// Build the first link path using this entry's initial state.
        pub fn request(
            self,
            path: PathKey<P>,
            link: LinkIdOf<T>,
            start: LinkPathStart<T::Link>,
        ) -> <Connection<T, P> as NodeKind>::Request {
            ConnectionRequest::Start(
                StartRequest(Box::new(StartAction::Link {
                    path,
                    link,
                    start,
                    initial: self,
                })),
                super::CORE_REQUEST_SEAL,
            )
        }
    }
}

pub(crate) struct Startup<T: ConnectionChoices, P: LogicalPathKeys + PartStarts<T, P> + 'static> {
    pub(crate) accepts_clear: bool,
    pub(crate) root: <Connection<T, P> as NodeKind>::Start,
    pub(crate) open: P::OpenStarts,
    pub(crate) initial: InitialPathInputs<T, P>,
}

pub(crate) fn split_for_root<T, P>(start: P::Starts) -> Startup<T, P>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    let mut accepts_clear = false;
    let NodeStarts {
        root,
        open,
        initial_path,
        initial_send_side,
        initial_link,
    } = P::split_with_reception(start, &mut accepts_clear);
    Startup {
        accepts_clear,
        root,
        open,
        initial: InitialPathInputs {
            path: InitialLogicalPath {
                path: initial_path,
                send_side: initial_send_side,
            },
            link: InitialLink(initial_link),
        },
    }
}

/// Build the driver and start its first active path in a single request batch.
///
/// If a root-start reaction already ended the connection, the ended driver is
/// returned as it is.
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
pub fn driver_with_initial_path<Q, T, P, Scope>(
    clock: ClockOf<Q>,
    start: P::Starts,
    args: ArgsOf<PartsOf<Q>>,
    path: PathKey<P>,
    link: T::Link,
) -> Driver<Q>
where
    Q: Composition<Root = Connection<T, P>, Priority = ConnectionPriority>,
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Connection<T, P>: KindFor<PartsOf<Q>>,
    Scope: for<'a> ScopedOperation<
            Q,
            Connection<T, P>,
            View<'a> = View<'a, StartInitialPath<T, P>, EmptyPos>,
        >,
{
    let starts = split_for_root::<T, P>(start);
    let mut driver = Driver::new(clock, starts.root, args, ConnectionPriority::Normal);
    match driver.run_scoped::<Connection<T, P>, Scope, _>(&KeyAddress::here(), |requests| {
        start_connection::<T, P, EmptyPos>(requests, starts.open, starts.initial, path, link);
    }) {
        Ok(Some(())) | Err(OperateError::Ended) => driver,
        // A panic in `Driver::new` unwinds out of it, so a fresh driver has not
        // panicked, and a driver that has not ended still has its root.
        Ok(None) | Err(OperateError::Panicked) => {
            unreachable!("a fresh driver that has not ended has its root")
        }
    }
}

fn start_phases<T, P>(open: P::OpenStarts) -> NodeRequest<Connection<T, P>, Connection<T, P>>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    NodeRequest::new(
        KeyAddress::here(),
        ConnectionRequest::Start(
            StartRequest(Box::new(StartAction::Open(open))),
            super::CORE_REQUEST_SEAL,
        ),
    )
}

/// Build a connection without a path, dropping the initial path inputs.
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
pub fn driver_with_phases<Q, T, P>(
    clock: ClockOf<Q>,
    start: P::Starts,
    args: ArgsOf<PartsOf<Q>>,
    priority: ConnectionPriority,
) -> Driver<Q>
where
    Q: Composition<Root = Connection<T, P>, Priority = ConnectionPriority>
        + Lend<Connection<T, P>, Requests<NodeRequest<Connection<T, P>, Connection<T, P>>>>,
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Connection<T, P>: KindFor<PartsOf<Q>>,
{
    driver_before_initial_path::<Q, T, P>(clock, start, args, priority).driver
}

/// A driver with its phases and the inputs for its first path.
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
pub struct BeforeInitialPath<Q: Composition, T, P: PartStarts<T, P>> {
    /// The driver before the first path is built.
    pub driver: Driver<Q>,
    /// Dropping these inputs releases the unclaimed initial receiver.
    pub initial: InitialPathInputs<T, P>,
}

/// Build a connection with its phases but leave its paths to the caller.
/// Used by compositions that drive the handshake without a link or add
/// the initial path in separate steps.
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
pub fn driver_before_initial_path<Q, T, P>(
    clock: ClockOf<Q>,
    start: P::Starts,
    args: ArgsOf<PartsOf<Q>>,
    priority: ConnectionPriority,
) -> BeforeInitialPath<Q, T, P>
where
    Q: Composition<Root = Connection<T, P>, Priority = ConnectionPriority>
        + Lend<Connection<T, P>, Requests<NodeRequest<Connection<T, P>, Connection<T, P>>>>,
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Connection<T, P>: KindFor<PartsOf<Q>>,
{
    let starts = split_for_root::<T, P>(start);
    let mut driver = Driver::new(clock, starts.root, args, priority);
    let root = KeyAddress::<Connection<T, P>, Connection<T, P>>::here();
    match driver.lend_authorized::<_, Requests<NodeRequest<Connection<T, P>, Connection<T, P>>>, _>(
        &root,
        crate::SAKUYA_AUTH,
        |requests| requests.push(start_phases::<T, P>(starts.open)),
    ) {
        Ok(Some(())) | Err(OperateError::Ended) => BeforeInitialPath {
            driver,
            initial: starts.initial,
        },
        Ok(None) | Err(OperateError::Panicked) => {
            unreachable!("a fresh driver that has not ended has its root")
        }
    }
}

/// Queue the phases before the first path, in the same request batch.
pub(crate) fn start_connection<T, P, I: Pos>(
    requests: View<'_, StartInitialPath<T, P>, I>,
    open: P::OpenStarts,
    initial: InitialPathInputs<T, P>,
    path: PathKey<P>,
    link: T::Link,
) where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    let ::nitori_driver::nitori_hetero::list_pat![root, _] = &requests;
    root.push(start_phases::<T, P>(open));
    start_initial_path::<T, P, I>(requests, initial, path, link);
}

test_util_pub! {
    /// Build the first path and recovery before the driver is first polled.
    #[doc(hidden)]
    pub fn start_initial_path<T, P, I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![root_requests, link_requests]: View<
            '_,
            StartInitialPath<T, P>,
            I,
        >,
        initial: InitialPathInputs<T, P>,
        path: PathKey<P>,
        link: T::Link,
    ) where
        T: ConnectionChoices,
        P: LogicalPathKeys + PartStarts<T, P> + 'static,
    {
        let id = <T::Link as sakuya_link::Link>::id(&link).clone();
        let root = KeyAddress::<Connection<T, P>, Connection<T, P>>::here();
        let active = LogicalPath::<T, P>::below(
            path.clone(),
            KeyAddress::<LogicalPath<T, P>, LogicalPath<T, P>>::child::<LinkPath<T, P>, _>(id.clone()),
        );
        root_requests.push(NodeRequest::new(
            root.clone(),
            initial.path.request(path.clone()),
        ));
        root_requests.push(NodeRequest::new(
            root,
            initial.link.request(
                path,
                id,
                LinkPathStart {
                    link,
                    role: crate::role::LinkPathInitialRole::Active,
                    peer_switched_local_id: false,
                    amplification_prepayment: 0,
                    validation: None,
                    peer_address_may_change: false,
                },
            ),
        ));
        link_requests.push(NodeRequest::new(
            active,
            super::LinkPathRequest::AddRecovery(super::RecoveryStart::default()),
        ));
    }
}

/// Selects the entry kept under the link path's link key.
#[doc(hidden)]
pub fn link_entry_at<T, P>(
    from: &KeyRoute<Connection<T, P>>,
) -> KeyAddress<Connection<T, P>, LinkEntry<T, P>>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    use nitori_driver::driver::child_key_step;

    let entry = child_key_step::<Connection<T, P>, PathEntry<T, P>, _>(from)
        .expect("a link-entry loan must start below a path entry");
    let path = child_key_step::<PathEntry<T, P>, LogicalPath<T, P>, _>(entry.below)
        .expect("a link-entry loan must start below a logical path");
    let link = child_key_step::<LogicalPath<T, P>, LinkPath<T, P>, _>(path.below)
        .expect("a link-entry loan must start at or below a link path");
    KeyAddress::child::<LinkEntry<T, P>, _>(link.key.clone())
}
