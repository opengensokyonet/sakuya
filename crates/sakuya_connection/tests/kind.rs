//! The kinds of node of a connection as the nitori driver runs it, and
//! the requests each handles: the connection's, a logical path's and a
//! link path's.
//!
//! One part, `Base`, keeps a log component on every kind of node, which
//! notes the node's build and end with the reason. Requests go through
//! the driver's request boxes. The test part adds one field to a logical
//! path's key so that a connection can have more than one logical path.
#![feature(impl_trait_in_assoc_type)]

use core::{fmt::Debug, marker::PhantomData, pin::Pin, task::Poll};
use std::{
    cell::RefCell,
    future::Pending,
    rc::Rc,
    task::{Context, Waker},
    time::Duration,
};

use nitori_clock::MonotonicClock;
use nitori_driver::{
    __migration_composition as composition,
    call::{BindLoan, ContextOf, NoNeeds, PartsOf, RootMut},
    component::{ArgsOf, Build, Component, ComponentView, EndCause, Part, PartList, part_args},
    driver::{Driver, OperateError, ScopedOperation, child_key_step, child_storage_ref},
    id::Numbered,
    need::{EachChild, EmptyPos, OwnKey, Pos, Requests, View},
    part,
    react::NodeEnding,
    request::NodeRequest,
    structure::{KeyAddress, NodeKind},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{List, list, list::List0, list_pat};
use sakuya_connection::{
    clock::{ConnectionChoices, LinkIdOf},
    kind::{
        self, ConnectionPriority, ConnectionRequest, LinkPathRequest, LinkPathStart,
        LogicalPathRequest, RecoveryStart, ReleaseLinkEntry,
    },
    role::LinkPathRole,
    share::{LogicalPathKeyShare, PathKey},
    start::PartStart,
    v1::{
        confirmation::HandshakeConfirmation, ecn::LinkPathEcnState, link::LinkClone,
        recovery::LinkPathCongestionState,
    },
};
use sakuya_link::{BindingId, Link, LinkId, OutgoingDatagram, ReceivedDatagram, SendAcceptance};

// ---------------------------------------------------------------- the choices

/// A clock that stays where it is: the structure reads no time.
#[derive(Clone, Default)]
pub struct Clock;
impl MonotonicClock for Clock {
    type Instant = Duration;
    type Sleep = Pending<()>;
    fn now(&self) -> Duration {
        Duration::ZERO
    }
    fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
        at.checked_add(by)
    }
    fn sleep_until(&self, _: Duration) -> Pending<()> {
        core::future::pending()
    }
    fn timer_granularity(&self) -> Duration {
        Duration::ZERO
    }
}

/// A link that carries nothing. The tag tells one clone from another, and
/// the guard, shared by the clones of one value, shows how many are alive.
#[derive(Clone)]
pub struct TestLink {
    id: LinkId<(), ()>,
    tag: u32,
    #[expect(dead_code, reason = "kept alive, to be counted")]
    guard: Rc<()>,
}
impl Link for TestLink {
    type Local = ();
    type Peer = ();
    type Payload = ();
    type Instant = Duration;
    type RecvError = ();
    type Recv<'a> = Pending<Result<ReceivedDatagram<(), Self>, ()>>;
    type Ended = Pending<()>;
    type MaxDatagramSizeError = ();
    type SendError = ();
    type Send<'a> = Pending<Result<SendAcceptance<Duration>, ()>>;
    type MaxDatagramSizeChanged = Pending<()>;
    fn id(&self) -> &LinkId<(), ()> {
        &self.id
    }
    fn may_mark_ecn(&self) -> bool {
        false
    }
    fn max_datagram_size(&self) -> Result<usize, ()> {
        Ok(1200)
    }
    fn recv(&self) -> Self::Recv<'_> {
        core::future::pending()
    }
    fn ended(&self) -> Self::Ended {
        core::future::pending()
    }
    fn send<'a>(&self, _: &'a [OutgoingDatagram]) -> Self::Send<'a> {
        core::future::pending()
    }
    fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged {
        core::future::pending()
    }
}

pub struct Choices;
impl ConnectionChoices for Choices {
    type Clock = Clock;
    type Link = TestLink;
}

/// The parts' list, and the kinds of node it makes.
type Parts = sakuya_wire::parts::List![Base];
type DriverParts = List![BasePart, TimerPart];
type TimerPart = nitori_driver_timer::Part<Q>;
type Timers = TimerTable<Clock, ConnectionPriority>;
type Conn = kind::Connection<Choices, Parts>;
type Entry = kind::LinkEntry<Choices, Parts>;
type Path = kind::LogicalPath<Choices, Parts>;
type LinkPath = kind::LinkPath<Choices, Parts>;
type Established = kind::Established<Choices, Parts>;
type Recovery = kind::Recovery<Choices, Parts>;

type Key = PathKey<Parts>;
type Id = LinkIdOf<Choices>;
type Start = LinkPathStart<TestLink, Duration>;

/// The key of the logical path numbered `n`.
fn key(n: u32) -> Key {
    list![n]
}

/// A new link identity.
fn link_id() -> Id {
    LinkId::new::<TestLink>((), (), &BindingId::new())
}

/// The start of a link path over `id`, with a link tagged `tag` and the
/// handle on its guard.
fn start(id: &Id, tag: u32) -> (Start, Rc<()>) {
    let guard = Rc::new(());
    let link = TestLink {
        id: id.clone(),
        tag,
        guard: guard.clone(),
    };
    let start = LinkPathStart {
        link,
        role: LinkPathRole::Active,
        peer_switched_local_id: false,
    };
    (start, guard)
}

// ---------------------------------------------------------------- requests

thread_local! {
    static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}
fn put(what: impl Into<String>) {
    LOG.with(|l| l.borrow_mut().push(what.into()));
}
fn log() -> Vec<String> {
    LOG.with(|l| core::mem::take(&mut *l.borrow_mut()))
}

enum Sent {
    Connection(NodeRequest<Conn, Conn>),
    LogicalPath(NodeRequest<Conn, Path>),
    LinkPath(NodeRequest<Conn, LinkPath>),
}

/// Submit the batch in one lending. The driver handles it and the requests
/// its reactions add before returning.
fn ask(d: &mut Driver<Q>, requests: impl IntoIterator<Item = Sent>) {
    let out = d.run_scoped::<Conn, SubmitRequests, _>(
        &KeyAddress::here(),
        |list_pat![connection, paths, links]| {
            for request in requests {
                match request {
                    Sent::Connection(request) => connection.push(request),
                    Sent::LogicalPath(request) => paths.push(request),
                    Sent::LinkPath(request) => links.push(request),
                }
            }
        },
    );
    assert_eq!(out, Ok(Some(())), "the requests are submitted at the root");
}

fn to_conn(r: ConnectionRequest<Key, Id, TestLink, Duration>) -> Sent {
    Sent::Connection(NodeRequest::new(KeyAddress::here(), r))
}
fn to_path(k: u32, r: LogicalPathRequest<Id>) -> Sent {
    Sent::LogicalPath(NodeRequest::new(KeyAddress::child::<Path, _>(key(k)), r))
}
fn link_path_at(k: u32, link: &Id) -> KeyAddress<Conn, LinkPath> {
    KeyAddress::below::<Path, _, _>(key(k), KeyAddress::child::<LinkPath, _>(link.clone()))
}
fn to_link(k: u32, link: &Id, r: LinkPathRequest) -> Sent {
    Sent::LinkPath(NodeRequest::new(link_path_at(k, link), r))
}
fn add_path(k: u32) -> Sent {
    to_conn(ConnectionRequest::AddLogicalPath(key(k)))
}
fn add_link_path(k: u32, link: &Id, start: Start) -> Sent {
    to_conn(ConnectionRequest::AddLinkPath {
        path: key(k),
        link: link.clone(),
        start,
    })
}
fn end_link_path(k: u32, link: &Id) -> Sent {
    to_path(k, LogicalPathRequest::EndLinkPath(link.clone()))
}
fn add_recovery(k: u32, link: &Id) -> Sent {
    to_link(
        k,
        link,
        LinkPathRequest::AddRecovery(RecoveryStart::default()),
    )
}
fn end_recovery(k: u32, link: &Id) -> Sent {
    to_link(k, link, LinkPathRequest::EndRecovery)
}
fn move_recovery(k: u32, from: &Id, to: &Id) -> Sent {
    to_path(
        k,
        LogicalPathRequest::MoveRecovery {
            from: from.clone(),
            to: to.clone(),
        },
    )
}

// ---------------------------------------------------------------- components

/// A kind's name in the log.
pub trait Name {
    const NAME: &'static str;
}
impl Name for Conn {
    const NAME: &'static str = "Connection";
}
impl Name for Entry {
    const NAME: &'static str = "LinkEntry";
}
impl Name for Path {
    const NAME: &'static str = "LogicalPath";
}
impl Name for LinkPath {
    const NAME: &'static str = "LinkPath";
}
impl Name for Established {
    const NAME: &'static str = "Established";
}
impl Name for Recovery {
    const NAME: &'static str = "Recovery";
}

/// Logs its node's build and end, with the reason.
#[derive(Numbered)]
pub struct Logged<K>(PhantomData<fn() -> K>);
impl<L: PartList<L>, K: Name + NodeKind<EndReason: Debug>> Build<BasePart, L, K> for Logged<K> {
    type BuildNeeds = List0;

    fn build<P: Pos>(
        _: &mut K::Start,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        put(format!("build {}", K::NAME));
        Self(PhantomData)
    }
}

impl<L: PartList<L>, K: Name + NodeKind<EndReason: Debug>> Component<BasePart, L, K> for Logged<K> {
    type Needs = List0;

    fn end<P: Pos>(
        ComponentView { .. }: ComponentView<'_, Self, Self::Needs, P>,
        cause: EndCause<'_, K::EndReason>,
    ) {
        let cause = match cause {
            EndCause::Reason(reason) => format!("{reason:?}"),
            EndCause::Above => "above".into(),
            EndCause::Dropped => "dropped".into(),
        };
        put(format!("end {} {cause}", K::NAME));
    }
}

/// On an entry: notes the tag of the link the entry takes.
#[derive(Numbered)]
pub struct EntryStartNote;
impl<L: PartList<L>> Build<BasePart, L, Entry> for EntryStartNote {
    type BuildNeeds = List0;

    fn build<P: Pos>(
        start: &mut Option<TestLink>,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        put(format!("entry link {}", start.as_ref().unwrap().tag));
        Self
    }
}

impl<L: PartList<L>> Component<BasePart, L, Entry> for EntryStartNote {
    type Needs = List0;
}

/// On a link path: notes the role and the flag of its start.
#[derive(Numbered)]
pub struct PathStartNote;
impl<L: PartList<L>> Build<BasePart, L, LinkPath> for PathStartNote {
    type BuildNeeds = List0;

    fn build<P: Pos>(
        start: &mut Start,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        put(format!(
            "link path starts {:?} {}",
            start.role, start.peer_switched_local_id
        ));
        Self
    }
}

impl<L: PartList<L>> Component<BasePart, L, LinkPath> for PathStartNote {
    type Needs = List0;
}

/// On a recovery layer: notes its starting RTT and the link from its entry.
#[derive(Numbered)]
pub struct RecoveryStartNote;
impl RecoveryStartNote {
    fn record(start: &RecoveryStart, link: &TestLink) -> Self {
        put(format!(
            "recovery starts {:?} on link {}",
            start.initial_rtt, link.tag
        ));
        Self
    }
}

impl<L: PartList<L>> Component<BasePart, L, Recovery> for RecoveryStartNote {
    type Needs = List0;
}

// ---------------------------------------------------------------- the part

#[derive(Numbered)]
pub struct Base;
impl PartStart<Choices, Parts> for Base {}
pub struct BasePart;
impl Numbered for BasePart {
    type Number = <Base as Numbered>::Number;
}

part! {
    impl<L> Part<L> for BasePart {
        type Args = ();
        components [
            Conn: [Logged<Conn>, HandshakeConfirmation],
            Entry: [Logged<Entry>, EntryStartNote, LinkClone<TestLink>],
            Path: [Logged<Path>],
            LinkPath: [Logged<LinkPath>, PathStartNote, LinkPathRole<Duration>],
            Established: [Logged<Established>],
            Recovery: [Logged<Recovery>, RecoveryStartNote, LinkPathCongestionState<Duration>, LinkPathEcnState<Duration>],
        ];
        reactions [Conn: [NodeEnding<LinkPath> => ReleaseLinkEntry<Choices, Parts>]];
    }
}
/// The key of a logical path is one number.
impl LogicalPathKeyShare for Base {
    type Fields = List![u32];
}

struct Q;
sakuya_connection::__v1_connection_root_handler!(Q, Choices, Parts, BasePart, confirmation);

macro_rules! base_share {
    ([$($callback:tt)+] ($($state:tt)*) (root)) => {
        $($callback)+! { $($state)* => [logged: Logged<Conn>, confirmation: HandshakeConfirmation] }
    };
    ([$($callback:tt)+] ($($state:tt)*) (entry)) => {
        $($callback)+! { $($state)* => [
            logged: Logged<Entry>, start_note: EntryStartNote, link_clone: LinkClone<TestLink>,
        ] }
    };
    ([$($callback:tt)+] ($($state:tt)*) (path)) => {
        $($callback)+! { $($state)* => [logged: Logged<Path>] }
    };
    ([$($callback:tt)+] ($($state:tt)*) (link_path)) => {
        $($callback)+! { $($state)* => [
            logged: Logged<LinkPath>, start_note: PathStartNote, role: LinkPathRole<Duration>,
        ] }
    };
    ([$($callback:tt)+] ($($state:tt)*) (established)) => {
        $($callback)+! { $($state)* => [logged: Logged<Established>] }
    };
    ([$($callback:tt)+] ($($state:tt)*) (recovery)) => {
        $($callback)+! { $($state)* => [
            logged: Logged<Recovery>, start_note: RecoveryStartNote,
            congestion: LinkPathCongestionState<Duration>, ecn: LinkPathEcnState<Duration>,
        ] }
    };
    ([$($callback:tt)+] ($($state:tt)*) (empty)) => {
        $($callback)+! { $($state)* => [] }
    };
}

macro_rules! topology_loan {
    ($plan:ident on $kind:ident needs [$($needs:tt)*]) => {
        struct $plan;
        nitori_driver::__migration_lend! {
            tree {
                [$plan] on [$kind] needs [$($needs)*];
                layout {
                    impl for Q: Conn, Clock, ConnectionPriority;
                    parts [BasePart];
                    views {
                        ConnView for Conn;
                        EntryView for Entry under Conn key Id;
                        PathView for Path under Conn key Key;
                        LinkPathView for LinkPath under Path key Id;
                    }
                }
                fields [BasePart: [
                    Conn: [logged: Logged<Conn>],
                    Entry: [logged: Logged<Entry>],
                    Path: [logged: Logged<Path>],
                    LinkPath: [logged: Logged<LinkPath>],
                ]];
            }
        }

        impl ScopedOperation<Q, $kind> for $plan {
            type View<'a> = View<'a, $($needs)*, <Self as BindLoan<Q, $kind, $($needs)*>>::Position>;

            fn lend<R>(
                root: RootMut<'_, Q>,
                at: &KeyAddress<Conn, $kind>,
                context: &mut ContextOf<Q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                <Self as BindLoan<Q, $kind, $($needs)*>>::bind(root, at, context, f)
            }
        }
    };
}

topology_loan!(SubmitRequests on Conn needs [List![
    Requests<NodeRequest<Conn, Conn>>,
    Requests<NodeRequest<Conn, Path>>,
    Requests<NodeRequest<Conn, LinkPath>>,
]]);
topology_loan!(ListEntries on Conn needs [EachChild<Logged<Conn>, Logged<Entry>, List![]>]);
topology_loan!(ListPaths on Conn needs [EachChild<Logged<Conn>, Logged<Path>, List![]>]);
topology_loan!(ListLinkPaths on Path needs [EachChild<Logged<Path>, Logged<LinkPath>, List![]>]);
topology_loan!(ReleaseEndedLink on LinkPath needs [List![OwnKey<Id>, Requests<NodeRequest<Conn, Conn>>]]);

macro_rules! topology_operations {
    (operations [$($callback:tt)+] ($($state:tt)*) ()) => {
        $($callback)+! {
            $($state)* => [
                build root [BuildConnection] on [Conn] {
                    |start, args| {
                        let own = part_args::<BasePart, PartsOf<Q>>(args).unwrap();
                        let logged = <Logged<Conn> as Build<BasePart, PartsOf<Q>, Conn>>::build::<EmptyPos>(
                            start, own, args, List0,
                        );
                        let confirmation = <HandshakeConfirmation as Build<BasePart, PartsOf<Q>, Conn>>::build::<EmptyPos>(
                            start, own, args, Default::default(),
                        );
                        ConnStorage::from_fields(logged, confirmation, Timers::new())
                    }
                }
                component [LoggedConnectionPlan] [LoggedConnectionLoan] owner [BasePart] state [Logged<Conn>]
                    on [Conn] from [ConnView<'a>] output [list] {
                        lend LoggedConnectionFields { mut logged: Logged<Conn> }
                    }
                component [ConfirmationPlan] [ConfirmationLoan] owner [BasePart] state [HandshakeConfirmation]
                    on [Conn] from [ConnView<'a>] {
                        lend ConfirmationFields { mut confirmation: HandshakeConfirmation }
                    }
                component [TimerPlan] [TimerLoan] owner [TimerPart] state [Timers]
                    on [Conn] from [ConnView<'a>] output [list] {
                        lend TimerFields { mut timers: Timers }
                    }
                build child [BuildEstablished] on [Established] {
                    |_root, _at, start, args, _context| {
                        let own = part_args::<BasePart, PartsOf<Q>>(args).unwrap();
                        let logged = <Logged<Established> as Build<BasePart, PartsOf<Q>, Established>>::build::<EmptyPos>(
                            start, own, args, List0,
                        );
                        Some(EstablishedStorage::from_fields(logged))
                    }
                }
                build child [BuildEntry] on [Entry] {
                    |_root, _at, start, args, _context| {
                        let own = part_args::<BasePart, PartsOf<Q>>(args).unwrap();
                        let logged = <Logged<Entry> as Build<BasePart, PartsOf<Q>, Entry>>::build::<EmptyPos>(
                            start, own, args, List0,
                        );
                        let note = <EntryStartNote as Build<BasePart, PartsOf<Q>, Entry>>::build::<EmptyPos>(
                            start, own, args, List0,
                        );
                        let link = <LinkClone<TestLink> as Build<BasePart, PartsOf<Q>, Entry>>::build::<EmptyPos>(
                            start, own, args, Default::default(),
                        );
                        Some(EntryStorage::from_fields(logged, note, link))
                    }
                }
                build child [BuildPath] on [Path] {
                    |_root, _at, start, args, _context| {
                        let own = part_args::<BasePart, PartsOf<Q>>(args).unwrap();
                        let logged = <Logged<Path> as Build<BasePart, PartsOf<Q>, Path>>::build::<EmptyPos>(
                            start, own, args, List0,
                        );
                        Some(PathStorage::from_fields(logged))
                    }
                }
                build child [BuildLinkPath] on [LinkPath] {
                    |_root, _at, start, args, _context| {
                        let own = part_args::<BasePart, PartsOf<Q>>(args).unwrap();
                        let logged = <Logged<LinkPath> as Build<BasePart, PartsOf<Q>, LinkPath>>::build::<EmptyPos>(
                            start, own, args, List0,
                        );
                        let note = <PathStartNote as Build<BasePart, PartsOf<Q>, LinkPath>>::build::<EmptyPos>(
                            start, own, args, List0,
                        );
                        let role = <LinkPathRole<Duration> as Build<BasePart, PartsOf<Q>, LinkPath>>::build::<EmptyPos>(
                            start, own, args, Default::default(),
                        );
                        Some(LinkPathStorage::from_fields(logged, note, role))
                    }
                }
                component [LoggedEstablishedPlan] [LoggedEstablishedLoan] owner [BasePart] state [Logged<Established>]
                    on [Established] from [EstablishedView<'a>] output [list] {
                        lend LoggedEstablishedFields { mut logged: Logged<Established> }
                    }
                component [LoggedEntryPlan] [LoggedEntryLoan] owner [BasePart] state [Logged<Entry>]
                    on [Entry] from [EntryView<'a>] output [list] {
                        lend LoggedEntryFields { mut logged: Logged<Entry> }
                    }
                component [EntryNotePlan] [EntryNoteLoan] owner [BasePart] state [EntryStartNote]
                    on [Entry] from [EntryView<'a>] output [list] {
                        lend EntryNoteFields { mut start_note: EntryStartNote }
                    }
                component [EntryLinkPlan] [EntryLinkLoan] owner [BasePart] state [LinkClone<TestLink>]
                    on [Entry] from [EntryView<'a>] {
                        lend EntryLinkFields { mut link_clone: LinkClone<TestLink> }
                    }
                component [LoggedPathPlan] [LoggedPathLoan] owner [BasePart] state [Logged<Path>]
                    on [Path] from [PathView<'a>] output [list] {
                        lend LoggedPathFields { mut logged: Logged<Path> }
                    }
                component [LoggedLinkPathPlan] [LoggedLinkPathLoan] owner [BasePart] state [Logged<LinkPath>]
                    on [LinkPath] from [LinkPathView<'a>] output [list] {
                        lend LoggedLinkPathFields { mut logged: Logged<LinkPath> }
                    }
                component [PathNotePlan] [PathNoteLoan] owner [BasePart] state [PathStartNote]
                    on [LinkPath] from [LinkPathView<'a>] output [list] {
                        lend PathNoteFields { mut start_note: PathStartNote }
                    }
                component [LinkRolePlan] [LinkRoleLoan] owner [BasePart] state [LinkPathRole<Duration>]
                    on [LinkPath] from [LinkPathView<'a>] {
                        lend LinkRoleFields { mut role: LinkPathRole<Duration> }
                    }
                component [LoggedRecoveryPlan] [LoggedRecoveryLoan] owner [BasePart] state [Logged<Recovery>]
                    on [Recovery] from [RecoveryView<'a>] output [list] {
                        lend LoggedRecoveryFields { mut logged: Logged<Recovery> }
                    }
                component [RecoveryNotePlan] [RecoveryNoteLoan] owner [BasePart] state [RecoveryStartNote]
                    on [Recovery] from [RecoveryView<'a>] output [list] {
                        lend RecoveryNoteFields { mut start_note: RecoveryStartNote }
                    }
                component [CongestionPlan] [CongestionLoan] owner [BasePart] state [LinkPathCongestionState<Duration>]
                    on [Recovery] from [RecoveryView<'a>] {
                        lend CongestionFields { mut congestion: LinkPathCongestionState<Duration> }
                    }
                component [EcnPlan] [EcnLoan] owner [BasePart] state [LinkPathEcnState<Duration>]
                    on [Recovery] from [RecoveryView<'a>] {
                        lend EcnFields { mut ecn: LinkPathEcnState<Duration> }
                    }
                lifecycle ending [EndLinkPath] [EndLinkPathLoan] on [LinkPath] from_scoped {
                    [ReleaseLinkEntry<Choices, Parts>] with [ReleaseEndedLink]
                }
                build child [BuildRecovery] on [Recovery] {
                    |root, at, start, args, _context| {
                        let path = child_key_step::<Conn, Path, _>(at.route())?;
                        let link = child_key_step::<Path, LinkPath, _>(path.below)?.key;
                        let entries = child_storage_ref::<Conn, Entry, _, _>(&root);
                        let entry = entries.find(link).and_then(|at| entries.get(at))
                            .expect("the parent link path has a link entry");
                        let own = part_args::<BasePart, PartsOf<Q>>(args).unwrap();
                        let logged = <Logged<Recovery> as Build<BasePart, PartsOf<Q>, Recovery>>::build::<EmptyPos>(
                            start, own, args, List0,
                        );
                        let note = RecoveryStartNote::record(start, &entry.data.link_clone.0);
                        let congestion = <LinkPathCongestionState<Duration> as Build<BasePart, PartsOf<Q>, Recovery>>::build::<EmptyPos>(
                            start, own, args, Default::default(),
                        );
                        let ecn = <LinkPathEcnState<Duration> as Build<BasePart, PartsOf<Q>, Recovery>>::build::<EmptyPos>(
                            start, own, args, Default::default(),
                        );
                        Some(RecoveryStorage::from_fields(logged, note, congestion, ecn))
                    }
                }
            ]
        }
    };
}

composition! {
    impl for Q: Conn, DriverParts, Clock, ConnectionPriority;
    root_view ConnView, ConnWakers from ConnStorage {
        [base_share](root), [nitori_driver_timer::__migration_timer_root_view](Q),
    }
    operations TopologyOperations {
        [topology_operations](),
        [nitori_driver_timer::__migration_timer_operations](Q),
    }
    node_views {
        EntryView, EntryWakers for [Entry] from EntryStorage via [[Conn => Entry; ConnView]] {
            [base_share](entry), [base_share](empty),
        }
        PathView, PathWakers for [Path] from PathStorage via [[Conn => Path; ConnView]] {
            [base_share](path), [base_share](empty),
        }
        LinkPathView, LinkPathWakers for [LinkPath] from LinkPathStorage key [Id]
            via [[Conn => Path; ConnView] [Path => LinkPath; PathView]] {
                [base_share](link_path), [base_share](empty),
            }
        EstablishedView, EstablishedWakers for [Established] from EstablishedStorage
            via [[Conn => Established; ConnView]] {
                [base_share](established), [base_share](empty),
            }
        RecoveryView, RecoveryWakers for [Recovery] from RecoveryStorage
            via [[Conn => Path; ConnView] [Path => LinkPath; PathView] [LinkPath => Recovery; LinkPathView]] {
                [base_share](recovery), [base_share](empty),
            }
    }
    component_rows TopologyRows {
        ConnStorage for [Conn] {
            [base_share](root), [nitori_driver_timer::__migration_timer_root_view](Q),
        }
        EntryStorage for [Entry] { [base_share](entry), [base_share](empty) }
        PathStorage for [Path] { [base_share](path), [base_share](empty) }
        LinkPathStorage for [LinkPath] { [base_share](link_path), [base_share](empty) }
        EstablishedStorage for [Established] { [base_share](established), [base_share](empty) }
        RecoveryStorage for [Recovery] { [base_share](recovery), [base_share](empty) }
    }
    kind_tables TopologyPack, TopologyTables {
        connection: Conn [(), ()] handler [ConnectionRootHandler]
            components [LoggedConnectionPlan, ConfirmationPlan, TimerPlan],
        established: Established [(), ()]
            components [LoggedEstablishedPlan] build [BuildEstablished],
        entry: Entry [(), ()]
            components [LoggedEntryPlan, EntryNotePlan, EntryLinkPlan] build [BuildEntry],
        path: Path [(), ()] handler [NoNeeds]
            components [LoggedPathPlan] build [BuildPath],
        link_path: LinkPath [(), EndLinkPath] handler [NoNeeds]
            components [LoggedLinkPathPlan, PathNotePlan, LinkRolePlan] build [BuildLinkPath],
        recovery: Recovery [(), ()]
            components [LoggedRecoveryPlan, RecoveryNotePlan, CongestionPlan, EcnPlan] build [BuildRecovery],
    }
    root_build [BuildConnection]
}

fn driver() -> Driver<Q> {
    log();
    let d = Driver::<Q>::new(Clock, list![()], list![(), ()], ConnectionPriority::Normal);
    assert_eq!(log(), ["build Connection"], "the connection is the root");
    d
}

// ---------------------------------------------------------------- what the tree holds

/// The links of the connection's entries, in order.
fn entries(d: &mut Driver<Q>) -> Vec<Id> {
    let mut out = d
        .run_scoped::<Conn, ListEntries, _>(&KeyAddress::here(), |entries| {
            entries.keys().cloned().collect::<Vec<_>>()
        })
        .unwrap()
        .unwrap();
    out.sort();
    out
}

/// Whether the connection has its established layer.
fn has_established(d: &mut Driver<Q>) -> bool {
    let at = KeyAddress::<Conn, Conn>::child::<Established, _>(());
    d.operate(&at, |EstablishedView { .. }| ())
        .unwrap()
        .is_some()
}

/// The numbers of the connection's logical paths, in order.
fn paths(d: &mut Driver<Q>) -> Vec<u32> {
    let mut out = d
        .run_scoped::<Conn, ListPaths, _>(&KeyAddress::here(), |paths| {
            paths
                .keys()
                .map(|list_pat![number]| *number)
                .collect::<Vec<_>>()
        })
        .unwrap()
        .unwrap();
    out.sort();
    out
}

/// The link paths of the logical path `k` as `(link, has a recovery
/// layer)`, in order of the links.
fn link_paths(d: &mut Driver<Q>, k: u32) -> Vec<(Id, bool)> {
    let at = KeyAddress::<Conn, Conn>::child::<Path, _>(key(k));
    let links = d
        .run_scoped::<Path, ListLinkPaths, _>(&at, |links| {
            links.keys().cloned().collect::<Vec<_>>()
        })
        .unwrap()
        .unwrap_or_default();
    let mut out = links
        .into_iter()
        .map(|id| {
            let at = KeyAddress::<Conn, Conn>::below::<Path, _, _>(
                key(k),
                KeyAddress::<Path, Path>::below::<LinkPath, _, _>(
                    id.clone(),
                    KeyAddress::child::<Recovery, _>(()),
                ),
            );
            let recovery = d.operate(&at, |RecoveryView { .. }| ()).unwrap().is_some();
            (id, recovery)
        })
        .collect::<Vec<_>>();
    out.sort();
    out
}

/// What the link paths of `k` hold, with the links in the order `order`.
fn recoveries(d: &mut Driver<Q>, k: u32, order: &[&Id]) -> Vec<bool> {
    let held = link_paths(d, k);
    order
        .iter()
        .map(|id| held.iter().find(|(l, _)| l == *id).expect("a link path").1)
        .collect()
}

// ---------------------------------------------------------------- the tests

#[test]
fn a_logical_path_is_added_and_ended_by_key() {
    let mut d = driver();
    ask(&mut d, [add_path(2), add_path(1)]);
    assert_eq!(
        log(),
        ["build LogicalPath", "build LogicalPath"],
        "each key adds one logical path"
    );
    assert_eq!(
        d.run_scoped::<Conn, ListPaths, _>(&KeyAddress::here(), |paths| {
            paths
                .keys()
                .map(|list_pat![number]| *number)
                .collect::<Vec<_>>()
        }),
        Ok(Some(vec![2, 1])),
        "logical paths are visited in storage order"
    );
    assert_eq!(paths(&mut d), [1, 2]);
    ask(&mut d, [to_conn(ConnectionRequest::EndLogicalPath(key(1)))]);
    assert_eq!(
        log(),
        ["end LogicalPath ()"],
        "ending a logical path ends it, with no reason of its own"
    );
    assert_eq!(paths(&mut d), [2], "only the one under the key ended");
}

#[test]
fn an_entry_is_built_with_the_first_link_path_over_its_link_and_takes_the_clone() {
    let mut d = driver();
    let a = link_id();
    let (first, guard) = start(&a, 1);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    assert_eq!(
        log(),
        [
            "build LogicalPath",
            // the entry first, from the link path's start: the clone of
            // the first start, tagged 1
            "build LinkEntry",
            "entry link 1",
            "build LinkPath",
            "link path starts Active false",
        ],
        "the entry is built before the link path, from the clone the start carries"
    );
    assert_eq!(
        entries(&mut d),
        std::slice::from_ref(&a),
        "one entry, kept under its link"
    );
    assert_eq!(
        link_paths(&mut d, 1),
        [(a.clone(), false)],
        "the link path is under its logical path, with no recovery layer"
    );
    assert_eq!(
        Rc::strong_count(&guard),
        2,
        "the entry holds the clone out of the start, besides the test's"
    );
}

#[test]
fn a_second_link_path_over_the_same_link_builds_no_entry_and_drops_its_clone() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    let (second, second_guard) = start(&a, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_path(2),
            add_link_path(1, &a, first),
            add_link_path(2, &a, second),
        ],
    );
    assert_eq!(
        log(),
        [
            "build LogicalPath",
            "build LogicalPath",
            "build LinkEntry",
            "entry link 1",
            "build LinkPath",
            "link path starts Active false",
            // the second link path finds the entry: no entry, no clone 2
            "build LinkPath",
            "link path starts Active false",
        ],
        "the entry is built once, with the first link path's clone"
    );
    assert_eq!(
        entries(&mut d),
        std::slice::from_ref(&a),
        "one entry for the two link paths"
    );
    assert_eq!(link_paths(&mut d, 1), [(a.clone(), false)]);
    assert_eq!(link_paths(&mut d, 2), [(a.clone(), false)]);
    assert_eq!(
        Rc::strong_count(&second_guard),
        1,
        "the second start's clone went away with the start: only the test's handle is left"
    );
}

#[test]
fn a_link_path_over_a_new_link_of_the_same_logical_path_builds_another_entry() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (first, _) = start(&a, 1);
    let (second, _) = start(&b, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, first),
            add_link_path(1, &b, second),
        ],
    );
    assert_eq!(
        log(),
        [
            "build LogicalPath",
            "build LinkEntry",
            "entry link 1",
            "build LinkPath",
            "link path starts Active false",
            "build LinkEntry",
            "entry link 2",
            "build LinkPath",
            "link path starts Active false",
        ],
        "each link has an entry of its own, with the clone of its own first link path"
    );
    let mut both = vec![a, b];
    both.sort();
    assert_eq!(entries(&mut d), both);
}

#[test]
fn the_entry_is_released_after_the_last_link_path_over_it() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    let (second, _) = start(&a, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_path(2),
            add_link_path(1, &a, first),
            add_link_path(2, &a, second),
        ],
    );
    log();
    ask(&mut d, [end_link_path(1, &a)]);
    assert_eq!(
        log(),
        ["end LinkPath ()"],
        "a link path that is not the last over its link ends alone"
    );
    assert_eq!(
        entries(&mut d),
        std::slice::from_ref(&a),
        "the entry stays while a link path uses it"
    );
    assert!(link_paths(&mut d, 1).is_empty());
    ask(&mut d, [end_link_path(2, &a)]);
    assert_eq!(
        log(),
        ["end LinkPath ()", "end LinkEntry ()"],
        "the last link path ends first, then its entry is released"
    );
    assert!(
        entries(&mut d).is_empty(),
        "no entry once no link path has the link"
    );
    assert_eq!(
        paths(&mut d),
        [1, 2],
        "ending link paths does not end their logical paths"
    );
}

#[test]
fn a_queued_release_keeps_the_entry_if_a_link_path_is_added_again() {
    let mut d = driver();
    let a = link_id();
    let (first, guard) = start(&a, 1);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    log();

    let (replacement, _) = start(&a, 2);
    ask(
        &mut d,
        [end_link_path(1, &a), add_link_path(1, &a, replacement)],
    );

    assert_eq!(entries(&mut d), std::slice::from_ref(&a));
    assert_eq!(link_paths(&mut d, 1), [(a, false)]);
    assert_eq!(Rc::strong_count(&guard), 2, "the original entry stays");
    assert_eq!(
        log(),
        [
            "end LinkPath ()",
            "build LinkPath",
            "link path starts Active false"
        ],
    );
}

#[test]
fn ending_a_logical_path_ends_its_link_paths_and_a_last_entry_after_them() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, _) = start(&b, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, on_a),
            add_link_path(1, &b, on_b),
            add_recovery(1, &a),
        ],
    );
    log();
    ask(&mut d, [to_conn(ConnectionRequest::EndLogicalPath(key(1)))]);
    let ended = log();
    assert_eq!(ended.len(), 6, "the log is {ended:?}");
    // The driver orders the link paths. Each ends before its parent and
    // before the entry it uses.
    let position = |what: &str| {
        ended
            .iter()
            .position(|e| e == what)
            .unwrap_or_else(|| panic!("{what} is in {ended:?}"))
    };
    assert_eq!(ended[0], "end Recovery above", "the bottom goes first");
    assert!(position("end LinkPath above") < position("end LogicalPath ()"));
    assert_eq!(
        ended.iter().filter(|e| *e == "end LinkPath above").count(),
        2,
        "both link paths end because the logical path above them did"
    );
    assert_eq!(
        ended[3..],
        ["end LogicalPath ()", "end LinkEntry ()", "end LinkEntry ()"][..],
        "the logical path ends after its link paths, each entry is released after its last link path"
    );
    assert!(entries(&mut d).is_empty());
    assert!(paths(&mut d).is_empty());
}

#[test]
fn the_established_layer_is_added_and_ended_as_closed() {
    let mut d = driver();
    ask(&mut d, [to_conn(ConnectionRequest::AddEstablished)]);
    assert_eq!(log(), ["build Established"]);
    assert!(has_established(&mut d));
    ask(&mut d, [to_conn(ConnectionRequest::EndEstablished)]);
    assert_eq!(
        log(),
        ["end Established ConnectionClosed"],
        "the layer ends with the reason that the connection closed"
    );
    assert!(!has_established(&mut d));
    ask(&mut d, [to_conn(ConnectionRequest::EndEstablished)]);
    assert!(
        log().is_empty(),
        "ending a layer that is not there ends nothing"
    );
}

#[test]
#[should_panic(expected = "established layer already exists")]
fn adding_an_established_layer_twice_panics() {
    let mut d = driver();
    ask(&mut d, [to_conn(ConnectionRequest::AddEstablished)]);
    assert_eq!(log(), ["build Established"]);
    assert!(has_established(&mut d));
    ask(&mut d, [to_conn(ConnectionRequest::AddEstablished)]);
}

#[test]
fn the_established_layer_is_rebuilt_ending_the_old_as_rejected() {
    let mut d = driver();
    ask(&mut d, [to_conn(ConnectionRequest::AddEstablished)]);
    log();
    ask(&mut d, [to_conn(ConnectionRequest::RebuildEstablished)]);
    assert_eq!(
        log(),
        ["end Established ZeroRttRejected", "build Established"],
        "the old layer ends as rejected, then the new one is built in its place"
    );
    assert!(has_established(&mut d));
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::EndEstablished),
            to_conn(ConnectionRequest::RebuildEstablished),
        ],
    );
    assert_eq!(
        log(),
        ["end Established ConnectionClosed"],
        "without a layer, rebuilding builds none"
    );
    assert!(!has_established(&mut d));
}

#[test]
fn a_link_path_adds_and_ends_its_recovery_layer() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    log();
    ask(
        &mut d,
        [to_link(
            1,
            &a,
            LinkPathRequest::AddRecovery(RecoveryStart {
                initial_rtt: Some(Duration::from_millis(30)),
            }),
        )],
    );
    assert_eq!(
        log(),
        ["build Recovery", "recovery starts Some(30ms) on link 1"],
        "the recovery layer is built from the start the request carries"
    );
    assert_eq!(recoveries(&mut d, 1, &[&a]), [true]);
    ask(&mut d, [end_recovery(1, &a)]);
    assert_eq!(
        log(),
        ["end Recovery ()"],
        "the recovery layer ends with no reason of its own"
    );
    assert_eq!(recoveries(&mut d, 1, &[&a]), [false]);
    assert_eq!(
        link_paths(&mut d, 1).len(),
        1,
        "the link path stays after its recovery layer ends"
    );
}

#[test]
#[should_panic(expected = "recovery layer already exists on the link path")]
fn adding_recovery_to_a_link_path_with_recovery_panics() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    ask(&mut d, [add_recovery(1, &a), add_recovery(1, &a)]);
}

#[test]
fn ending_recovery_twice_ends_only_one_layer() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, first),
            add_recovery(1, &a),
        ],
    );
    log();
    ask(&mut d, [end_recovery(1, &a), end_recovery(1, &a)]);
    assert_eq!(log(), ["end Recovery ()"]);
}

#[test]
fn a_recovery_layer_moves_between_the_link_paths_of_one_logical_path() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, _) = start(&b, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, on_a),
            add_link_path(1, &b, on_b),
            add_recovery(1, &a),
        ],
    );
    assert_eq!(
        log().last().map(String::as_str),
        Some("recovery starts None on link 1")
    );
    assert_eq!(recoveries(&mut d, 1, &[&a, &b]), [true, false]);
    ask(&mut d, [move_recovery(1, &a, &b)]);
    assert_eq!(
        log(),
        Vec::<String>::new(),
        "the layer moves by value: it is neither ended nor built again"
    );
    assert_eq!(
        recoveries(&mut d, 1, &[&a, &b]),
        [false, true],
        "the layer is under the link path it went to"
    );
}

#[test]
#[should_panic(expected = "recovery move source has no recovery layer")]
fn moving_recovery_again_from_the_same_link_path_panics() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, _) = start(&b, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, on_a),
            add_link_path(1, &b, on_b),
            add_recovery(1, &a),
        ],
    );
    ask(&mut d, [move_recovery(1, &a, &b), move_recovery(1, &a, &b)]);
}

#[test]
#[should_panic(expected = "recovery move destination link path does not exist")]
fn moving_recovery_to_a_link_path_of_another_logical_path_panics() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, _) = start(&b, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_path(2),
            add_link_path(1, &a, on_a),
            add_link_path(2, &b, on_b),
            add_recovery(1, &a),
        ],
    );
    ask(&mut d, [move_recovery(1, &a, &b)]);
}

#[test]
#[should_panic(expected = "recovery move destination already has a recovery layer")]
fn moving_recovery_to_a_path_with_its_own_recovery_panics() {
    let mut d = driver();
    let (a, b) = (link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, _) = start(&b, 2);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, on_a),
            add_link_path(1, &b, on_b),
            add_recovery(1, &a),
            add_recovery(1, &b),
        ],
    );
    log();
    assert_eq!(recoveries(&mut d, 1, &[&a, &b]), [true, true]);
    ask(&mut d, [move_recovery(1, &a, &b)]);
}

#[test]
#[should_panic(expected = "logical path key is already occupied")]
fn adding_a_logical_path_with_an_occupied_key_panics() {
    let mut d = driver();
    ask(&mut d, [add_path(1), add_path(1)]);
}

#[test]
#[should_panic(expected = "cannot add a link path without its logical path")]
fn adding_a_link_path_without_its_logical_path_panics() {
    let mut d = driver();
    let a = link_id();
    let (no_path, guard) = start(&a, 1);
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ask(&mut d, [add_link_path(9, &a, no_path)]);
    }))
    .expect_err("adding the link path without a logical path must panic");
    assert_eq!(Rc::strong_count(&guard), 1, "the refused start is dropped");
    std::panic::resume_unwind(failure);
}

#[test]
#[should_panic(expected = "link path key is already occupied")]
fn adding_a_link_path_with_an_occupied_key_panics() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 2);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    assert_eq!(paths(&mut d), [1]);
    assert_eq!(entries(&mut d), std::slice::from_ref(&a));
    assert_eq!(link_paths(&mut d, 1), [(a.clone(), false)]);

    let (again, guard) = start(&a, 3);
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ask(&mut d, [add_link_path(1, &a, again)]);
    }))
    .expect_err("adding the duplicate link path must panic");
    assert_eq!(Rc::strong_count(&guard), 1, "the refused start is dropped");
    std::panic::resume_unwind(failure);
}

#[test]
#[should_panic(expected = "recovery add request targets a nonexistent link path")]
fn adding_recovery_before_its_link_path_exists_panics() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 2);
    ask(
        &mut d,
        [
            add_recovery(1, &a),
            add_path(1),
            add_link_path(1, &a, first),
        ],
    );
}

#[test]
fn ending_missing_paths_preserves_the_live_paths_and_entries() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 2);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    assert_eq!(
        log(),
        [
            "build LogicalPath",
            "build LinkEntry",
            "entry link 2",
            "build LinkPath",
            "link path starts Active false",
        ],
    );
    ask(
        &mut d,
        [
            end_link_path(1, &link_id()),
            to_conn(ConnectionRequest::EndLogicalPath(key(7))),
        ],
    );
    assert!(log().is_empty());
    assert_eq!(paths(&mut d), [1]);
    assert_eq!(entries(&mut d), std::slice::from_ref(&a));
    assert_eq!(link_paths(&mut d, 1), [(a, false)]);
}

#[test]
fn ending_the_connection_ends_every_node_from_the_bottom_up_and_the_driver() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::AddEstablished),
            add_path(1),
            add_link_path(1, &a, first),
            add_recovery(1, &a),
        ],
    );
    log();
    ask(&mut d, [to_conn(ConnectionRequest::EndConnection)]);
    assert_eq!(
        Pin::new(&mut d).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(()),
        "the driver is done"
    );
    let ended = d.operate(&KeyAddress::here(), |ConnView { .. }| ());
    assert_eq!(ended, Err(OperateError::Ended));
    assert_eq!(
        log(),
        [
            "end Established above",
            "end Recovery above",
            "end LinkPath above",
            "end LogicalPath above",
            "end LinkEntry above",
            "end Connection ()",
        ],
        "every node ends from the bottom up, the connection last"
    );
}

#[test]
#[should_panic(expected = "cannot add an established layer after the connection ended")]
fn adding_an_established_layer_after_ending_the_connection_panics() {
    let mut d = driver();
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::EndConnection),
            to_conn(ConnectionRequest::AddEstablished),
        ],
    );
}
