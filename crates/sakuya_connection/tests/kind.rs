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

use frunk_core::{HList, hlist, hlist::HNil, hlist_pat};
use nitori_clock::MonotonicClock;
use nitori_driver::{
    component::{ArgsOf, Component, ComponentView, EndCause, PartList},
    composition,
    driver::{Driver, OperateError},
    id::Numbered,
    need::{At, Members, OwnKey, Pos, Ref, Requests, Under, View},
    react::{NodeEnding, ReactsTo},
    request::NodeRequest,
    structure::{KeyAddress, NodeKind, Share},
};
use sakuya_connection::{
    clock::{ConnectionChoices, LinkIdOf},
    kind::{
        self, ConnectionPriority, ConnectionRequest, LinkPathRequest, LinkPathStart,
        LogicalPathRequest, RecoveryStart, ReleaseLinkEntry,
    },
    part::{ConnectionPart, DriverPart, DriverPartsOf},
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
type Parts = HList![Base];
type DriverParts = DriverPartsOf<Choices, Parts, Q>;
type BasePart = DriverPart<Base, Choices, Parts>;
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
    hlist![n]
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
        link: Some(link),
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
    type Boxes = HList![
        Requests<NodeRequest<Conn, Conn>>,
        Requests<NodeRequest<Conn, Path>>,
        Requests<NodeRequest<Conn, LinkPath>>,
    ];
    let out = d.operate::<Conn, Boxes, _, _, _>(
        &KeyAddress::here(),
        |hlist_pat![connection, paths, links]| {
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
impl<L: PartList<L>, K: Name + NodeKind<EndReason: Debug>>
    nitori_driver::component::Build<BasePart, L, K> for Logged<K>
{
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
    fn end<P: Pos>(_: ComponentView<'_, Self, Self::Needs, P>, cause: EndCause<'_, K::EndReason>) {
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
impl<L: PartList<L>> nitori_driver::component::Build<BasePart, L, Entry> for EntryStartNote {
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

impl<L: PartList<L>> Component<BasePart, L, Entry> for EntryStartNote {}

/// On a link path: notes the role and the flag of its start.
#[derive(Numbered)]
pub struct PathStartNote;
impl<L: PartList<L>> nitori_driver::component::Build<BasePart, L, LinkPath> for PathStartNote {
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

impl<L: PartList<L>> Component<BasePart, L, LinkPath> for PathStartNote {}

/// On a recovery layer: notes its starting RTT and the link from its entry.
#[derive(Numbered)]
pub struct RecoveryStartNote;
impl<L: PartList<L>> nitori_driver::component::Build<BasePart, L, Recovery> for RecoveryStartNote {
    type BuildNeeds = HList![
        At<LinkPathRole<Duration>, HList![OwnKey<Id>]>,
        At<
            HandshakeConfirmation,
            HList![Under<HandshakeConfirmation, HList![OwnKey<Id>, Ref<LinkClone<TestLink>>]>],
        >,
    ];
    fn build<P: Pos>(
        start: &mut RecoveryStart,
        _: &(),
        _: &ArgsOf<L>,
        hlist_pat![hlist_pat![wanted], hlist_pat![entries]]: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        let (_, hlist_pat![_, link]) = entries
            .iter()
            .find(|(_, hlist_pat![key, _])| key == &wanted)
            .expect("the parent link path has a link entry");
        put(format!(
            "recovery starts {:?} on link {}",
            start.initial_rtt, link.0.tag
        ));
        Self
    }
}

impl<L: PartList<L>> Component<BasePart, L, Recovery> for RecoveryStartNote {}

// ---------------------------------------------------------------- the part

#[derive(Numbered)]
pub struct Base;
impl PartStart<Choices, Parts> for Base {}
impl<L> ConnectionPart<Choices, Parts, L> for Base {
    type Args = ();
    type Shares = HList![
        Share<
            Conn,
            HList![Logged<Conn>, HandshakeConfirmation],
            HNil,
            HList![ReactsTo<NodeEnding<LinkPath>, ReleaseLinkEntry<Choices, Parts>>],
        >,
        Share<Entry, HList![Logged<Entry>, EntryStartNote, LinkClone<TestLink>]>,
        Share<Path, HList![Logged<Path>]>,
        Share<LinkPath, HList![Logged<LinkPath>, PathStartNote, LinkPathRole<Duration>]>,
        Share<Established, HList![Logged<Established>]>,
        Share<
            Recovery,
            HList![Logged<Recovery>, RecoveryStartNote, LinkPathCongestionState<Duration>, LinkPathEcnState<Duration>],
        >,
    ];
}
/// The key of a logical path is one number.
impl LogicalPathKeyShare for Base {
    type Fields = HList![u32];
}

pub struct Q;
composition!(impl for Q: Conn, DriverParts, Clock, ConnectionPriority);

fn driver() -> Driver<Q> {
    log();
    let d = Driver::<Q>::new(
        Clock,
        hlist![()],
        hlist![(), ()],
        ConnectionPriority::Normal,
    );
    assert_eq!(log(), ["build Connection"], "the connection is the root");
    d
}

// ---------------------------------------------------------------- what the tree holds

/// The links of the connection's entries, in order.
fn entries(d: &mut Driver<Q>) -> Vec<Id> {
    type Entries = HList![Under<Logged<Conn>, At<Logged<Entry>, OwnKey<Id>>>];
    let mut out = d
        .operate::<Conn, Entries, _, _, _>(&KeyAddress::here(), |hlist_pat![entries]| {
            entries.iter().map(|(_, id)| id.clone()).collect::<Vec<_>>()
        })
        .unwrap()
        .unwrap();
    out.sort();
    out
}

/// Whether the connection has its established layer.
fn has_established(d: &mut Driver<Q>) -> bool {
    let at = KeyAddress::<Conn, Conn>::child::<Established, _>(());
    d.operate::<Established, HNil, _, _, _>(&at, |_| ())
        .unwrap()
        .is_some()
}

/// The numbers of the connection's logical paths, in order.
fn paths(d: &mut Driver<Q>) -> Vec<u32> {
    type Paths = HList![Under<Logged<Conn>, At<Logged<Path>, OwnKey<Key>>>];
    let mut out = d
        .operate::<Conn, Paths, _, _, _>(&KeyAddress::here(), |hlist_pat![paths]| {
            paths.iter().map(|(_, key)| key.head).collect::<Vec<_>>()
        })
        .unwrap()
        .unwrap();
    out.sort();
    out
}

/// The link paths of the logical path `k` as `(link, has a recovery
/// layer)`, in order of the links.
fn link_paths(d: &mut Driver<Q>, k: u32) -> Vec<(Id, bool)> {
    type Links = HList![Under<Logged<Path>, At<Logged<LinkPath>, OwnKey<Id>>>];
    let at = KeyAddress::<Conn, Conn>::child::<Path, _>(key(k));
    let links = d
        .operate::<Path, Links, _, _, _>(&at, |hlist_pat![links]| {
            links.iter().map(|(_, id)| id.clone()).collect::<Vec<_>>()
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
            let recovery = d
                .operate::<Recovery, HNil, _, _, _>(&at, |_| ())
                .unwrap()
                .is_some();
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
    ask(&mut d, [add_path(1), add_path(2)]);
    assert_eq!(
        log(),
        ["build LogicalPath", "build LogicalPath"],
        "each key adds one logical path"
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

    let (mut replacement, _) = start(&a, 2);
    replacement.link = None;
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
fn an_established_layer_is_not_added_twice() {
    let mut d = driver();
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::AddEstablished),
            to_conn(ConnectionRequest::AddEstablished),
        ],
    );
    assert_eq!(
        log(),
        ["build Established"],
        "the connection has at most one established layer: the second add is dropped"
    );
    assert!(has_established(&mut d));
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
fn a_link_path_has_at_most_one_recovery_layer() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, first),
            add_recovery(1, &a),
            add_recovery(1, &a),
        ],
    );
    assert_eq!(
        log().iter().filter(|e| *e == "build Recovery").count(),
        1,
        "the second add is dropped"
    );
    ask(&mut d, [end_recovery(1, &a), end_recovery(1, &a)]);
    assert_eq!(
        log(),
        ["end Recovery ()"],
        "ending a layer that is not there ends nothing"
    );
}

#[test]
fn a_recovery_layer_moves_between_the_link_paths_of_one_logical_path() {
    let mut d = driver();
    let (a, b, c) = (link_id(), link_id(), link_id());
    let (on_a, _) = start(&a, 1);
    let (on_b, _) = start(&b, 2);
    let (on_c, _) = start(&c, 3);
    ask(
        &mut d,
        [
            add_path(1),
            add_path(2),
            add_link_path(1, &a, on_a),
            add_link_path(1, &b, on_b),
            add_link_path(2, &c, on_c),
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
    // two that do not fit leave everything where it is
    ask(
        &mut d,
        [
            // the source has none now
            move_recovery(1, &a, &b),
            // the target is of another logical path
            move_recovery(1, &b, &c),
        ],
    );
    assert!(log().is_empty(), "a move that does not fit changes no node");
    assert_eq!(recoveries(&mut d, 1, &[&a, &b]), [false, true]);
    assert_eq!(
        recoveries(&mut d, 2, &[&c]),
        [false],
        "a link path of another logical path gets nothing"
    );
    // a target that has one already
    ask(&mut d, [add_recovery(1, &a)]);
    log();
    ask(&mut d, [move_recovery(1, &a, &b)]);
    assert!(log().is_empty());
    assert_eq!(
        recoveries(&mut d, 1, &[&a, &b]),
        [true, true],
        "a target that has a recovery layer already keeps it, and the source keeps its own"
    );
}

#[test]
fn requests_that_do_not_fit_the_structure_are_dropped() {
    let mut d = driver();
    let a = link_id();
    let (no_path, no_path_guard) = start(&a, 1);
    let (first, _) = start(&a, 2);
    let (again, again_guard) = start(&a, 3);
    ask(
        &mut d,
        [
            // a link path under a logical path that is not there
            add_link_path(9, &a, no_path),
            // a recovery layer on a link path that is not there
            add_recovery(1, &a),
            add_path(1),
            // a logical path whose key is kept
            add_path(1),
            add_link_path(1, &a, first),
            // a link path over a link that has one under this logical path
            add_link_path(1, &a, again),
            // ending what is not there
            end_link_path(1, &link_id()),
            to_conn(ConnectionRequest::EndLogicalPath(key(7))),
        ],
    );
    assert_eq!(
        log(),
        [
            "build LogicalPath",
            "build LinkEntry",
            "entry link 2",
            "build LinkPath",
            "link path starts Active false",
        ],
        "only the first of each fitting request builds a node"
    );
    assert_eq!(paths(&mut d), [1]);
    assert_eq!(entries(&mut d), std::slice::from_ref(&a));
    assert_eq!(link_paths(&mut d, 1), [(a, false)]);
    assert_eq!(
        Rc::strong_count(&no_path_guard),
        1,
        "the start of a refused request is dropped with it"
    );
    assert_eq!(Rc::strong_count(&again_guard), 1);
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
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::EndConnection),
            to_conn(ConnectionRequest::AddEstablished),
        ],
    );
    assert_eq!(
        Pin::new(&mut d).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(()),
        "the driver is done"
    );
    let ended = d.operate::<Conn, HNil, _, _, _>(&KeyAddress::here(), |_| ());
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
        "every node ends from the bottom up, the connection last, and the request after it is not handled"
    );
}
