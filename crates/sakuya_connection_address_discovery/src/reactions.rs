//! What the extension does when something happens in the connection's tree.

use core::marker::PhantomData;

use nitori_driver::{
    need::{At, Defer, Members, Mut, Pos, Ref, Under, View},
    nitori_hetero::{List, list_pat},
    react::{Deferred, NodeEnding, NodeStarted, Reaction, ReactionPoint},
};
use sakuya_connection::{
    clock::{ConnectionChoices, LinkIdOf},
    kind::{self, PathEntryKey},
    part::FirstParameterPosition,
    role::{ActiveLinkPath, ActiveLinkPathChanged},
    share::LogicalPathKeys,
    shared::loans::LoanQueues,
    start::PartStarts,
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        component_events::{
            CloseReasonWritten, PathChallengePendingChanged, PeerTransportParametersKnown,
        },
        connection_ids::PeerOf,
        link::LinkClone,
        parameters::PeerTransportParameters,
        path_validation::PathValidationOf,
        send::PendingProbePings,
    },
};
use sakuya_wire::parts::Lookup;
use sakuya_wire_address_discovery::AddressDiscovery;
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    Part, PeerSocketAddress, driver_state::AddressDiscoveryStateOf, link_paths::ReportsDue,
};

/// A report became due, for the planners to send.
#[derive(nitori_driver::id::Numbered)]
pub struct ReportsPending;

impl ReactionPoint for ReportsPending {
    type Payload<'a> = ();
    type Timing = Deferred;
}

/// Connect both stores to the root's retirement queues before the first
/// link path starts. Root constructors cannot borrow sibling components.
pub struct AttachReleaseQueues<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::Connection<T, P>>> for AttachReleaseQueues<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![Mut<AddressDiscoveryStateOf<T, P>>, Ref<LoanQueues<T, P>>];

    fn run<I: Pos>(list_pat![state, loans]: View<'_, Self::Needs, I>, (): ()) {
        state.link_paths.keys = loans.paths.clone();
        state.link_paths.ids = loans.ids.clone();
        state.link_paths.identifiers = loans.identifiers.clone();
        state.observations.ids = loans.ids.clone();
    }
}

/// Start to report once the peer's parameters say it wants observations.
pub struct LearnPeerParticipation<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<PeerTransportParametersKnown> for LearnPeerParticipation<T, P>
where
    T: Choices,
    P: LogicalPathKeys
        + FirstParameterPosition<Part>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    TransportParameterSlots<P>:
        Lookup<Option<AddressDiscovery>, <P as FirstParameterPosition<Part>>::Index> + 'static,
{
    type Needs = List![
        Mut<AddressDiscoveryStateOf<T, P>>,
        Under<DatagramAcceptance, Ref<PeerTransportParameters<TransportParameterSlots<P>>>>,
        Defer<ReportsPending>,
    ];

    fn run<I: Pos>(list_pat![state, open, pending]: View<'_, Self::Needs, I>, (): ()) {
        // Those a ticket remembers do not count yet: a report is not sent
        // before the handshake gives the peer's own.
        let wants_reports = open.iter().next().is_some_and(|(_, peer)| {
            peer.known().is_some_and(|slots| {
                Lookup::<Option<AddressDiscovery>, <P as FirstParameterPosition<Part>>::Index>::get(
                    slots,
                )
                .is_some_and(AddressDiscovery::receives)
            })
        });
        if wants_reports
            && state.provides()
            && state.link_paths.start_reporting() == ReportsDue::Due
        {
            pending.defer();
        }
    }
}

/// Report the peer's address on a new link path.
pub struct NoteLinkPath<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LinkPath<T, P>>> for NoteLinkPath<T, P>
where
    T: Choices,
    PeerOf<T>: PeerSocketAddress,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![
        At<LinkClone<<T as ConnectionChoices>::Link>, Ref<LinkClone<<T as ConnectionChoices>::Link>>>,
        Ref<PathEntryKey<P>>,
        Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
        Mut<AddressDiscoveryStateOf<T, P>>,
        At<DatagramAcceptance, Defer<ReportsPending>>,
    ];

    fn run<I: Pos>(list_pat![link, path, sides, state, pending]: View<'_, Self::Needs, I>, (): ()) {
        let is_active = sides.iter().any(|(_, active)| active.is_active(link.id()));
        let address = link.id().peer.socket_address();
        let due = state.link_paths.started(
            &path.0,
            link.id(),
            P::link_path_identifier(&path.0, link.id()),
            address,
            is_active,
        );
        if due == ReportsDue::Due {
            pending.defer();
        }
    }
}

/// Follow which link path a logical path sends on.
pub struct FollowActiveLinkPath<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<ActiveLinkPathChanged> for FollowActiveLinkPath<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
        Mut<AddressDiscoveryStateOf<T, P>>,
        At<DatagramAcceptance, Defer<ReportsPending>>,
    ];

    fn run<I: Pos>(list_pat![path, sides, state, pending]: View<'_, Self::Needs, I>, (): ()) {
        let active = sides.iter().next().and_then(|(_, active)| active.link());
        if state.link_paths.activated(&path.0, active) == ReportsDue::Due {
            pending.defer();
        }
    }
}

/// Send a candidate's report again with each PATH_CHALLENGE sent again: a
/// candidate has no loss detection.
pub struct RepeatWithChallenge<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<PathChallengePendingChanged> for RepeatWithChallenge<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![
        At<LinkClone<<T as ConnectionChoices>::Link>, Ref<LinkClone<<T as ConnectionChoices>::Link>>>,
        Ref<PathEntryKey<P>>,
        Under<PendingProbePings, Ref<PathValidationOf<T>>>,
        Mut<AddressDiscoveryStateOf<T, P>>,
    ];

    fn run<I: Pos>(list_pat![link, path, validation, state]: View<'_, Self::Needs, I>, (): ()) {
        // The challenge wakes the planner of the link path itself.
        if validation.iter().any(|(_, validation)| validation.is_due()) {
            state.link_paths.challenge_due(&path.0, link.id());
        }
    }
}

/// Forget a link path that ended.
pub struct ForgetLinkPath<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::LinkPath<T, P>>> for ForgetLinkPath<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![
        At<
            LinkClone<<T as ConnectionChoices>::Link>,
            Ref<LinkClone<<T as ConnectionChoices>::Link>>,
        >,
        Ref<PathEntryKey<P>>,
        Mut<AddressDiscoveryStateOf<T, P>>,
    ];

    fn run<I: Pos>(list_pat![link, path, state]: View<'_, Self::Needs, I>, (): ()) {
        state.link_paths.ended(&path.0, link.id());
    }
}

/// Forget what the peer reported on a link that ended.
pub struct ForgetLink<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::LinkEntry<T, P>>> for ForgetLink<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Ref<LinkClone<<T as ConnectionChoices>::Link>>,
        Mut<AddressDiscoveryStateOf<T, P>>,
    ];

    fn run<I: Pos>(list_pat![link, state]: View<'_, Self::Needs, I>, (): ()) {
        state.observations.link_ended(link.id());
    }
}

/// Let the waits for a change find the reason the connection closed for.
pub struct WakeWatchesOnClose<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<CloseReasonWritten> for WakeWatchesOnClose<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    type Needs = Mut<AddressDiscoveryStateOf<T, P>>;

    fn run<I: Pos>(state: View<'_, Self::Needs, I>, (): ()) {
        state.observations.wake_waiting();
    }
}
