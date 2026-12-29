//! Settle control frames at their connection table, and the PATH_ACK and
//! PATH_*_CONNECTION_ID frames at the path they name, independently of the
//! carrier, which may be that path itself.

use core::marker::PhantomData;
use nitori_driver::{
    capability::{Capability, Contribute, DispatchRun},
    need::{At, Defer, Deferring, Members, Mut, Pos, Requests, Under, View},
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::InstantOf,
    connection_id::local::NewConnectionIdSummary,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    kind::{self, ConnectionRequest},
    part::PartPosition,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, close_request::DatagramAcceptance,
        driver_declarations::AdditionalRetainedFeedback, feedback::AckSummary,
        send::RetireConnectionIdSummary,
    },
};
use sakuya_wire::parts::{Alternative, Sum4};
use sakuya_wire_multipath::path_id::PathId;

use crate::{
    MultipathChoices, Part,
    abandonment::{AbandonMembers, LocalAbandonRecord},
    application::states::PathHandleStates,
    frames::{PathSummary, control::PathControlSummary},
    preparation::PathTableOf,
    sending::PathControlPending,
};

pub(crate) mod targets;

use targets::TargetSummary;
pub(crate) use targets::member_key;
pub use targets::{SettleTargetFeedback, TargetFeedbackOf, TargetFeedbackPending};

type Summaries<I> = Sum4<
    PathControlSummary,
    PathSummary<AckSummary<I>>,
    PathSummary<NewConnectionIdSummary>,
    PathSummary<RetireConnectionIdSummary>,
>;

/// What a summary of the part settles: the connection's path table, or the
/// state of the path a frame named.
enum Settled<I> {
    Control(PathControlSummary),
    Target(TargetSummary<I>),
}

fn settled<I: Copy>(summary: &Summaries<I>) -> Settled<I> {
    match summary {
        Sum4::V0(control) => Settled::Control(*control),
        Sum4::V1(ack) => Settled::Target(TargetSummary::Ack(*ack)),
        Sum4::V2(new) => Settled::Target(TargetSummary::NewId(*new)),
        Sum4::V3(retire) => Settled::Target(TargetSummary::RetireId(*retire)),
        Sum4::Next(never) => match *never {},
    }
}

// Return the path whose local abandonment ends with the acknowledgment.
fn settle<'t, T: Choices<Host: MultipathChoices>>(
    tables: &mut impl Members<&'t mut PathTableOf<T>>,
    pending: &Deferring<'_, PathControlPending>,
    abandons: &mut impl Members<&'t mut LocalAbandonRecord>,
    states: &mut PathHandleStates,
    summary: PathControlSummary,
    lost: bool,
) -> Option<PathId> {
    // Local abandonment records can outlive the open node's path table.
    let paths = tables
        .iter_mut()
        .next()
        .and_then(|(_, table)| table.paths_mut());
    let mut abandons = AbandonMembers(abandons);
    if lost {
        if summary.lost(paths, &mut abandons) {
            match summary {
                // RFC 10069 §4.7: only an open that is still blocked
                // should request another hint. Cancellation needs no retry.
                PathControlSummary::PathsBlocked(_) | PathControlSummary::PathCidsBlocked(_) => {
                    states.wake_openers()
                }
                _ => pending.defer(),
            }
        }
        return None;
    }
    match summary {
        PathControlSummary::PathAbandon(path) => {
            summary.delivered(paths, &mut abandons).then_some(path)
        }
        _ => {
            summary.delivered(paths, &mut abandons);
            None
        }
    }
}

/// Return acknowledgments and losses to the connection that advertised the
/// limit, or to the path entry that abandons its path. Those of the
/// PATH_ACK and PATH_*_CONNECTION_ID frames wait for the state of the path
/// they name, which this loan does not hold.
pub struct ReturnPathControl<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<FrameFeedback> for ReturnPathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Under<DatagramAcceptance, Mut<PathTableOf<T>>>,
        At<DatagramAcceptance, Defer<PathControlPending>>,
        Under<DatagramAcceptance, Mut<LocalAbandonRecord>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
        Mut<PathHandleStates>,
        Mut<TargetFeedbackOf<T>>,
        At<DatagramAcceptance, Defer<TargetFeedbackPending>>,
    ];
}

impl<T, P, A> DispatchRun<FrameFeedback, SummaryFeedback<'_, Summaries<InstantOf<T>>>, A, ()>
    for ReturnPathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    fn dispatch_run<J: Pos>(
        list_pat![
            mut tables,
            pending,
            mut abandons,
            requests,
            states,
            targets,
            targets_pending
        ]: View<'_, Self::Needs, J>,
        feedback: SummaryFeedback<'_, Summaries<InstantOf<T>>>,
        _: A,
    ) {
        let (summary, lost) = match &feedback {
            SummaryFeedback::Delivered(summary) => (settled(summary), false),
            SummaryFeedback::Lost(summary) => (settled(*summary), true),
        };
        match summary {
            Settled::Control(summary) => {
                // The acknowledged PATH_ABANDON ends its local abandonment.
                if let Some(path) =
                    settle::<T>(&mut tables, &pending, &mut abandons, states, summary, lost)
                {
                    requests.push(NodeRequest::new(
                        KeyAddress::here(),
                        ConnectionRequest::EndLocalAbandon(path),
                    ));
                }
            }
            Settled::Target(summary) => {
                targets.push(summary, lost);
                targets_pending.defer();
            }
        }
    }
}

/// Report loss while the send journal keeps the summary for a late acknowledgment.
pub struct RetainedPathControl<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Host: MultipathChoices>, P: 'static> Capability for RetainedPathControl<T, P> {
    type Needs = List![
        Under<DatagramAcceptance, Mut<PathTableOf<T>>>,
        At<DatagramAcceptance, Defer<PathControlPending>>,
        Under<DatagramAcceptance, Mut<LocalAbandonRecord>>,
        Mut<PathHandleStates>,
        Mut<TargetFeedbackOf<T>>,
        At<DatagramAcceptance, Defer<TargetFeedbackPending>>,
    ];
    type Object<'a, I: Pos> = View<'a, Self::Needs, I>;

    fn assemble<'a, I: Pos>(fields: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        fields
    }
}

impl<T, P> AdditionalRetainedFeedback<T, P> for RetainedPathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: PartPosition<Part>
        + FeedbackSummariesOf<
            FeedbackSummaries<InstantOf<T>>: Alternative<
                Summaries<InstantOf<T>>,
                <P as PartPosition<Part>>::Index,
            >,
        > + 'static,
{
    fn report<I: Pos>(
        list_pat![tables, pending, abandons, states, targets, targets_pending]: &mut Self::Object<
            '_,
            I,
        >,
        summary: &FeedbackSummaryOf<T, P>,
    ) {
        let Some(summary) = Alternative::<_, <P as PartPosition<Part>>::Index>::get(summary) else {
            return;
        };
        match settled(summary) {
            Settled::Control(summary) => {
                settle::<T>(tables, pending, abandons, states, summary, true);
            }
            // The loan holds the carrier's columns, so the named path's
            // state is settled after it.
            Settled::Target(summary) => {
                targets.push(summary, true);
                targets_pending.defer();
            }
        }
    }
}
