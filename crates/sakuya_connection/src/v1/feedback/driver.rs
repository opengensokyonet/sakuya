//! Return v1 frame summaries to their sources in the driver.

use core::marker::PhantomData;

use frunk_core::{
    HList,
    coproduct::Coproduct::{Inl, Inr},
    hlist::HNil,
    hlist_pat,
};
use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{Cap, Members, Mut, Plus, Pos, View},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    feedback::{FrameFeedback, SummaryFeedback},
    frame_source::FrameSource,
    v1::{
        Choices, CloseCauseOf, SendParametersOf, Side, StreamSetFamilyOf,
        common_choices::V1Choices,
        component_events::SendIntentsChanged,
        connection_ids::ConnectionIdsOf,
        crypto::send::CryptoSender,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, StrategyPublisherFor,
        },
        spaces::{
            ack_driver::{RestoreAck, restore_ack},
            receive_journals_driver::PathReceiveJournals,
        },
        state_choices::{CryptoSendBufferOf, StateSide},
        streams::{
            StreamSet, StreamsOf,
            native_set::{ReceiveStreamFrameNeeds, StreamFrameTarget, StreamSetPositions},
            send::{StreamIntent, StreamSetFrameSummary},
        },
    },
};

use super::{AckSummary, CryptoSummary, FeedbackSummary, HandshakeDoneSummary};
use crate::{
    connection_id::local::NewConnectionIdSummary,
    v1::{new_token::NewTokenSummary, send::RetireConnectionIdSummary},
};

/// The frame feedback for the v1 part.
pub struct ReturnV1FrameFeedback<T, P>(PhantomData<fn() -> (T, P)>);

type AcknowledgedAck<T> = Mut<PathReceiveJournals<InstantOf<T>>>;
type ConnectionIds<T> = Mut<ConnectionIdsOf<T>>;
type HandshakeDone<T> = Mut<<<T as V1Choices>::Side as Side>::Own>;
type Crypto<T> = Mut<CryptoSender<CryptoSendBufferOf<T>>>;
type Tokens<T> = Mut<<<T as V1Choices>::Side as StateSide>::NewTokens>;
type SurvivingSources<T> = Plus<
    HList![
        AcknowledgedAck<T>,
        RestoreAck<T>,
        ConnectionIds<T>,
        HandshakeDone<T>,
        Crypto<T>,
        Tokens<T>,
        Cap<SendIntentsChanged>,
    ],
>;

impl<T, P> Contribute<FrameFeedback> for ReturnV1FrameFeedback<T, P>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    type Needs = Plus<HList![SurvivingSources<T>, ReceiveStreamFrameNeeds<T, P>]>;
}

impl<T, P>
    DispatchRun<
        FrameFeedback,
        SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        (InstantOf<T>, PacketNumberSpaceKind),
        (),
    > for ReturnV1FrameFeedback<T, P>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
{
    fn dispatch_run<I: Pos>(
        mut needs: View<'_, Self::Needs, I>,
        feedback: SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        (_, space): (InstantOf<T>, PacketNumberSpaceKind),
    ) {
        let (summary, lost) = match feedback {
            SummaryFeedback::Delivered(summary) => (summary, false),
            SummaryFeedback::Lost(summary) => (*summary, true),
        };

        match source_summary(summary) {
            SourceSummary::Ignore => {}
            SourceSummary::Streams(summary) => return_stream_feedback::<T, P, _>(
                needs.take::<ReceiveStreamFrameNeeds<T, P>, _>(),
                summary,
                lost,
            ),
            source => return_surviving_feedback::<T, _>(
                needs.take::<SurvivingSources<T>, _>(),
                source,
                space,
                lost,
            ),
        }
    }
}

/// Feedback for frames sent in early data that the peer rejected.
///
/// A contribution only lends the sources that survive the early layer.
/// A part with no such sources leaves this family empty.
#[derive(nitori_driver::id::Numbered)]
pub struct EarlyFrameFeedback;

impl<S, A> DispatchRun<EarlyFrameFeedback, SummaryFeedback<'_, S>, A, ()> for () {
    fn dispatch_run<I: Pos>(_: View<'_, HNil, I>, _: SummaryFeedback<'_, S>, _: A) {}
}

impl<T: Choices<Clock: 'static>, P> Contribute<EarlyFrameFeedback> for ReturnV1FrameFeedback<T, P> {
    type Needs = SurvivingSources<T>;
}

impl<T: Choices<Clock: 'static>, P>
    DispatchRun<
        EarlyFrameFeedback,
        SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        (InstantOf<T>, PacketNumberSpaceKind),
        (),
    > for ReturnV1FrameFeedback<T, P>
{
    fn dispatch_run<I: Pos>(
        needs: View<'_, SurvivingSources<T>, I>,
        feedback: SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        (_, space): (InstantOf<T>, PacketNumberSpaceKind),
    ) {
        if let SummaryFeedback::Lost(summary) = feedback {
            return_surviving_feedback::<T, I>(needs, source_summary(*summary), space, true);
        }
    }
}

enum SourceSummary<I> {
    Ack(AckSummary<I>),
    RetireId(RetireConnectionIdSummary),
    HandshakeDone(HandshakeDoneSummary),
    Crypto(CryptoSummary),
    Streams(StreamSetFrameSummary),
    NewId(NewConnectionIdSummary),
    NewToken(NewTokenSummary),
    Ignore,
}

fn return_surviving_feedback<T: Choices<Clock: 'static>, I: Pos>(
    mut needs: View<'_, SurvivingSources<T>, I>,
    summary: SourceSummary<InstantOf<T>>,
    space: PacketNumberSpaceKind,
    lost: bool,
) {
    match summary {
        SourceSummary::Ack(ack) => {
            if lost {
                restore_ack::<T, _>(needs.take::<RestoreAck<T>, _>(), space, ack.before);
            } else if let Some(journal) = needs.take::<AcknowledgedAck<T>, _>().0.get_mut(space) {
                journal.acknowledged_up_to(ack.largest);
            }
            return;
        }
        SourceSummary::RetireId(retirement) => {
            let ids = needs.take::<ConnectionIds<T>, _>();
            settle(ids.destination_mut(), space, retirement, lost);
        }
        SourceSummary::HandshakeDone(done) => {
            settle(needs.take::<HandshakeDone<T>, _>(), space, done, lost);
        }
        SourceSummary::Crypto(crypto) => {
            settle(needs.take::<Crypto<T>, _>(), space, crypto, lost);
        }
        SourceSummary::NewId(disclosure) => {
            let ids = needs.take::<ConnectionIds<T>, _>();
            settle(ids.local_strategy_mut(), space, disclosure, lost);
        }
        SourceSummary::NewToken(token) => {
            settle(needs.take::<Tokens<T>, _>(), space, token, lost);
        }
        SourceSummary::Ignore | SourceSummary::Streams(_) => return,
    }
    needs.take::<Cap<SendIntentsChanged>, _>().fire(());
}

// Match the coproduct in the order of v1's frame sources.
macro_rules! match_summary {
    ($value:expr; $binding:pat => $action:expr, $($rest:tt)*) => {
        match $value {
            Inl($binding) => $action,
            Inr(remaining) => match_summary!(remaining; $($rest)*),
        }
    };
    ($value:expr;) => {
        match $value {}
    };
}
fn source_summary<I>(summary: FeedbackSummary<I>) -> SourceSummary<I> {
    use SourceSummary::{Ack, Crypto, HandshakeDone, Ignore, NewId, NewToken, RetireId, Streams};
    use StreamSetFrameSummary::*;
    match_summary!(summary;
        _ => Ignore, // PADDING
        summary => Ack(summary),
        _ => Ignore, // PTO PING
        summary => RetireId(summary),
        summary => HandshakeDone(summary),
        summary => Crypto(summary),
        summary => Streams(Stream(summary)),
        summary => Streams(ResetStream(summary)),
        summary => Streams(StopSending(summary)),
        summary => Streams(MaxData(summary)),
        summary => Streams(MaxStreamData(summary)),
        summary => Streams(MaxStreams(summary)),
        summary => Streams(DataBlocked(summary)),
        summary => Streams(StreamDataBlocked(summary)),
        summary => Streams(StreamsBlocked(summary)),
        summary => NewId(summary),
        _ => Ignore, // PATH_RESPONSE
        _ => Ignore, // PMTU PING
        _ => Ignore, // PATH_CHALLENGE
        summary => NewToken(summary),
    )
}

fn settle<F: FrameSource>(
    source: &mut F,
    space: PacketNumberSpaceKind,
    summary: F::Summary,
    lost: bool,
) {
    if lost {
        source.lost(space, &summary);
    } else {
        source.delivered(space, summary);
    }
}

fn return_stream_feedback<T, P, I: Pos>(
    mut needs: View<'_, ReceiveStreamFrameNeeds<T, P>, I>,
    summary: StreamSetFrameSummary,
    lost: bool,
) where
    T: Choices,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
{
    let changed = {
        let hlist_pat![mut sets, publish] = needs.take::<StreamFrameTarget<T, P>, _>();
        let Some((_, set)) = sets.iter_mut().next() else {
            return;
        };
        let set = set.streams_mut();
        if lost {
            set.on_frame_lost::<P::Intent, _>(publish.publisher_mut(), summary);
        } else {
            set.on_frame_delivered::<P::Intent, _>(publish.publisher_mut(), summary);
        }
        publish.take_changed().is_some()
    };
    if changed {
        needs.take::<Cap<SendIntentsChanged>, _>().fire(());
    }
}
