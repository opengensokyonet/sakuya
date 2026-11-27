//! Version 1's contribution to writing planned frames.

use core::marker::PhantomData;

use frunk_core::{
    HList,
    coproduct::Coproduct,
    hlist_pat,
    indices::{Here, There},
};
use nitori_crypto::Random;
use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{Members, Mut, Plus, Pos, Ref, View},
};
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};
use sakuya_wire_v1::frame::PATH_DATA_LEN;

use crate::{
    clock::InstantOf,
    connection_id::local::NewConnectionIdSummary,
    error::ConnectionErrorsOf,
    feedback::InjectSummary,
    frame_source::{
        FrameSourceItemsOf,
        driver::{FrameWriteEvent, FrameWriters, PacketForFrameSource},
    },
    part::position::PartPosition,
    role::LinkPathRole,
    send_strategy::{InHead, InTail},
    v1::{
        Choices, CloseCauseOf, Part, SendParametersOf, Side, StreamSetFamilyOf,
        common_choices::V1Choices,
        connection_ids::ConnectionIdsOf,
        crypto::send::CryptoSender,
        feedback::{AckSummary, CryptoSummary, HandshakeDoneSummary, ProbePingSummary},
        keys::PacketProtectionBackend,
        new_token::NewTokenSummary,
        path_response::{PathResponseSource, PathResponseSummary, PendingPathResponse},
        path_validation::{PathChallengeSource, PathChallengeSummary, PathValidationOf},
        pmtu_probe::{PendingPmtuProbe, PmtuProbeSummary},
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, StrategyPublisherFor,
        },
        spaces::ack_driver::{WriteAckNeeds, supply_ack},
        state_choices::{CryptoSendBufferOf, StateMakerChoices, StateSide},
        streams::{
            StreamSet, StreamsOf,
            native_set::{StreamFrameTarget, StreamSetPositions, supply_stream_frame},
            send::{
                DataBlockedFrames, DataBlockedSummary, MaxDataFrames, MaxDataSummary,
                MaxStreamDataFrames, MaxStreamDataSummary, MaxStreamsFrames, MaxStreamsSummary,
                ResetStreamFrames, ResetStreamSummary, StopSendingFrames, StopSendingSummary,
                StreamDataBlockedFrames, StreamDataBlockedSummary, StreamFrames, StreamIntent,
                StreamSummary, StreamsBlockedFrames, StreamsBlockedSummary,
            },
        },
    },
    write::{ClassOfSource, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

use super::{PendingProbePings, RetireConnectionIdSummary, SendTypes};

/// The v1 frame writer for one planned item at a time.
pub struct WriteV1Frames<T, P>(PhantomData<fn() -> (T, P)>);

type Own<T> = Mut<<<T as V1Choices>::Side as Side>::Own>;
type Tokens<T> = Mut<<<T as V1Choices>::Side as StateSide>::NewTokens>;
type Crypto<T> = Mut<CryptoSender<CryptoSendBufferOf<T>>>;
type RandomBytes<T> = Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>;
type PathResponse<T> = HList![Ref<LinkPathRole<InstantOf<T>>>, Mut<PendingPathResponse>];

type LinkFrames<T> = Plus<
    HList![
        Mut<PendingProbePings>,
        PathResponse<T>,
        Mut<PendingPmtuProbe>,
        RandomBytes<T>,
        Mut<PathValidationOf<T>>,
    ],
>;
type ControlFrames<T> = Plus<HList![Mut<ConnectionIdsOf<T>>, Own<T>, Tokens<T>,]>;

impl<T, P> Contribute<FrameWriters> for WriteV1Frames<T, P>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    type Needs = Plus<
        HList![
            StreamFrameTarget<T, P>,
            WriteAckNeeds<T>,
            Crypto<T>,
            LinkFrames<T>,
            ControlFrames<T>,
        ],
    >;
}

// The frame slots in the part's summary are in the same order as FrameSources.
type Ack = There<Here>;
type ProbePing = There<Ack>;
type RetireConnectionId = There<ProbePing>;
type HandshakeDone = There<RetireConnectionId>;
type CryptoFrame = There<HandshakeDone>;
type Stream = There<CryptoFrame>;
type ResetStream = There<Stream>;
type StopSending = There<ResetStream>;
type MaxData = There<StopSending>;
type MaxStreamData = There<MaxData>;
type MaxStreams = There<MaxStreamData>;
type DataBlocked = There<MaxStreams>;
type StreamDataBlocked = There<DataBlocked>;
type StreamsBlocked = There<StreamDataBlocked>;
type NewConnectionId = There<StreamsBlocked>;
type Response = There<NewConnectionId>;
type PmtuProbe = There<Response>;
type Challenge = There<PmtuProbe>;
type NewToken = There<Challenge>;

trait SummarySlot {
    type In<Frame>;
}

impl SummarySlot for Here {
    type In<Frame> = InHead<Frame>;
}

impl<I: SummarySlot> SummarySlot for There<I> {
    type In<Frame> = InTail<I::In<Frame>>;
}

type Slot<P, F> = <<P as PartPosition<Part>>::Index as SummarySlot>::In<F>;

impl<'a, T, P, W, Position>
    DispatchRun<
        FrameWriters,
        FrameSourceItemsOf<'a, Part>,
        PacketForFrameSource<'_, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for WriteV1Frames<T, P>
where
    T: Choices<Clock: 'static, Crypto: Random>,
    P: ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + PartPosition<Part, Index: SummarySlot>,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
    W: PacketWriting,
    Position: PacketPosition,
    SummaryOf<W>: InjectSummary<AckSummary<InstantOf<T>>, Slot<P, Ack>>
        + InjectSummary<ProbePingSummary, Slot<P, ProbePing>>
        + InjectSummary<RetireConnectionIdSummary, Slot<P, RetireConnectionId>>
        + InjectSummary<HandshakeDoneSummary, Slot<P, HandshakeDone>>
        + InjectSummary<CryptoSummary, Slot<P, CryptoFrame>>
        + InjectSummary<StreamSummary, Slot<P, Stream>>
        + InjectSummary<ResetStreamSummary, Slot<P, ResetStream>>
        + InjectSummary<StopSendingSummary, Slot<P, StopSending>>
        + InjectSummary<MaxDataSummary, Slot<P, MaxData>>
        + InjectSummary<MaxStreamDataSummary, Slot<P, MaxStreamData>>
        + InjectSummary<MaxStreamsSummary, Slot<P, MaxStreams>>
        + InjectSummary<DataBlockedSummary, Slot<P, DataBlocked>>
        + InjectSummary<StreamDataBlockedSummary, Slot<P, StreamDataBlocked>>
        + InjectSummary<StreamsBlockedSummary, Slot<P, StreamsBlocked>>
        + InjectSummary<NewConnectionIdSummary, Slot<P, NewConnectionId>>
        + InjectSummary<PathResponseSummary, Slot<P, Response>>
        + InjectSummary<PmtuProbeSummary, Slot<P, PmtuProbe>>
        + InjectSummary<PathChallengeSummary, Slot<P, Challenge>>
        + InjectSummary<NewTokenSummary, Slot<P, NewToken>>,
{
    fn dispatch_run<I: Pos>(
        mut needs: View<'_, Self::Needs, I>,
        item: FrameSourceItemsOf<'a, Part>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        macro_rules! stream {
            ($kind:ty, $frame:ty, $item:expr) => {{
                let hlist_pat![mut sets, publisher] = needs.take::<StreamFrameTarget<T, P>, _>();
                match sets.iter_mut().next() {
                    Some((_, set)) => supply_stream_frame::<T, P, $kind, _, _, Slot<P, $frame>>(
                        set.streams_mut(),
                        publisher.publisher_mut(),
                        $item,
                        packet,
                    ),
                    None => packet.unchanged(),
                }
            }};
        }
        match item {
            place_pattern!([] never) => match never {},
            place_pattern!([_] space) => supply_ack::<T, W, Position, Slot<P, Ack>>(
                needs.take::<WriteAckNeeds<T>, _>(),
                space,
                packet,
            ),
            place_pattern!([_ _] space) => packet.supply::<_, Slot<P, ProbePing>>(
                needs
                    .take::<LinkFrames<T>, _>()
                    .take::<Mut<PendingProbePings>, _>(),
                space,
            ),
            place_pattern!([_ _ _] sequence) => {
                let mut control = needs.take::<ControlFrames<T>, _>();
                packet.supply_reporting::<_, Slot<P, RetireConnectionId>>(
                    control
                        .take::<Mut<ConnectionIdsOf<T>>, _>()
                        .destination_mut(),
                    sequence,
                    FrameWriteEvent::RetireConnectionId,
                )
            }
            place_pattern!([_ _ _ _] ()) => {
                let mut control = needs.take::<ControlFrames<T>, _>();
                packet.supply_reporting::<_, Slot<P, HandshakeDone>>(
                    control.take::<Own<T>, _>(),
                    (),
                    FrameWriteEvent::HandshakeDone,
                )
            }
            place_pattern!([_ _ _ _ _] level) => {
                packet.supply::<_, Slot<P, CryptoFrame>>(needs.take::<Crypto<T>, _>(), level)
            }
            place_pattern!([_ _ _ _ _ _] item) => stream!(StreamFrames, Stream, item),
            place_pattern!([_ _ _ _ _ _ _] item) => stream!(ResetStreamFrames, ResetStream, item),
            place_pattern!([_ _ _ _ _ _ _ _] item) => stream!(StopSendingFrames, StopSending, item),
            place_pattern!([_ _ _ _ _ _ _ _ _] item) => stream!(MaxDataFrames, MaxData, item),
            place_pattern!([_ _ _ _ _ _ _ _ _ _] item) => {
                stream!(MaxStreamDataFrames, MaxStreamData, item)
            }
            place_pattern!([_ _ _ _ _ _ _ _ _ _ _] item) => {
                stream!(MaxStreamsFrames, MaxStreams, item)
            }
            place_pattern!([_ _ _ _ _ _ _ _ _ _ _ _] item) => {
                stream!(DataBlockedFrames, DataBlocked, item)
            }
            place_pattern!([_ _ _ _ _ _ _ _ _ _ _ _ _] item) => {
                stream!(StreamDataBlockedFrames, StreamDataBlocked, item)
            }
            place_pattern!([_ _ _ _ _ _ _ _ _ _ _ _ _ _] item) => {
                stream!(StreamsBlockedFrames, StreamsBlocked, item)
            }
            place_pattern!([_ _ _ _ _ _ _ _ _ _ _ _ _ _ _] sequence) => {
                let mut control = needs.take::<ControlFrames<T>, _>();
                packet.supply_reporting::<_, Slot<P, NewConnectionId>>(
                    control
                        .take::<Mut<ConnectionIdsOf<T>>, _>()
                        .local_strategy_mut(),
                    sequence,
                    FrameWriteEvent::NewConnectionId,
                )
            }
            place_pattern!([_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _] data) => {
                let mut link = needs.take::<LinkFrames<T>, _>();
                let hlist_pat![role, response] = link.take::<PathResponse<T>, _>();
                packet.supply_reporting::<_, Slot<P, Response>>(
                    &mut PathResponseSource::new(response, *role == LinkPathRole::Active),
                    data,
                    FrameWriteEvent::PathResponse,
                )
            }
            place_pattern!([_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _] size) => packet
                .supply::<_, Slot<P, PmtuProbe>>(
                    needs
                        .take::<LinkFrames<T>, _>()
                        .take::<Mut<PendingPmtuProbe>, _>(),
                    size,
                ),
            place_pattern!([_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _] ()) => {
                let mut link = needs.take::<LinkFrames<T>, _>();
                let data = link
                    .take::<RandomBytes<T>, _>()
                    .0
                    .random::<PATH_DATA_LEN>()
                    .ok();
                packet.supply_reporting::<_, Slot<P, Challenge>>(
                    &mut PathChallengeSource::new(link.take::<Mut<PathValidationOf<T>>, _>(), data),
                    (),
                    FrameWriteEvent::PathChallenge,
                )
            }
            place_pattern!([_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _] ()) => {
                let mut control = needs.take::<ControlFrames<T>, _>();
                packet.supply_reporting::<_, Slot<P, NewToken>>(
                    control.take::<Tokens<T>, _>(),
                    (),
                    FrameWriteEvent::NewToken,
                )
            }
            rest_pattern!([_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _] never) => match never {},
        }
    }
}
