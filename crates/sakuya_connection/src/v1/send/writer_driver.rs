//! Version 1's contribution to writing planned frames.

use core::marker::PhantomData;

use nitori_crypto::Random;
use nitori_driver::{
    capability::{
        CompositionContributions, Contribute, ContributionsOf, DispatchBranch, DispatchRun,
    },
    need::{Clock, EmptyPos, Members, Mut, Optional, Pos, Ref, TreePosition, Under, View, WakerOf},
};
use nitori_hetero::{
    list::{List, NonEmpty, list, list_pat},
    position::{In, Next},
    sum::{Sum6, Sum7},
};
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};
use sakuya_wire_v1::frame::PATH_DATA_LEN;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    connection_id::local::NewConnectionIdSummary,
    error::ConnectionErrorsOf,
    feedback::InjectSummary,
    frame_source::{
        FrameSourceItemsOf,
        driver::{FrameWriteEvent, FrameWriters, PacketForFrameSource},
    },
    kind::ConnectionPriority,
    part::position::PartPosition,
    role::LinkPathRole,
    v1::{
        Choices, CloseCauseOf, Part, SendParametersOf, Side, StreamSetFamilyOf,
        confirmation::HandshakeConfirmation,
        connection_ids::ConnectionIdsOf,
        crypto::send::CryptoSender,
        feedback::{AckSummary, CryptoSummary, HandshakeDoneSummary, ProbePingSummary},
        key_phase::KeyPhaseNumbers,
        keys::PacketProtectionBackend,
        new_token::NewTokenSummary,
        path_response::{PathResponseSource, PathResponseSummary, PendingPathResponse},
        path_validation::{PathChallengeSource, PathChallengeSummary, PathValidationOf},
        pmtu_probe::{PendingPmtuProbe, PmtuProbeSummary},
        receive::dispatch_driver::EmptyFrameContributions,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        spaces::{
            ack_driver::{PathAckObligationsOf, WriteAckNeeds, supply_ack},
            receive_journals_driver::PathReceiveJournals,
        },
        state_choices::StateMakerChoices,
        state_choices::{CryptoSendBufferOf, StateSide},
        streams::{
            StreamSet, StreamsOf,
            native_set::{DriverStreamSetOf, StreamSetPositions, supply_stream_frame},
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

/// The version 1 columns shared by the packet writers on one link path.
#[doc(hidden)]
pub struct V1FrameWriterLoan<'a, T, P>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    pub streams: Option<&'a mut DriverStreamSetOf<T, P>>,
    pub publisher: &'a mut SendStrategyPublisher<PublisherOf<T, P>>,
    pub ack: View<'a, WriteAckNeeds<T>, EmptyPos>,
    pub crypto: &'a mut CryptoSender<CryptoSendBufferOf<T>>,
    pub role: &'a LinkPathRole<InstantOf<T>>,
    pub response: &'a mut PendingPathResponse,
    pub probe_pings: &'a mut PendingProbePings,
    pub pmtu_probe: &'a mut PendingPmtuProbe,
    pub protection: &'a PacketProtectionBackend<T::Crypto>,
    pub validation: &'a mut PathValidationOf<T>,
    pub ids: &'a mut ConnectionIdsOf<T>,
    pub own: &'a mut <T::Side as Side>::Own,
    pub tokens: &'a mut <T::Side as StateSide>::NewTokens,
}

type V1WriterPosition = List![TreePosition<Optional, EmptyPos>];

impl<T, P> V1FrameWriterLoan<'_, T, P>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    fn reborrow(
        &mut self,
    ) -> View<'_, <WriteV1Frames<T, P> as Contribute<FrameWriters>>::Needs, V1WriterPosition> {
        let list_pat![
            journals,
            obligations,
            generation,
            list_pat![timers, waker],
            clock
        ] = &mut self.ack;
        list![
            self.streams.as_deref_mut(),
            self.publisher,
            list![
                &mut **journals,
                &mut **obligations,
                &mut **generation,
                list![&mut **timers, *waker],
                *clock,
            ],
            self.crypto,
            self.role,
            self.response,
            self.probe_pings,
            self.pmtu_probe,
            self.protection,
            self.validation,
            self.ids,
            self.own,
            self.tokens,
        ]
    }
}

impl<T, P> Contribute<FrameWriters> for WriteV1Frames<T, P>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    type Needs = List![
        Under<HandshakeConfirmation, Mut<DriverStreamSetOf<T, P>>>,
        Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
        List![
            Mut<PathReceiveJournals<InstantOf<T>>>,
            Mut<PathAckObligationsOf<T>>,
            Mut<KeyPhaseNumbers>,
            List![
                Mut<nitori_driver_timer::TimerTable<T::Clock, ConnectionPriority>>,
                WakerOf<PathAckObligationsOf<T>>,
            ],
            Clock<T::Clock>,
        ],
        Mut<CryptoSender<CryptoSendBufferOf<T>>>,
        Ref<LinkPathRole<InstantOf<T>>>,
        Mut<PendingPathResponse>,
        Mut<PendingProbePings>,
        Mut<PendingPmtuProbe>,
        Ref<PacketProtectionBackend<T::Crypto>>,
        Mut<PathValidationOf<T>>,
        Mut<ConnectionIdsOf<T>>,
        Mut<<T::Side as Side>::Own>,
        Mut<<T::Side as StateSide>::NewTokens>,
    ];
}

#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker names the components and choices of the declared loan"
)]
pub struct FormalWriteV1Frames<T, P, O, N>(PhantomData<fn() -> (T, P, O, N)>);

#[nitori_driver::export_needs(export)]
impl<T, P, O, N> Contribute<FrameWriters> for FormalWriteV1Frames<T, P, O, N>
where
    O: 'static,
    N: 'static,
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    type Needs = List![
        Under<HandshakeConfirmation, Mut<DriverStreamSetOf<T, P>>>,
        Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
        List![
            Mut<PathReceiveJournals<InstantOf<T>>>,
            Mut<PathAckObligationsOf<T>>,
            Mut<KeyPhaseNumbers>,
            List![
                Mut<nitori_driver_timer::TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<PathAckObligationsOf<T>>,
            ],
            Clock<<T as ConnectionChoices>::Clock>,
        ],
        Mut<CryptoSender<CryptoSendBufferOf<T>>>,
        Ref<LinkPathRole<InstantOf<T>>>,
        Mut<PendingPathResponse>,
        Mut<PendingProbePings>,
        Mut<PendingPmtuProbe>,
        Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
        Mut<PathValidationOf<T>>,
        Mut<ConnectionIdsOf<T>>,
        Mut<O>,
        Mut<N>,
    ];
}

impl<'a, T, P, W, Position, O, N>
    DispatchRun<
        FrameWriters,
        FrameSourceItemsOf<'a, Part>,
        PacketForFrameSource<'_, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for FormalWriteV1Frames<T, P, O, N>
where
    O: 'static,
    N: 'static,
    T::Side: Side<Own = O> + StateSide<NewTokens = N>,
    T: Choices<Clock: 'static, Crypto: Random>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + PartPosition<Part> + 'static,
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
        view: View<'_, Self::Needs, I>,
        item: FrameSourceItemsOf<'a, Part>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        WriteV1Frames::<T, P>::dispatch_run::<I>(view, item, packet)
    }
}

/// Check that the writer branches match the contributions in driver part order.
#[doc(hidden)]
pub fn check_writer_contributions<Q, Writers>()
where
    Q: CompositionContributions<FrameWriters, Contributions = Writers>,
    Writers: nitori_hetero::list::List,
{
}

/// Check a composition with only the v1 writer and empty following slots.
#[doc(hidden)]
pub fn check_v1_writer_contribution<Q, T, P>()
where
    Q: CompositionContributions<FrameWriters>,
    ContributionsOf<Q, FrameWriters>:
        NonEmpty<Head = WriteV1Frames<T, P>, Tail: EmptyFrameContributions>,
{
}

// The frame slots follow the order and segments of FrameSources.
type Ack = In<1>;
type ProbePing = In<2>;
type RetireConnectionId = In<3>;
type HandshakeDone = In<4>;
type CryptoFrame = In<5>;
type Stream = Next<In<0>>;
type ResetStream = Next<In<1>>;
type StopSending = Next<In<2>>;
type MaxData = Next<In<3>>;
type MaxStreamData = Next<In<4>>;
type MaxStreams = Next<In<5>>;
type DataBlocked = Next<In<6>>;
type StreamDataBlocked = Next<Next<In<0>>>;
type StreamsBlocked = Next<Next<In<1>>>;
type NewConnectionId = Next<Next<In<2>>>;
type Response = Next<Next<In<3>>>;
type PmtuProbe = Next<Next<In<4>>>;
type Challenge = Next<Next<In<5>>>;
type NewToken = Next<Next<In<6>>>;

type Slot<P, F> = (<P as PartPosition<Part>>::Index, F);

impl<'a, T, P, W, Position>
    DispatchRun<
        FrameWriters,
        FrameSourceItemsOf<'a, Part>,
        PacketForFrameSource<'_, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for WriteV1Frames<T, P>
where
    T: Choices<Clock: 'static, Crypto: Random>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + PartPosition<Part> + 'static,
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
        list_pat![
            mut streams,
            publisher,
            ack,
            crypto,
            role,
            response,
            probe_pings,
            pmtu_probe,
            protection,
            validation,
            ids,
            own,
            tokens,
        ]: View<'_, Self::Needs, I>,
        item: FrameSourceItemsOf<'a, Part>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        macro_rules! stream {
            ($kind:ty, $frame:ty, $item:expr) => {{
                match streams.iter_mut().next() {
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
            Sum6::V0(never) => match never {},
            Sum6::V1(space) => supply_ack::<T, W, Position, Slot<P, Ack>>(ack, space, packet),
            Sum6::V2(space) => packet.supply::<_, Slot<P, ProbePing>>(probe_pings, space),
            Sum6::V3(sequence) => packet.supply_reporting::<_, Slot<P, RetireConnectionId>>(
                ids.destination_mut(),
                sequence,
                FrameWriteEvent::RetireConnectionId,
            ),
            Sum6::V4(()) => packet.supply_reporting::<_, Slot<P, HandshakeDone>>(
                own,
                (),
                FrameWriteEvent::HandshakeDone,
            ),
            Sum6::V5(level) => packet.supply::<_, Slot<P, CryptoFrame>>(crypto, level),
            Sum6::Next(Sum7::V0(item)) => stream!(StreamFrames, Stream, item),
            Sum6::Next(Sum7::V1(item)) => stream!(ResetStreamFrames, ResetStream, item),
            Sum6::Next(Sum7::V2(item)) => stream!(StopSendingFrames, StopSending, item),
            Sum6::Next(Sum7::V3(item)) => stream!(MaxDataFrames, MaxData, item),
            Sum6::Next(Sum7::V4(item)) => {
                stream!(MaxStreamDataFrames, MaxStreamData, item)
            }
            Sum6::Next(Sum7::V5(item)) => {
                stream!(MaxStreamsFrames, MaxStreams, item)
            }
            Sum6::Next(Sum7::V6(item)) => {
                stream!(DataBlockedFrames, DataBlocked, item)
            }
            Sum6::Next(Sum7::Next(Sum7::V0(item))) => {
                stream!(StreamDataBlockedFrames, StreamDataBlocked, item)
            }
            Sum6::Next(Sum7::Next(Sum7::V1(item))) => {
                stream!(StreamsBlockedFrames, StreamsBlocked, item)
            }
            Sum6::Next(Sum7::Next(Sum7::V2(sequence))) => packet
                .supply_reporting::<_, Slot<P, NewConnectionId>>(
                    ids.local_strategy_mut(),
                    sequence,
                    FrameWriteEvent::NewConnectionId,
                ),
            Sum6::Next(Sum7::Next(Sum7::V3(data))) => packet
                .supply_reporting::<_, Slot<P, Response>>(
                    &mut PathResponseSource::new(response, *role == LinkPathRole::Active),
                    data,
                    FrameWriteEvent::PathResponse,
                ),
            Sum6::Next(Sum7::Next(Sum7::V4(size))) => {
                packet.supply::<_, Slot<P, PmtuProbe>>(pmtu_probe, size)
            }
            Sum6::Next(Sum7::Next(Sum7::V5(()))) => {
                let data = protection.0.random::<PATH_DATA_LEN>().ok();
                packet.supply_reporting::<_, Slot<P, Challenge>>(
                    &mut PathChallengeSource::new(validation, data),
                    (),
                    FrameWriteEvent::PathChallenge,
                )
            }
            Sum6::Next(Sum7::Next(Sum7::V6(()))) => packet
                .supply_reporting::<_, Slot<P, NewToken>>(tokens, (), FrameWriteEvent::NewToken),
            Sum6::Next(Sum7::Next(Sum7::Next(never))) => match never {},
        }
    }
}

impl<T, P> nitori_driver::capability::BranchOwner for WriteV1Frames<T, P> {
    type Part = Part;
}

impl<'loan, 'item, 'packet, T, P, W, Position>
    DispatchBranch<
        V1FrameWriterLoan<'loan, T, P>,
        FrameSourceItemsOf<'item, Part>,
        PacketForFrameSource<'packet, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for WriteV1Frames<T, P>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
    W: PacketWriting,
    Position: PacketPosition,
    Self: DispatchRun<
            FrameWriters,
            FrameSourceItemsOf<'item, Part>,
            PacketForFrameSource<'packet, W, Position>,
            Supplied<W, ClassOfSource, Position>,
        >,
{
    fn run(
        loan: &mut V1FrameWriterLoan<'loan, T, P>,
        item: FrameSourceItemsOf<'item, Part>,
        packet: PacketForFrameSource<'packet, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        Self::dispatch_run::<V1WriterPosition>(loan.reborrow(), item, packet)
    }
}

impl<T, P, O, N> nitori_driver::capability::BranchOwner for FormalWriteV1Frames<T, P, O, N> {
    type Part = Part;
}

impl<'loan, 'item, 'packet, T, P, W, Position, O, N>
    DispatchBranch<
        V1FrameWriterLoan<'loan, T, P>,
        FrameSourceItemsOf<'item, Part>,
        PacketForFrameSource<'packet, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for FormalWriteV1Frames<T, P, O, N>
where
    T: Choices<Clock: 'static>,
    T::Side: Side<Own = O> + StateSide<NewTokens = N>,
    O: 'static,
    N: 'static,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
    W: PacketWriting,
    Position: PacketPosition,
    Self: Contribute<FrameWriters, Needs = <WriteV1Frames<T, P> as Contribute<FrameWriters>>::Needs>
        + DispatchRun<
            FrameWriters,
            FrameSourceItemsOf<'item, Part>,
            PacketForFrameSource<'packet, W, Position>,
            Supplied<W, ClassOfSource, Position>,
        >,
{
    fn run(
        loan: &mut V1FrameWriterLoan<'loan, T, P>,
        item: FrameSourceItemsOf<'item, Part>,
        packet: PacketForFrameSource<'packet, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        Self::dispatch_run::<V1WriterPosition>(loan.reborrow(), item, packet)
    }
}
