//! Test extensions for multi-extension `composition!` integration tests.

use core::{fmt, marker::PhantomData};
use std::collections::VecDeque;

use bytes::{Buf, BufMut, BytesMut};
use nitori_driver::{
    call::Composition,
    capability::{
        BranchOwner, Capability, Contribute, Contribution, DispatchBranch, DispatchRun, EachRun,
    },
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    driver::Driver,
    id::Numbered,
    need::{Mut, Pos, View},
    nitori_hetero::{
        List,
        list::List0,
        sum::{Alternative, Sum, Sum0, Sum1},
    },
};
use nitori_io::SplitTo;
use sakuya_connection::{
    clock::InstantOf,
    connection_driver::{PartKeeps, RetainPart},
    dispatch::{DispatchFacts, FrameFieldsErrorPart, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorPart, ConnectionErrorsOf},
    feedback::{
        FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, InjectSummary, SummaryFeedback,
    },
    frame_source::{
        FrameSource, FrameSourceItemsOf, FrameSourceKind, FrameSourcePart, PacketKind,
        driver::{FrameWriters, PacketForFrameSource},
    },
    kind,
    part::PartPosition,
    send_strategy::{
        AnyActiveLinkPath, IntentPublisher, MinimumLengths, PlacedPublisher, PlannedPacketKind,
        SendIntent, SendIntentPart, SendIntentsOf,
        ranked::{RankedIntent, SendPriority, SendRank},
    },
    share::{LinkPathIdentifierOf, LogicalPathKeyShare, LogicalPathKeys},
    start::{ConnectionStartOf, PartStart, PartStarts},
    v1::{
        Choices,
        close::TransportClose,
        driver_declarations::{AdditionalRetainedFeedback, EndedIntentFeedback},
        events::SharedEventsPart,
        send::{ExtensionWriterLoan, SendTypes},
        send_planning::{HostSendStrategyTypes, PublisherOf, StrategyPublisherFor},
    },
    write::{ClassOfSource, OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_sets::resets::{StreamResets, StreamResetsPart};
use sakuya_stream_v1::send_options::destination::Unfulfilled;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::In;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        set::{FrameKind, FrameSetPart, FrameTypeValues},
        write::{DelimitedFrame, FrameProperties, InFlightClass},
    },
    parameters::{KeyedParameter, ParameterOffset, ParametersPart},
    role::Role,
    transport_error::TransportErrorCode,
    transport_parameters::TransportParameterSpace,
};

macro_rules! define_empty_extension {
    ($mod_name:ident, $part_driver:ident, $entry_macro:ident) => {
        pub mod $mod_name {
            use super::*;

            #[derive(Debug, Numbered)]
            pub struct Part;

            pub use crate::$entry_macro as Part;

            #[derive(Debug)]
            pub struct EmptyError;

            impl fmt::Display for EmptyError {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("empty test extension error")
                }
            }

            impl core::error::Error for EmptyError {}

            impl TransportClose for EmptyError {
                fn code(&self) -> TransportErrorCode {
                    TransportErrorCode::INTERNAL_ERROR
                }

                fn frame_type(&self) -> Option<VarInt> {
                    None
                }
            }

            impl<T, P> PartKeeps<T, P> for Part {
                type Kept = ();
            }

            impl<T, P, Q: Composition> RetainPart<T, P, Q> for Part {
                fn retain(_: &mut Driver<Q>) {}
            }

            impl<L> ConnectionErrorPart<L> for Part {
                type ConnectionError = EmptyError;
            }

            impl StreamResetsPart for Part {
                type Fold<Prev: StreamResets> = Prev;
            }

            impl LogicalPathKeyShare for Part {
                type Fields = List0;
            }

            impl SharedEventsPart for Part {
                type SharedEvent = core::convert::Infallible;
            }

            impl ParametersPart<TransportParameterSpace> for Part {
                type Parameters = List0;
            }

            impl<P: KeyedParameter<Space = TransportParameterSpace>>
                ParameterOffset<TransportParameterSpace, P> for Part
            {
                type Offset = List0;
                type LocalIndex = In<0>;
            }

            impl SendIntentPart for Part {
                type SendIntents = Sum0;
                type FrameSources = List0;

                fn intent_item(intent: &Sum0) -> Sum0 {
                    match *intent {}
                }
            }

            impl<K: PacketKind> FrameSourcePart<K> for Part {
                fn item(intent: &Sum0) -> Option<Sum0> {
                    match *intent {}
                }
            }

            impl<T, P> PartStart<T, P> for Part {}

            #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
            pub enum EmptyFrameKind {}

            impl FrameKind for EmptyFrameKind {
                fn can_appear_in(self, _: EncryptionLevel) -> bool {
                    match self {}
                }

                fn is_ack_eliciting(self) -> bool {
                    match self {}
                }

                fn counts_in_flight(self) -> bool {
                    match self {}
                }

                fn is_probing(self) -> bool {
                    match self {}
                }

                fn receivable_by(self, _: Role) -> bool {
                    match self {}
                }
            }

            impl FrameSetPart for Part {
                type Run<D> = Sum0;
                type Kind = EmptyFrameKind;
                type TypeValue = Sum0;
                type FieldsError = EmptyError;

                const FRAME_TYPE_VALUES: &'static FrameTypeValues = &FrameTypeValues::new(&[]);

                fn type_value_of(_: VarInt) -> Option<Sum0> {
                    None
                }

                fn kind_of(type_value: Sum0) -> EmptyFrameKind {
                    match type_value {}
                }

                fn run_kind<D>(run: &Sum0) -> EmptyFrameKind {
                    match *run {}
                }

                fn read_run<S: Buf + SplitTo>(
                    _: &mut S,
                    type_value: Sum0,
                ) -> Result<Sum0, EmptyError> {
                    match type_value {}
                }
            }

            impl<L> FrameFieldsErrorPart<L> for Part {
                fn fields_error(error: EmptyError) -> EmptyError {
                    error
                }
            }

            pub struct $part_driver;

            impl Numbered for $part_driver {
                type Number = <Part as Numbered>::Number;
            }

            nitori_driver::part! {
                pub impl<L> DriverPart<L> for $part_driver {
                    type Args = ();
                    type Contributions = List![];
                    components [];
                }
            }

            #[allow(
                unused_imports,
                reason = "driver declarations are read by composition!"
            )]
            pub mod driver_declarations {
                #[nitori_driver::reexport_declarations(part)]
                pub use super::$part_driver;
            }
        }
    };
}

define_empty_extension!(empty_a, EmptyADriverPart, __empty_a_part_entry);
define_empty_extension!(empty_b, EmptyBDriverPart, __empty_b_part_entry);

#[macro_export]
macro_rules! __empty_a_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::extensions::empty_a::driver_declarations::*;
        } [EmptyADriverPart] [empty] []] }
    };
}

#[macro_export]
macro_rules! __empty_b_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::extensions::empty_b::driver_declarations::*;
        } [EmptyBDriverPart] [empty] []] }
    };
}

pub mod custom_ext {
    use core::ops::RangeInclusive;

    use super::*;

    pub const FRAME_TYPE_VALUE: VarInt = VarInt::from_u32(0x32);

    #[derive(Debug, Numbered)]
    pub struct Part;

    pub use crate::__custom_ext_part_entry as Part;

    #[derive(Debug)]
    pub struct CustomError;

    impl fmt::Display for CustomError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("custom test extension frame read failed")
        }
    }

    impl core::error::Error for CustomError {}

    impl TransportClose for CustomError {
        fn code(&self) -> TransportErrorCode {
            TransportErrorCode::FRAME_ENCODING_ERROR
        }

        fn frame_type(&self) -> Option<VarInt> {
            Some(FRAME_TYPE_VALUE)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct CustomFrame {
        pub tag: u8,
    }

    impl FrameProperties for CustomFrame {
        type Class = InFlightClass;
        const ACK_ELICITING: bool = true;
    }

    impl DelimitedFrame for CustomFrame {
        fn encoded_len(&self) -> usize {
            2
        }

        fn write_to(self, buffer: &mut BytesMut) {
            buffer.put_u8(0x32);
            buffer.put_u8(self.tag);
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct CustomIntent {
        pub tag: u8,
    }

    impl SendIntent for CustomIntent {
        type SourceKey = u8;
        type Class = InFlightClass;

        fn source_key(&self) -> u8 {
            self.tag
        }

        fn min_lengths(&self) -> MinimumLengths {
            MinimumLengths {
                with_length: 2,
                as_last: 2,
            }
        }
    }

    impl RankedIntent for CustomIntent {
        fn rank(&self) -> SendRank {
            SendRank {
                priority: SendPriority::ApplicationData,
                holds_place: true,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct CustomSummary {
        pub tag: u8,
    }

    #[derive(Debug)]
    pub enum CustomFrames {}

    impl FrameSourceKind for CustomFrames {
        type Item<'a> = u8;
        type Summary<I> = CustomSummary;
    }

    #[derive(Debug, Default, Numbered)]
    pub struct CustomQueue {
        pub pending: VecDeque<u8>,
        pub written: Vec<u8>,
        pub delivered: Vec<u8>,
        pub lost: Vec<u8>,
        pub retained_lost: Vec<u8>,
        pub unfulfilled: Vec<(u8, Unfulfilled)>,
        pub received: Vec<u8>,
    }

    impl CustomQueue {
        pub fn enqueue<P, Idx>(&mut self, publish: &mut P, tag: u8)
        where
            P: StrategyPublisherFor<CustomIntent, Idx>,
        {
            self.pending.push_back(tag);
            let _ = PlacedPublisher::<_, _, Idx>::new(publish)
                .publish_to(CustomIntent { tag }, AnyActiveLinkPath);
        }
    }

    #[nitori_driver::export_needs(export)]
    impl<T, P, L, Owner> Build<Owner, L, kind::Connection<T, P>> for CustomQueue
    where
        T: Choices,
        P: LogicalPathKeys + PartStarts<T, P> + 'static,
        Owner: nitori_driver::component::Part<L>,
        L: PartList<L>,
    {
        fn build<I: Pos>(
            _: &mut ConnectionStartOf<T, P>,
            _: &Owner::Args,
            _: &ArgsOf<L>,
            _: View<'_, Self::BuildNeeds, I>,
        ) -> Self {
            Self::default()
        }
    }

    #[nitori_driver::export_needs(export)]
    impl<T, P, L, Owner> Component<Owner, L, kind::Connection<T, P>> for CustomQueue
    where
        T: Choices,
        P: LogicalPathKeys + PartStarts<T, P> + 'static,
        Owner: nitori_driver::component::Part<L>,
        L: PartList<L>,
    {
    }

    impl<T, P> PartKeeps<T, P> for Part {
        type Kept = ();
    }

    impl<T, P, Q: Composition> RetainPart<T, P, Q> for Part {
        fn retain(_: &mut Driver<Q>) {}
    }

    impl<L> ConnectionErrorPart<L> for Part {
        type ConnectionError = CustomError;
    }

    impl StreamResetsPart for Part {
        type Fold<Prev: StreamResets> = Prev;
    }

    impl LogicalPathKeyShare for Part {
        type Fields = List0;
    }

    impl SharedEventsPart for Part {
        type SharedEvent = core::convert::Infallible;
    }

    impl ParametersPart<TransportParameterSpace> for Part {
        type Parameters = List0;
    }

    impl<P: KeyedParameter<Space = TransportParameterSpace>>
        ParameterOffset<TransportParameterSpace, P> for Part
    {
        type Offset = List0;
        type LocalIndex = In<0>;
    }

    impl SendIntentPart for Part {
        type SendIntents = Sum![CustomIntent];
        type FrameSources = List![CustomFrames];

        fn intent_item(intent: &Sum![CustomIntent]) -> FrameSourceItemsOf<'_, Self> {
            match intent {
                Sum1::V0(intent) => Sum1::V0(intent.tag),
                Sum1::Next(never) => match *never {},
            }
        }
    }

    impl<K: PacketKind> FrameSourcePart<K> for Part {
        fn item(intent: &Sum![CustomIntent]) -> Option<FrameSourceItemsOf<'_, Self>> {
            matches!(K::KIND, PlannedPacketKind::OneRtt)
                .then(|| <Self as SendIntentPart>::intent_item(intent))
        }
    }

    impl<T, P> PartStart<T, P> for Part {}

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum CustomFrameKind {
        Tag,
    }

    impl FrameKind for CustomFrameKind {
        fn can_appear_in(self, level: EncryptionLevel) -> bool {
            level == EncryptionLevel::OneRtt
        }

        fn is_ack_eliciting(self) -> bool {
            true
        }

        fn counts_in_flight(self) -> bool {
            true
        }

        fn is_probing(self) -> bool {
            false
        }

        fn receivable_by(self, _: Role) -> bool {
            true
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct CustomTypeValue;

    impl From<CustomTypeValue> for VarInt {
        fn from(_: CustomTypeValue) -> Self {
            FRAME_TYPE_VALUE
        }
    }

    impl FrameSetPart for Part {
        type Run<D> = CustomFrame;
        type Kind = CustomFrameKind;
        type TypeValue = CustomTypeValue;
        type FieldsError = CustomError;

        const FRAME_TYPE_VALUES: &'static FrameTypeValues =
            &FrameTypeValues::new(&[RangeInclusive::new(FRAME_TYPE_VALUE, FRAME_TYPE_VALUE)]);

        fn type_value_of(value: VarInt) -> Option<CustomTypeValue> {
            (value == FRAME_TYPE_VALUE).then_some(CustomTypeValue)
        }

        fn kind_of(_: CustomTypeValue) -> CustomFrameKind {
            CustomFrameKind::Tag
        }

        fn run_kind<D>(_: &CustomFrame) -> CustomFrameKind {
            CustomFrameKind::Tag
        }

        fn read_run<S: Buf + SplitTo>(
            source: &mut S,
            _: CustomTypeValue,
        ) -> Result<CustomFrame, CustomError> {
            if !source.has_remaining() {
                return Err(CustomError);
            }
            let tag = source.get_u8();
            Ok(CustomFrame { tag })
        }
    }

    impl<L> FrameFieldsErrorPart<L> for Part {
        fn fields_error(error: CustomError) -> CustomError {
            error
        }
    }

    pub struct CustomSource<'a> {
        queue: &'a mut CustomQueue,
    }

    impl FrameSource for CustomSource<'_> {
        type Summary = CustomSummary;
        type Class = InFlightClass;
        type Item<'a> = u8;

        fn supply<W, P, Idx>(
            &mut self,
            tag: u8,
            mut packet: OpenPacket<W, InFlightClass, P>,
        ) -> Supplied<W, InFlightClass, P>
        where
            W: PacketWriting,
            SummaryOf<W>: InjectSummary<CustomSummary, Idx>,
            P: PacketPosition,
        {
            if packet.remaining() < 2 {
                return Supplied::Open(packet);
            }
            if let Some(index) = self.queue.pending.iter().position(|&entry| entry == tag) {
                self.queue.pending.remove(index);
                self.queue.written.push(tag);
                let summary = <SummaryOf<W>>::inject_summary(CustomSummary { tag });
                let _ = packet.write_frame(CustomFrame { tag }, summary);
                Supplied::Open(packet)
            } else {
                Supplied::Open(packet)
            }
        }

        fn delivered(&mut self, _: PacketNumberSpaceKind, summary: CustomSummary) {
            self.queue.delivered.push(summary.tag);
        }

        fn lost(&mut self, _: PacketNumberSpaceKind, summary: &CustomSummary) {
            self.queue.lost.push(summary.tag);
        }

        fn unfulfilled(&mut self, tag: u8, cause: Unfulfilled) {
            self.queue.unfulfilled.push((tag, cause));
        }
    }

    #[allow(
        clippy::type_complexity,
        reason = "the marker carries the choices, protocol and summary slot types"
    )]
    pub struct WriteCustom<T, P, S>(PhantomData<fn() -> (T, P, S)>);

    #[nitori_driver::export_needs(export)]
    impl<T, P, S> Contribute<FrameWriters> for WriteCustom<T, P, S> {
        type Needs = Mut<CustomQueue>;
    }

    impl<T, P, S> BranchOwner for WriteCustom<T, P, S> {
        type Part = Part;
    }

    impl<'loan, 'slot, 'item, 'packet, T, P, S, W, Position>
        DispatchBranch<
            ExtensionWriterLoan<'loan, PublisherOf<T, P>, &'slot mut CustomQueue>,
            FrameSourceItemsOf<'item, Part>,
            PacketForFrameSource<'packet, W, Position>,
            Supplied<W, ClassOfSource, Position>,
        > for WriteCustom<T, P, S>
    where
        T: Choices,
        P: ConnectionErrorsOf + 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        PublisherOf<T, P>: 'static,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<CustomSummary, S>,
        Position: PacketPosition,
    {
        fn run(
            loan: &mut ExtensionWriterLoan<'loan, PublisherOf<T, P>, &'slot mut CustomQueue>,
            item: FrameSourceItemsOf<'item, Part>,
            packet: PacketForFrameSource<'packet, W, Position>,
        ) -> Supplied<W, ClassOfSource, Position> {
            match item {
                Sum1::V0(tag) => packet.supply::<_, S>(&mut CustomSource { queue: loan.slot }, tag),
                Sum1::Next(never) => match never {},
            }
        }
    }

    pub struct ReceiveCustom<T, P>(PhantomData<fn() -> (T, P)>);

    #[nitori_driver::export_needs(export)]
    impl<T, P> Contribute<FrameReceivers> for ReceiveCustom<T, P> {
        type Needs = Mut<CustomQueue>;
    }

    impl<T, P>
        DispatchRun<
            FrameReceivers,
            CustomFrame,
            (
                &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
                bool,
            ),
            Result<(), ConnectionErrorOf<P>>,
        > for ReceiveCustom<T, P>
    where
        T: Choices,
        P: ConnectionErrorsOf + LogicalPathKeys,
    {
        fn dispatch_run<I: Pos>(
            queue: View<'_, Self::Needs, I>,
            frame: CustomFrame,
            _: (
                &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
                bool,
            ),
        ) -> Result<(), ConnectionErrorOf<P>> {
            queue.received.push(frame.tag);
            Ok(())
        }
    }

    pub struct CustomFrameFeedback;

    #[nitori_driver::export_needs(export)]
    impl Contribute<FrameFeedback> for CustomFrameFeedback {
        type Needs = Mut<CustomQueue>;
    }

    impl<A> DispatchRun<FrameFeedback, SummaryFeedback<'_, Sum1<CustomSummary>>, A, ()>
        for CustomFrameFeedback
    {
        fn dispatch_run<I: Pos>(
            queue: View<'_, Self::Needs, I>,
            feedback: SummaryFeedback<'_, Sum1<CustomSummary>>,
            _: A,
        ) {
            match feedback {
                SummaryFeedback::Delivered(summary) => {
                    queue.delivered.push(summary.extract().tag);
                }
                SummaryFeedback::Lost(Sum1::V0(summary)) => {
                    queue.lost.push(summary.tag);
                }
                SummaryFeedback::Lost(Sum1::Next(never)) => match *never {},
            }
        }
    }

    pub struct ReturnCustomEndedIntent<P>(PhantomData<fn() -> P>);

    #[nitori_driver::export_needs(export)]
    impl<P> Contribute<EndedIntentFeedback> for ReturnCustomEndedIntent<P> {
        type Needs = Mut<CustomQueue>;
    }

    impl<P> EachRun<EndedIntentFeedback, &P::SendIntents> for ReturnCustomEndedIntent<P>
    where
        P: PartPosition<Part>
            + SendIntentsOf<
                SendIntents: Alternative<Sum1<CustomIntent>, <P as PartPosition<Part>>::Index>,
            >,
    {
        fn each_run<I: Pos>(queue: View<'_, Self::Needs, I>, intent: &mut &P::SendIntents) {
            if let Some(Sum1::V0(intent)) = nitori_driver::nitori_hetero::sum::get::<
                Sum1<CustomIntent>,
                <P as PartPosition<Part>>::Index,
                _,
            >(*intent)
            {
                queue.unfulfilled.push((intent.tag, Unfulfilled::Ended));
            }
        }
    }

    pub struct CustomRetainedFeedback<T, P>(PhantomData<fn() -> (T, P)>);

    #[nitori_driver::export_needs(export)]
    impl<T: 'static, P: 'static> Capability for CustomRetainedFeedback<T, P> {
        type Needs = Mut<CustomQueue>;
        type Object<'a, I: Pos> = &'a mut CustomQueue;

        fn assemble<'a, I: Pos>(queue: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
            queue
        }
    }

    impl<T, P> AdditionalRetainedFeedback<T, P> for CustomRetainedFeedback<T, P>
    where
        T: Choices + 'static,
        P: PartPosition<Part>
            + FeedbackSummariesOf<
                FeedbackSummaries<InstantOf<T>>: Alternative<
                    Sum1<CustomSummary>,
                    <P as PartPosition<Part>>::Index,
                >,
            > + 'static,
    {
        fn report<I: Pos>(queue: &mut Self::Object<'_, I>, summary: &FeedbackSummaryOf<T, P>) {
            if let Some(Sum1::V0(summary)) =
                Alternative::<_, <P as PartPosition<Part>>::Index>::get(summary)
            {
                queue.retained_lost.push(summary.tag);
            }
        }
    }

    pub struct CustomDriverPart<T, P>(PhantomData<fn() -> (T, P)>);

    impl<T, P> Numbered for CustomDriverPart<T, P> {
        type Number = <Part as Numbered>::Number;
    }

    nitori_driver::part! {
        pub impl<T, P, L> DriverPart<L> for CustomDriverPart<T, P>
        where
            T: Choices,
            P: LogicalPathKeys + ConnectionErrorsOf + PartPosition<Part, Index: 'static> + 'static,
            SendTypes<T, P>: HostSendStrategyTypes,
            PublisherOf<T, P>: 'static,
        {
            type Args = ();
            type Contributions = List![
                Contribution<FrameReceivers, ReceiveCustom<T, P>>,
                Contribution<
                    FrameWriters,
                    WriteCustom<
                        T,
                        P,
                        (<P as PartPosition<Part>>::Index, In<0>),
                    >,
                >,
                Contribution<FrameFeedback, CustomFrameFeedback>,
                Contribution<EndedIntentFeedback, ReturnCustomEndedIntent<P>>,
            ];
            constructors [
                kind::Connection<T, P>: [
                    One<CustomQueue>,
                ],
            ];
        }
    }

    #[allow(
        unused_imports,
        reason = "driver declarations are read by composition!"
    )]
    pub mod driver_declarations {
        #[nitori_driver::reexport_declarations(part)]
        pub use super::CustomDriverPart;
        #[nitori_driver::reexport_declarations(Build, Component)]
        pub use super::CustomQueue;
        #[nitori_driver::reexport_declarations(Capability)]
        pub use super::CustomRetainedFeedback;
        #[nitori_driver::reexport_declarations(Contribute)]
        pub use super::{CustomFrameFeedback, ReceiveCustom, ReturnCustomEndedIntent, WriteCustom};
    }
}

#[macro_export]
macro_rules! __custom_ext_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::extensions::custom_ext::{CustomQueue, driver_declarations::*};
        } [CustomDriverPart<Choices, Protocol>]
          [write Mut<CustomQueue>]
          [[CustomRetainedFeedback<Choices, Protocol>]]] }
    };
}
