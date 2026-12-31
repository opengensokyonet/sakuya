/// Bind the native handshake, receive, and send phases to one formal owner.
///
/// In the extension form, `before` and `after` give the protocol order around
/// v1. Each entry supplies a driver part, its protocol part, and either
/// `[empty]` for a part without a writer or `[write Need]` for the part whose
/// `FrameWriters` contribution borrows that `Need` (for example
/// `Under<DatagramAcceptance, Mut<Queues>>` or `Mut<Queues>`). At most 14
/// extensions may declare `[write Need]` (two 7-item segments, bounded by the
/// underlying `nitori_driver` list tail recursion boundary). Each extension's
/// 0-RTT check uses its first transport parameter slot.
/// `retained` handles the non-v1 packet summaries. Use
/// `NoAdditionalFeedback` when every such slot is empty.
/// `contributions` holds extra contributions beyond the parts' declarations.
///
/// Import `sakuya_connection::v1::driver_declarations::*`,
/// `nitori_driver::structure::KeyAddress`, and the extension crates'
/// `driver_declarations::*`. The macro introduces `FrameReceivers`,
/// `FrameFeedback`, `EarlyFrameFeedback`, `LocalParameterWriters`,
/// `LocalParameterResumers`, and `DriverContents` in the caller's module.
///
/// The watch fixtures supply a `WatchDriver` and a `RunLinkPathSend` scope.
/// The `manual_paths` server fixtures use `RunLinkPathSend` and a receive
/// scope to drive their paths explicitly.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_native_calls {
    (
        @gen $gen:tt;
        for [$q:ty, $choices:ident, $protocol:ident, $clock:ty, $link_key:ty];
        side client [$($own:tt)+];
        $($layout:tt)*
    ) => {
        $crate::__v1_native_calls! {
            @declare @gen $gen; for [$q, $choices, $protocol, $clock, $link_key];
            side client; handshake ClientHandshake;
            own [$($own)+]; tokens [NoNewTokens];
            keys [ZeroRttSending<<$choices as StateMakerChoices>::Crypto, $crate::protocol::VersionOf<$protocol>>];
            $($layout)*
        }
    };
    (
        @gen $gen:tt;
        for [$q:ty, $choices:ident, $protocol:ident, $clock:ty, $link_key:ty];
        side server [$($tokens:tt)+];
        $($layout:tt)*
    ) => {
        $crate::__v1_native_calls! {
            @declare @gen $gen; for [$q, $choices, $protocol, $clock, $link_key];
            side server; handshake ServerHandshake;
            own [HandshakeDoneSource]; tokens [$($tokens)+];
            keys [ZeroRttReceiving<<$choices as StateMakerChoices>::Crypto, InstantOf<$choices>, $crate::protocol::VersionOf<$protocol>>];
            $($layout)*
        }
    };
    (
        for [$q:ty, $choices:ident, $protocol:ident, $clock:ty, $link_key:ty];
        side client [$($own:tt)+];
        $($layout:tt)*
    ) => {
        $crate::__v1_native_calls! {
            @declare @gen [[] [] [] []]; for [$q, $choices, $protocol, $clock, $link_key];
            side client; handshake ClientHandshake;
            own [$($own)+]; tokens [NoNewTokens];
            keys [ZeroRttSending<<$choices as StateMakerChoices>::Crypto, $crate::protocol::VersionOf<$protocol>>];
            $($layout)*
        }
    };
    (
        for [$q:ty, $choices:ident, $protocol:ident, $clock:ty, $link_key:ty];
        side server [$($tokens:tt)+];
        $($layout:tt)*
    ) => {
        $crate::__v1_native_calls! {
            @declare @gen [[] [] [] []]; for [$q, $choices, $protocol, $clock, $link_key];
            side server; handshake ServerHandshake;
            own [HandshakeDoneSource]; tokens [$($tokens)+];
            keys [ZeroRttReceiving<<$choices as StateMakerChoices>::Crypto, InstantOf<$choices>, $crate::protocol::VersionOf<$protocol>>];
            $($layout)*
        }
    };
    (
        @declare @gen $gen:tt; for $layout:tt;
        side $side:ident; handshake $handshake:ident;
        own $own:tt; tokens $tokens:tt; keys $early:tt;
        $(handshake_op [$handshake_op:ty];)?
        $(extensions before $before:tt; after $after:tt;
            retained $retained:tt; contributions $contributions:tt;)?
        extra_parts $extra:tt;
        scoped $scoped:tt
        $(@host $host:tt)?
    ) => {
        $crate::__v1_native_calls! {
            @formal_extensions $gen $([$before $after $retained $contributions])?;
            for $layout; side $side; handshake $handshake;
            handshake_op [$($handshake_op)?];
            own $own; tokens $tokens; keys $early;
            extra_parts $extra;
            scoped $scoped
            $(@host $host)?
        }
    };
    (@formal_extensions $gen:tt; $($rest:tt)*) => {
        $crate::__v1_native_calls! {
            @formal_extensions $gen [[] [] [NoAdditionalFeedback] []]; $($rest)*
        }
    };
    (@formal_extensions $gen:tt [$before:tt $after:tt $retained:tt $contributions:tt];
        for $layout:tt; side server; $($rest:tt)*) => {
        $crate::__v1_native_calls! {
            @paths @gen $gen; before $before; after $after;
            driver [server_calls::DriverPart]; mode [server_calls::ServerCalls];
            retained $retained; contributions $contributions;
            for $layout; side server; $($rest)*
        }
    };
    (@formal_extensions $gen:tt [$before:tt $after:tt $retained:tt $contributions:tt]; $($rest:tt)*) => {
        $crate::__v1_native_calls! {
            @paths @gen $gen; before $before; after $after;
            driver [DriverPart]; mode [()];
            retained $retained; contributions $contributions;
            $($rest)*
        }
    };
    (
        @declare @gen $gen:tt; for [$q:ty, $choices:ident, $protocol:ident, $clock:ty, $link_key:ty];
        side $side:ident; handshake $handshake:ident;
        own [$($own:tt)+]; tokens [$($tokens:tt)+]; keys [$($early:tt)+];
        watch [$watch:ty] handshake [$($watch_op:ty)?];
        extra_parts [$($extra:ty),*];
        scoped { $($scoped:tt)* }
    ) => {
        $crate::__v1_native_calls! {
            @owner @gen $gen; wire [[WatchDriver]]; before []; after [];
            for [$q, $choices, $protocol, $clock, $link_key];
            side $side; handshake [$($watch_op)?]; handshake_op [];
            owner [
                manual_calls::DriverPart<Part, $choices, $protocol, FormalLayout<
                    $q, $($own)+, $($tokens)+, $($early)+,
                    (),
                    $crate::v1::driver_declarations::V1ReceiveCapability<
                        $choices, $protocol, $($own)+, $($tokens)+, $($early)+,
                        FrameDispatchCapability, FrameFeedbackCapability,
                    >,
                    SendPathCapability,
                    $crate::v1::driver_declarations::V1AckCapability<
                        $choices, $protocol, $q, $($own)+, $($tokens)+, NoAdditionalFeedback,
                        FrameFeedbackCapability,
                        SentStateOf<$choices, $protocol>, LossStateOf<$choices, $protocol>,
                    >,
                    GatherAllDriverContents, ManualCalls,
                    NoAdditionalFeedback, (EarlyFrameFeedbackCapability, EndedIntentCapability),
                >>
            ];
            own [$($own)+]; tokens [$($tokens)+]; keys [$($early)+];
            extra_parts [WatchDriver $(, $extra)*]; empty_writers [$watch];
            retained [NoAdditionalFeedback];
            scoped { $($scoped)* }
        }
    };
    (
        @declare @gen $gen:tt; for $layout:tt;
        side server; handshake $handshake:ident;
        own $own:tt; tokens $tokens:tt; keys $early:tt;
        manual_paths [$order:ident; $owner:tt $part:tt $writer:tt];
        retained $retained:tt; contributions $contributions:tt;
        extra_parts $extra:tt;
        scoped $scoped:tt
    ) => {
        $crate::__v1_native_calls! {
            @manual_order $gen $order [$owner $part $writer];
            driver [manual_path_calls::DriverPart]; mode [ManualPathCalls];
            retained $retained; contributions $contributions;
            for $layout; side server; handshake $handshake; handshake_op [];
            own $own; tokens $tokens; keys $early;
            extra_parts $extra;
            scoped $scoped
        }
    };
    (@manual_order $gen:tt first $extension:tt; $($rest:tt)*) => {
        $crate::__v1_native_calls! { @paths @gen $gen; before $extension; after []; $($rest)* }
    };
    (@manual_order $gen:tt last $extension:tt; $($rest:tt)*) => {
        $crate::__v1_native_calls! { @paths @gen $gen; before []; after $extension; $($rest)* }
    };
    (
        @paths @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        before $before:tt; after $after:tt;
        driver [$($driver:tt)+]; mode [$mode:ty];
        retained [$($retained:tt)+]; contributions $contributions:tt;
        for [$q:ty, $choices:ident, $protocol:ident, $clock:ty, $link_key:ty];
        side $side:ident; handshake $handshake:ident;
        $(handshake_op [$($handshake_op:ty)?];)?
        own [$($own:tt)+]; tokens [$($tokens:tt)+]; keys [$($early:tt)+];
        extra_parts $extra:tt;
        scoped $scoped:tt
        $(@host $host:tt)?
    ) => {
        // Only the ordinary layouts pass through @paths. Watch fixtures
        // supply their own calls and go straight to @owner.
        $crate::__v1_native_calls! {
            @access $side [$q, $choices, $protocol] [$($g_args)*]
            own [$($own)+]; keys [$($early)+];
            scoped $scoped
            [$(@host $host)?]
            @owner @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            wire []; before $before; after $after;
            for [$q, $choices, $protocol, $clock, $link_key];
            side $side; handshake [$handshake]; handshake_op [$($($handshake_op)?)?];
            owner [
                $($driver)+<Part, $choices, $protocol, FormalLayout<
                    $q, $($own)+, $($tokens)+, $($early)+,
                    $handshake $($g_args)*,
                    $crate::v1::driver_declarations::V1ReceiveCapability<
                        $choices, $protocol, $($own)+, $($tokens)+, $($early)+,
                        FrameDispatchCapability $($g_args)*, FrameFeedbackCapability $($g_args)*,
                    >,
                    SendPathCapability $($g_args)*,
                    $crate::v1::driver_declarations::V1AckCapability<
                        $choices, $protocol, $q, $($own)+, $($tokens)+, $($retained)+,
                        FrameFeedbackCapability $($g_args)*,
                        SentStateOf<$choices, $protocol>, LossStateOf<$choices, $protocol>,
                    >,
                    GatherAllDriverContents $($g_args)*,
                    $mode, $($retained)+, (EarlyFrameFeedbackCapability $($g_args)*, EndedIntentCapability $($g_args)*),
                >>
            ];
            own [$($own)+]; tokens [$($tokens)+]; keys [$($early)+];
            extra_parts $extra; empty_writers [];
            contributions $contributions; retained [$($retained)+];
        }
        $crate::__v1_native_calls! {
            @handshake_access [[$($g_decl_trail)*]] [$q, $choices, $protocol]
            [HandshakeAccessPlan] [$crate::__v1_native_calls!(@check $side)]
        }
    };
    (@handshake_access [[$($g_decl_trail:tt)*]] [$q:ty, $choices:ident, $protocol:ident]
        [$plan:ty] [$check:ty]) => {
        impl<$($g_decl_trail)*> $crate::v1::handshake::HandshakeAccess<$choices, $protocol> for $q {
            type Plan = $plan;
            type Check = $check;
            fn run_handshake<R>(
                mut operations: <Self as $crate::composition::__private::nitori_driver::driver::OperationSet>::Operations<'_>,
                op: impl for<'a> FnOnce(
                    <Self::Plan as $crate::composition::__private::nitori_driver::driver::ScopedOperation<
                        Self, kind::Open<$choices, $protocol>
                    >>::View<'a>
                ) -> R,
            ) -> Result<Option<R>, $crate::composition::__private::nitori_driver::driver::OperateError> {
                operations.handshake_access(&kind::Open::<$choices, $protocol>::at(), op)
            }
        }
    };
    (@check client) => { ClientZeroRttCheck };
    (@check server) => { () };

    // The layout macro must see the complete needs, including the generated
    // contribution capabilities, before the composition is expanded.
    (
        @access client [$q:ty, $choices:ident, $protocol:ident] [$($args:tt)*]
        own [$($own:tt)+]; keys [$($early:tt)+];
        scoped { $($scoped:tt)* }
        [$($host:tt)*]
        $($owner:tt)*
    ) => {
        $crate::__v1_native_calls! {
            $($owner)*
            scoped {
                handshake_access [HandshakeAccessPlan] on [kind::Open<$choices, $protocol>] needs [
                    Cap<HandshakeBatch<
                        $choices, $protocol, $q, $($own)+, $($early)+, NoNewTokens,
                        WriteParametersCapability $($args)*, ResumeParametersCapability $($args)*,
                    >>
                ];
                $($scoped)*
            }
            $($host)*
        }
    };
    (
        @access server [$q:ty, $choices:ident, $protocol:ident] [$($args:tt)*]
        own $own:tt; keys $early:tt;
        scoped { $($scoped:tt)* }
        [$($host:tt)*]
        $($owner:tt)*
    ) => {
        $crate::__v1_native_calls! {
            $($owner)*
            scoped {
                handshake_access [HandshakeAccessPlan] on [kind::Open<$choices, $protocol>] needs [
                    Cap<DeclaredHandshakeBatch $($args)*>
                ];
                $($scoped)*
            }
            $($host)*
        }
    };
    (
        @owner @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        wire [$([$($wire:tt)+]),*];
        before [$([$($before:tt)+] [$before_part:ty] $before_writer:tt),* $(,)?];
        after [$([$($after:tt)+] [$after_part:ty] $after_writer:tt),* $(,)?];
        for [$q:ty, $choices:ident, $protocol:ident, $clock:ty, $link_key:ty];
        side $side:ident; handshake [$($handshake:tt)*]; handshake_op [$($handshake_op:ty)?]; owner [$($owner:tt)+];
        own [$($own:tt)+]; tokens [$($tokens:tt)+]; keys [$($early:tt)+];
        extra_parts [$($extra:ty),*]; empty_writers [$($writer:ty),*];
        $(contributions [$($contributions:tt)*];)?
        retained [$($retained:tt)+];
        scoped { $($scoped:tt)* }
        $(@host $host:tt)?
    ) => {
        $crate::__v1_native_calls! {
            @handshake [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]] [$($handshake)*] [$($handshake_op)?];
            side $side; for [$q, $choices, $protocol];
            own [$($own)+]; tokens [$($tokens)+];
            check [::sakuya_wire::parts::List![
                $(<$before_part as $crate::v1::parameters::PartZeroRttCheck<$protocol>>::Check,)*
                $crate::v1::advancing::client_driver::CheckV1ZeroRtt<$protocol>,
                $(<$after_part as $crate::v1::parameters::PartZeroRttCheck<$protocol>>::Check,)*
            ]];
        }
        $crate::__v1_part_loans! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            for $q; FrameDispatchCapability, FrameDispatchLoan;
            family [FrameReceivers from $crate::v1::driver_declarations::FrameReceivers];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])* $(, [$($wire)+])*];
            use dispatch;
        }
        impl<$($g_decl_trail)*> $crate::v1::driver_declarations::DispatchFrameCapability<$choices, $protocol>
            for FrameDispatchCapability $($g_args)*
        {
            fn dispatch_frame<I: $crate::composition::__private::nitori_driver::need::Pos>(
                loan: &mut Self::Object<'_, I>,
                frame: <$protocol as ::sakuya_wire_v1::frame::set::FrameSet>::Run<&[u8]>,
                facts: (
                    &$crate::dispatch::DispatchFacts<
                        $crate::clock::InstantOf<$choices>,
                        $crate::share::LinkPathIdentifierOf<$choices, $protocol>,
                    >,
                    bool,
                ),
            ) -> Result<(), $crate::error::ConnectionErrorOf<$protocol>> {
                loan.dispatch(frame, facts)
            }
        }
        $crate::__v1_part_loans! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            for $q; FrameFeedbackCapability, FrameFeedbackLoan;
            family [FrameFeedback from $crate::v1::driver_declarations::FrameFeedback];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])* $(, [$($wire)+])*];
            use dispatch;
        }
        impl<$($g_decl_trail)*> $crate::v1::driver_declarations::DispatchFeedbackCapability<$choices, $protocol>
            for FrameFeedbackCapability $($g_args)*
        {
            fn dispatch_feedback<I: $crate::composition::__private::nitori_driver::need::Pos>(
                loan: &mut Self::Object<'_, I>,
                feedback: $crate::feedback::FeedbackRunOf<
                    '_,
                    $crate::feedback::FeedbackSummaryOf<$choices, $protocol>,
                >,
                facts: (
                    $crate::clock::InstantOf<$choices>,
                    ::sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
                ),
            ) {
                loan.dispatch(feedback, facts);
            }
        }
        $crate::__v1_part_loans! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            for $q; EarlyFrameFeedbackCapability, EarlyFrameFeedbackLoan;
            family [EarlyFrameFeedback from $crate::v1::driver_declarations::EarlyFrameFeedback];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])* $(, [$($wire)+])*];
            use dispatch;
        }
        impl<$($g_decl_trail)*> $crate::v1::zero_rtt_rejection::EarlyPacketFeedback<$choices, $protocol>
            for EarlyFrameFeedbackCapability $($g_args)*
        {
            fn report<I: $crate::composition::__private::nitori_driver::need::Pos>(
                loan: &mut Self::Object<'_, I>,
                $crate::v1::recovery::LostPacketContents { at, space, summaries }:
                    $crate::v1::recovery::LostPacketContents<
                        '_, $crate::clock::InstantOf<$choices>,
                        $crate::feedback::FeedbackSummaryOf<$choices, $protocol>,
                    >,
            ) {
                for summary in summaries {
                    loan.dispatch($crate::feedback::SummaryFeedback::Lost(summary).into_run(), (at, space));
                }
            }
        }
        $crate::__v1_part_loans! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            for $q; EndedIntentCapability, EndedIntentLoan;
            family [EndedIntentFeedback from $crate::v1::driver_declarations::EndedIntentFeedback];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])* $(, [$($wire)+])*];
            use each;
        }
        impl<$($g_decl_trail)*> $crate::v1::driver_declarations::ReturnEndedIntents<
            <$protocol as $crate::send_strategy::SendIntentsOf>::SendIntents,
        > for EndedIntentCapability $($g_args)*
        {
            fn return_intent<I: $crate::composition::__private::nitori_driver::need::Pos>(
                loan: &mut Self::Object<'_, I>,
                mut intent: &<$protocol as $crate::send_strategy::SendIntentsOf>::SendIntents,
            ) {
                loan.each(&mut intent);
            }
        }
        $crate::__v1_part_loans! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            for $q; WriteParametersCapability, WriteParametersLoan;
            family [LocalParameterWriters from $crate::v1::driver_declarations::LocalParameterWriters];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])*];
            use each;
        }
        $crate::__v1_part_loans! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            for $q; ResumeParametersCapability, ResumeParametersLoan;
            family [LocalParameterResumers from $crate::v1::driver_declarations::LocalParameterResumers];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])*];
            use each;
        }
        impl<I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*> $crate::v1::advancing::HandshakeParameterWriter<$protocol>
            for WriteParametersLoan<'_, I $($g_args_lead)*>
        {
            fn write(&mut self, writing: &mut $crate::v1::parameters::WritingParameters<$protocol>) {
                self.each(writing);
            }
        }
        impl<I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*> $crate::v1::advancing::HandshakeParameterResumer
            for ResumeParametersLoan<'_, I $($g_args_lead)*>
        {
            fn resume(&mut self, resuming: &mut $crate::v1::parameters::ResumingParameters<'_>) {
                self.each(resuming);
            }
        }
        $crate::__v1_native_calls! { @compat_marker [[$($g_decl_trail)*]] AckCapability [$q]; }
        #[$crate::composition::__private::nitori_driver::export_needs]
        impl<$($g_decl_trail)*> $crate::composition::__private::nitori_driver::capability::Capability
            for AckCapability $($g_args)*
        {
            type Needs = $crate::composition::__private::nitori_driver::need::Cap<
                $crate::v1::driver_declarations::V1AckCapability<
                    $choices, $protocol, $q, $($own)+, $($tokens)+, $($retained)+,
                    FrameFeedbackCapability $($g_args)*,
                    SentStateOf<$choices, $protocol>, LossStateOf<$choices, $protocol>,
                >,
            >;
            type Object<'a, I: $crate::composition::__private::nitori_driver::need::Pos> =
                $crate::v1::driver_declarations::DeclaredAck<
                    'a,
                    <I as $crate::composition::__private::nitori_driver::need::Pos>::Inner,
                    $choices, $protocol, $q, $($own)+, $($tokens)+, $($retained)+,
                    FrameFeedbackCapability $($g_args)*,
                    SentStateOf<$choices, $protocol>, LossStateOf<$choices, $protocol>,
                >;

            fn assemble<'a, I: $crate::composition::__private::nitori_driver::need::Pos>(
                loan: $crate::composition::__private::nitori_driver::need::View<'a, Self::Needs, I>,
            ) -> Self::Object<'a, I> {
                loan
            }
        }
        impl<$($g_decl_trail)*> $crate::v1::dispatch::frames_driver::ReceiveAck<$choices, $protocol>
            for AckCapability $($g_args)*
        {
            fn deliver_early<I: $crate::composition::__private::nitori_driver::need::Pos>(
                loan: Self::Object<'_, I>,
            ) {
                <$crate::v1::driver_declarations::V1AckCapability<
                    $choices, $protocol, $q, $($own)+, $($tokens)+, $($retained)+,
                    FrameFeedbackCapability $($g_args)*,
                    SentStateOf<$choices, $protocol>, LossStateOf<$choices, $protocol>,
                > as $crate::v1::dispatch::frames_driver::ReceiveAck<$choices, $protocol>>::deliver_early::<
                    <I as $crate::composition::__private::nitori_driver::need::Pos>::Inner,
                >(loan)
            }

            fn receive<I: $crate::composition::__private::nitori_driver::need::Pos>(
                loan: Self::Object<'_, I>,
                frame: &::sakuya_wire_v1::frame::ack::AckFrame,
                facts: &$crate::dispatch::DispatchFacts<
                    $crate::clock::InstantOf<$choices>,
                    $crate::share::LinkPathIdentifierOf<$choices, $protocol>,
                >,
            ) -> Result<(), $crate::v1::ack::AckError> {
                <$crate::v1::driver_declarations::V1AckCapability<
                    $choices, $protocol, $q, $($own)+, $($tokens)+, $($retained)+,
                    FrameFeedbackCapability $($g_args)*,
                    SentStateOf<$choices, $protocol>, LossStateOf<$choices, $protocol>,
                > as $crate::v1::dispatch::frames_driver::ReceiveAck<$choices, $protocol>>::receive::<
                    <I as $crate::composition::__private::nitori_driver::need::Pos>::Inner,
                >(loan, frame, facts)
            }
        }
        $crate::__v1_native_calls! { @compat_marker [[$($g_decl_trail)*]] ReceiveCapability [$q]; }
        #[$crate::composition::__private::nitori_driver::export_needs]
        impl<$($g_decl_trail)*> $crate::composition::__private::nitori_driver::capability::Capability
            for ReceiveCapability $($g_args)*
        {
            type Needs = $crate::composition::__private::nitori_driver::need::Cap<
                $crate::v1::driver_declarations::V1ReceiveCapability<
                    $choices, $protocol, $($own)+, $($tokens)+, $($early)+,
                    FrameDispatchCapability $($g_args)*, FrameFeedbackCapability $($g_args)*,
                >,
            >;
            type Object<'a, I: $crate::composition::__private::nitori_driver::need::Pos> =
                $crate::v1::driver_declarations::DeclaredReceive<
                    'a,
                    <I as $crate::composition::__private::nitori_driver::need::Pos>::Inner,
                    $choices, $protocol, $($own)+, $($tokens)+, $($early)+,
                    FrameDispatchCapability $($g_args)*, FrameFeedbackCapability $($g_args)*,
                >;

            fn assemble<'a, I: $crate::composition::__private::nitori_driver::need::Pos>(
                loan: $crate::composition::__private::nitori_driver::need::View<'a, Self::Needs, I>,
            ) -> Self::Object<'a, I> {
                loan
            }
        }
        $crate::__v1_link_sender! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            [$q], [$choices], [$protocol], [$($owner)+], [$($own)+], [$($tokens)+], [$($early)+];
            empty_content_before [$([$($before)+]),*];
            empty_content_after [$([$($after)+],)* $([$extra]),*];
            empty_writers [$($writer),*];
            writer_before [$([$($before)+] [$before_part] $before_writer),*];
            writer_after [$([$($after)+] [$after_part] $after_writer),*];
            retained [$($retained)+];
        }
        $crate::__v1_gather_driver_contents! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            for [$q, $protocol]; family [DriverContents from $crate::v1::driver_declarations::DriverContents];
            parts [$([$($before)+],)* [$($owner)+], $([$($after)+],)* $([$extra],)* [$crate::composition::__private::nitori_driver_timer::Part<$q>]];
        }
        $crate::__v1_packet_operations! {
            @packet_operations [$($host)?]; [$q] [[$($g_decl_trail)*] [$($g_args)*]];
            [$choices, $protocol];
            parts [$([$($before)+] [$before_part],)* [$($owner)+] [$crate::v1::Part], $([$($after)+] [$after_part],)*];
            own [$($own)+]; tokens [$($tokens)+]; early [$($early)+];
        }
        $crate::__v1_native_layout! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            impl for $q, $choices, $protocol, $clock, $link_key;
            parts [$($($before)+,)* $($owner)+, $($($after)+,)* $($extra,)* $crate::composition::__private::nitori_driver_timer::Part<$q>];
            $(contributions [$($contributions)*];)?
            scoped {
                $($scoped)*
            }
            $(@host $host)?
        }
        $crate::__v1_check_in_place_loss_feedback!(@gen [[$($g_decl_trail)*]]; $q, $choices, $protocol);
    };
    (@compat_marker [[]] $name:ident [$q:ty];) => {
        #[doc(hidden)]
        pub struct $name<Scope = $q>(::core::marker::PhantomData<fn() -> Scope>);
    };
    (@compat_marker [[$($g_decl_trail:tt)+]] $name:ident [$q:ty];) => {
        #[doc(hidden)]
        pub struct $name<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> $q>);
    };
    (@handshake $gen:tt [] []; $($rest:tt)*) => {};
    (@handshake $gen:tt [$name:ident] [$($op:ty)?]; $($rest:tt)*) => {
        $crate::__v1_native_calls! { @bind $gen $name; op [$($op)?]; $($rest)* }
    };
    (@handshake $gen:tt [$op:ty] []; $($rest:tt)*) => {
        $crate::__v1_native_calls! { @bind $gen WatchHandshake; op [$op]; $($rest)* }
    };
    (
        @bind [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]]
        $handshake:ident; op [$($op:ty)?]; side client;
        for [$q:ty, $choices:ident, $protocol:ident];
        own [$($own:tt)+]; tokens [NoNewTokens]; check [$check:ty];
    ) => {
        $crate::__v1_client_handshake! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            $handshake; for [$q, $choices, $protocol]; side [$($own)+];
            writers [WriteParametersCapability $($g_args)*]; resumers [ResumeParametersCapability $($g_args)*];
            check [$check]; $(op [$op];)?
        }
    };
    (
        @bind [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]]
        $handshake:ident; op [$($op:ty)?]; side server;
        for [$q:ty, $choices:ident, $protocol:ident];
        own [HandshakeDoneSource]; tokens [NewTokenSource<$issuer:ty>]; check [$check:ty];
    ) => {
        $crate::__v1_server_handshake! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            $handshake; for [$q, $choices, $protocol]; issuer [$issuer];
            writers [WriteParametersCapability $($g_args)*]; resumers [ResumeParametersCapability $($g_args)*];
            $(op [$op];)?
        }
    };
}
