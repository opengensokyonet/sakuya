/// Bind the native handshake, receive, and send phases to one formal owner.
///
/// The watch fixtures provide `WatchDriver` and a `RunLinkPathSend` scope to
/// advance only the calls under test. An explicit watch handshake operation
/// generates `WatchHandshake` for that part to register. The extension
/// server fixtures run the declared root handshake and drive packet arrival and
/// handover explicitly. The automatic path registry uses the v1 protocol index.
/// Client fixtures support a v1-only protocol list. The extension form
/// reports a compile error for `side client`; it has no handshake-op slot.
///
/// Import `sakuya_connection::v1::driver_declarations::*`, `sakuya_connection::kind`,
/// and `nitori_driver::structure::KeyAddress`. Supply the composition marker,
/// choices, protocol list, clock and link key in `for`. Extension fixtures
/// also import the owning crate's `driver_declarations::*` for its
/// `__nitori_part_*` and `__nitori_Contribute_*` declarations and provide
/// the `RunLinkPathSend` scope.
/// The loan macros introduce `FrameReceivers`, `FrameFeedback`,
/// `EarlyFrameFeedback`, `LocalParameterWriters`, `LocalParameterResumers`,
/// and `DriverContents` in the caller's module. An explicit import of one of
/// these names in that module conflicts with the generated import. Refer to
/// the family by its qualified path when needed in the same module.
///
/// The macro generates these capabilities and their loans:
/// - `FrameDispatchCapability` and `FrameDispatchLoan`
/// - `FrameFeedbackCapability` and `FrameFeedbackLoan`
/// - `EarlyFrameFeedbackCapability` and `EarlyFrameFeedbackLoan`
/// - `WriteParametersCapability` and `WriteParametersLoan`
/// - `ResumeParametersCapability` and `ResumeParametersLoan`
///
/// The server call and its scoped tests can borrow `DeclaredHandshakeBatch`.
/// Frame and feedback dispatch supports one or two protocol parts.
///
/// In the extension form, `extension` supplies the owner and its protocol order.
/// `writer_extension` uses that same order and supplies either the empty
/// protocol slot or the contributor and the queue type its needs declare.
/// `retained` handles the non-v1 packet summaries. Choose
/// `NoAdditionalFeedback` only for an empty extension summary slot.
/// `contributions` holds the composition's extra contributions, in addition to
/// the ones declared by the owners.
#[doc(hidden)]
#[cfg(feature = "test-util")]
#[macro_export]
macro_rules! __v1_native_calls {
    (
        for [$q:ident, $choices:ident, $protocol:ident, $clock:ident, $link_key:ident];
        side client [$($own:tt)+];
        $(watch [$watch:ty] handshake [$($watch_op:ty)?];)?
        extension $extension:tt; $($rest:tt)*
    ) => {
        compile_error!("the extension form of __v1_native_calls! only supports side server");
    };
    (
        for [$q:ident, $choices:ident, $protocol:ident, $clock:ident, $link_key:ident];
        side client [$($own:tt)+];
        $(watch [$watch:ty] handshake [$($watch_op:ty)?];)?
        extra_parts [$($extra:ident),*];
        scoped { $($scoped:tt)* }
    ) => {
        $crate::__v1_native_calls! {
            @declare for [$q, $choices, $protocol, $clock, $link_key];
            side client; handshake ClientHandshake;
            own [$($own)+]; tokens [NoNewTokens];
            keys [ZeroRttSending<<$choices as StateMakerChoices>::Crypto>];
            $(watch [$watch] handshake [$($watch_op)?];)?
            extra_parts [$($extra),*];
            scoped { $($scoped)* }
        }
    };
    (
        for [$q:ident, $choices:ident, $protocol:ident, $clock:ident, $link_key:ident];
        side server [$($tokens:tt)+];
        $(watch [$watch:ty] handshake [$($watch_op:ty)?];)?
        $(extension [$order:ident; $($extension:tt)+];
            writer_extension [$($writer_extension:tt)*]; retained [$($retained:tt)+];
            contributions [$($contributions:tt)*];)?
        extra_parts [$($extra:ident),*];
        scoped { $($scoped:tt)* }
    ) => {
        $crate::__v1_native_calls! {
            @declare for [$q, $choices, $protocol, $clock, $link_key];
            side server; handshake ServerHandshake;
            own [HandshakeDoneSource]; tokens [$($tokens)+];
            keys [ZeroRttReceiving<<$choices as StateMakerChoices>::Crypto, InstantOf<$choices>>];
            $(watch [$watch] handshake [$($watch_op)?];)?
            $(extension [$order; $($extension)+];
                writer_extension [$($writer_extension)*]; retained [$($retained)+];
                contributions [$($contributions)*];)?
            extra_parts [$($extra),*];
            scoped { $($scoped)* }
        }
    };
    (
        @declare for [$q:ident, $choices:ident, $protocol:ident, $clock:ident, $link_key:ident];
        side $side:ident; handshake $handshake:ident;
        own [$($own:tt)+]; tokens [$($tokens:tt)+]; keys [$($early:tt)+];
        extra_parts [$($extra:ident),*];
        scoped { $($scoped:tt)* }
    ) => {
        $crate::__v1_native_calls! {
            @owner wire []; before []; after [];
            for [$q, $choices, $protocol, $clock, $link_key];
            side $side; handshake [$handshake];
            owner [
                DriverPart<Part, $choices, $protocol, FormalLayout<
                    $q, $($own)+, $($tokens)+, $($early)+,
                    $handshake, ReceiveCapability, SendPathCapability, AckCapability, GatherAllDriverContents,
                    (), NoAdditionalFeedback, EarlyFrameFeedbackCapability,
                >>
            ];
            own [$($own)+]; tokens [$($tokens)+]; keys [$($early)+];
            extra_parts [$($extra),*]; empty_writers [];
            plan [];
            writer_extension []; retained [NoAdditionalFeedback];
            scoped { $($scoped)* }
        }
    };
    (
        @declare for [$q:ident, $choices:ident, $protocol:ident, $clock:ident, $link_key:ident];
        side $side:ident; handshake $handshake:ident;
        own [$($own:tt)+]; tokens [$($tokens:tt)+]; keys [$($early:tt)+];
        watch [$watch:ty] handshake [$($watch_op:ty)?];
        extra_parts [$($extra:ident),*];
        scoped { $($scoped:tt)* }
    ) => {
        $crate::__v1_native_calls! {
            @owner wire [[WatchDriver]]; before []; after [];
            for [$q, $choices, $protocol, $clock, $link_key];
            side $side; handshake [$($watch_op)?];
            owner [
                manual_calls::DriverPart<Part, $choices, $protocol, FormalLayout<
                    $q, $($own)+, $($tokens)+, $($early)+,
                    (), ReceiveCapability, SendPathCapability, AckCapability, GatherAllDriverContents, ManualCalls,
                    NoAdditionalFeedback, EarlyFrameFeedbackCapability,
                >>
            ];
            own [$($own)+]; tokens [$($tokens)+]; keys [$($early)+];
            extra_parts [WatchDriver $(, $extra)*]; empty_writers [$watch];
            plan [RunLinkPathSend];
            writer_extension []; retained [NoAdditionalFeedback];
            scoped { $($scoped)* }
        }
    };
    (
        @declare for [$q:ident, $choices:ident, $protocol:ident, $clock:ident, $link_key:ident];
        side $side:ident; handshake $handshake:ident;
        own [$($own:tt)+]; tokens [$($tokens:tt)+]; keys [$($early:tt)+];
        extension [$order:ident; $($extension:tt)+];
            writer_extension [$($writer_extension:tt)*]; retained [$($retained:tt)+];
        contributions [$($contributions:tt)*];
        extra_parts [$($extra:ident),*];
        scoped { $($scoped:tt)* }
    ) => {
        $crate::__v1_native_calls! {
            @extension $order [$($extension)+];
            for [$q, $choices, $protocol, $clock, $link_key];
            side $side; handshake [$handshake];
            owner [
                manual_path_calls::DriverPart<Part, $choices, $protocol, FormalLayout<
                    $q, $($own)+, $($tokens)+, $($early)+,
                    $handshake, ReceiveCapability, SendPathCapability, AckCapability, GatherAllDriverContents, ManualPathCalls,
                    $($retained)+, EarlyFrameFeedbackCapability,
                >>
            ];
            own [$($own)+]; tokens [$($tokens)+]; keys [$($early)+];
            extra_parts [$($extra),*]; empty_writers [];
            plan [RunLinkPathSend];
            contributions [$($contributions)*];
            writer_extension [$($writer_extension)*]; retained [$($retained)+];
            scoped { $($scoped)* }
        }
    };
    (@extension first [$($ext:tt)+]; $($rest:tt)*) => {
        $crate::__v1_native_calls! {
            @owner wire []; before [[$($ext)+]]; after []; $($rest)*
        }
    };
    (@extension last [$($ext:tt)+]; $($rest:tt)*) => {
        $crate::__v1_native_calls! {
            @owner wire []; before []; after [[$($ext)+]]; $($rest)*
        }
    };
    (
        @owner wire [$([$($wire:tt)+]),*]; before [$([$($before:tt)+]),*];
        after [$([$($after:tt)+]),*];
        for [$q:ident, $choices:ident, $protocol:ident, $clock:ident, $link_key:ident];
        side $side:ident; handshake [$($handshake:tt)*]; owner [$($owner:tt)+];
        own [$($own:tt)+]; tokens [$($tokens:tt)+]; keys [$($early:tt)+];
        extra_parts [$($extra:ident),*]; empty_writers [$($writer:ty),*];
        plan [$($plan:ident)?];
        $(contributions [$($contributions:tt)*];)?
        writer_extension [$($writer_extension:tt)*]; retained [$($retained:tt)+];
        scoped { $($scoped:tt)* }
    ) => {
        $crate::__v1_native_calls! {
            @handshake [$($handshake)*]; side $side; for [$q, $choices, $protocol];
            own [$($own)+]; tokens [$($tokens)+];
        }
        $crate::__v1_part_loans! {
            for $q; FrameDispatchCapability, FrameDispatchLoan;
            family [FrameReceivers from $crate::v1::driver_declarations::FrameReceivers];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])* $(, [$($wire)+])*];
            use dispatch;
        }
        $crate::__v1_part_loans! {
            for $q; FrameFeedbackCapability, FrameFeedbackLoan;
            family [FrameFeedback from $crate::v1::driver_declarations::FrameFeedback];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])* $(, [$($wire)+])*];
            use dispatch;
        }
        $crate::__v1_part_loans! {
            for $q; EarlyFrameFeedbackCapability, EarlyFrameFeedbackLoan;
            family [EarlyFrameFeedback from $crate::v1::driver_declarations::EarlyFrameFeedback];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])* $(, [$($wire)+])*];
            use dispatch;
        }
        impl $crate::v1::zero_rtt_rejection::EarlyPacketFeedback<$choices, $protocol>
            for EarlyFrameFeedbackCapability
        {
            fn report<I: ::nitori_driver::need::Pos>(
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
            for $q; WriteParametersCapability, WriteParametersLoan;
            family [LocalParameterWriters from $crate::v1::driver_declarations::LocalParameterWriters];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])*];
            use each;
        }
        $crate::__v1_part_loans! {
            for $q; ResumeParametersCapability, ResumeParametersLoan;
            family [LocalParameterResumers from $crate::v1::driver_declarations::LocalParameterResumers];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])*];
            use each;
        }
        impl<I: ::nitori_driver::need::Pos> $crate::v1::advancing::HandshakeParameterWriter<$protocol>
            for WriteParametersLoan<'_, I>
        {
            fn write(&mut self, writing: &mut $crate::v1::parameters::WritingParameters<$protocol>) {
                self.each(writing);
            }
        }
        impl<I: ::nitori_driver::need::Pos> $crate::v1::advancing::HandshakeParameterResumer
            for ResumeParametersLoan<'_, I>
        {
            fn resume(&mut self, resuming: &mut $crate::v1::parameters::ResumingParameters<'_>) {
                self.each(resuming);
            }
        }
        $crate::__v1_declared_ack! {
            AckCapability;
            own [$($own)+]; tokens [$($tokens)+];
            retained [$($retained)+];
            delay [$crate::v1::ack::driver::AckDelayExponentIndex<$protocol>];
        }
        $crate::__v1_declared_migration! {
            ReceiveMigration; tokens [$($tokens)+];
        }
        $crate::__v1_declared_receive! {
            ReceiveCapability;
            side [$($own)+]; keys [$($early)+];
            frames [FrameDispatchCapability];
            feedback [FrameFeedbackCapability];
            migration [ReceiveMigration];
        }
        $crate::__v1_link_sender! {
            [$q], [$choices], [$protocol], [$($owner)+], [$($own)+], [$($tokens)+], [$($early)+];
            empty_content_before [$([$($before)+]),*];
            empty_content_after [$([$($after)+],)* $([$extra]),*];
            empty_writers [$($writer),*];
            writer_extension [$($writer_extension)*]; retained [$($retained)+];
            $(plan [$plan];)?
        }
        $crate::__v1_gather_driver_contents! {
            for [$q, $protocol]; family [DriverContents from $crate::v1::driver_declarations::DriverContents];
            parts [$([$($before)+],)* [$($owner)+], $([$($after)+],)* $([$extra],)* [::nitori_driver_timer::Part<$q>]];
        }
        $crate::__v1_native_layout! {
            impl for $q, $choices, $protocol, $clock, $link_key;
            parts [$($($before)+,)* $($owner)+, $($($after)+,)* $($extra,)* ::nitori_driver_timer::Part<$q>];
            $(contributions [$($contributions)*];)?
            scoped { $($scoped)* }
        }
        $crate::__v1_check_in_place_loss_feedback!($q, $choices, $protocol);
    };
    (@handshake []; $($rest:tt)*) => {};
    (@handshake [$name:ident]; $($rest:tt)*) => {
        $crate::__v1_native_calls! { @bind $name; op []; $($rest)* }
    };
    (@handshake [$op:ty]; $($rest:tt)*) => {
        $crate::__v1_native_calls! { @bind WatchHandshake; op [$op]; $($rest)* }
    };
    (
        @bind $handshake:ident; op [$($op:ty)?]; side client;
        for [$q:ident, $choices:ident, $protocol:ident];
        own [$($own:tt)+]; tokens [NoNewTokens];
    ) => {
        $crate::__v1_client_handshake! {
            $handshake; for [$q, $choices, $protocol]; side [$($own)+];
            writers [WriteParametersCapability]; resumers [ResumeParametersCapability];
            $(op [$op];)?
        }
    };
    (
        @bind $handshake:ident; op [$($op:ty)?]; side server;
        for [$q:ident, $choices:ident, $protocol:ident];
        own [HandshakeDoneSource]; tokens [NewTokenSource<$issuer:ty>];
    ) => {
        $crate::__v1_server_handshake! {
            $handshake; for [$q, $choices, $protocol]; issuer [$issuer];
            writers [WriteParametersCapability]; resumers [ResumeParametersCapability];
            $(op [$op];)?
        }
    };
}
