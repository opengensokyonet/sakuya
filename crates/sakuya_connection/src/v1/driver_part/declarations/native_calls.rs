/// Bind the native handshake, receive, and send phases to one formal owner.
///
/// In the extension form, `before` and `after` give the protocol order around
/// v1. Each entry supplies a driver part, its protocol part, and either
/// `[empty]` for a part without a writer or `[write Queues]` for the part that
/// borrows its established-layer queues. Spell `Queues` as in the component
/// declaration so the layout can locate it. Each extension's 0-RTT check
/// uses its first transport parameter slot.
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
/// The macro also declares the scoped operation `CloseFromApplication` and
/// implements [`ConnectionOperations`](crate::connection_driver::ConnectionOperations).
///
/// The watch fixtures supply a `WatchDriver` and a `RunLinkPathSend` scope.
/// The `manual_paths` server fixtures run the declared root handshake and
/// use `RunLinkPathSend` and a receive scope to drive their paths explicitly.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_native_calls {
    (
        for [$q:ident, $choices:ident, $protocol:ident, $clock:ident, $link_key:ident];
        side client [$($own:tt)+];
        $($layout:tt)*
    ) => {
        $crate::__v1_native_calls! {
            @declare for [$q, $choices, $protocol, $clock, $link_key];
            side client; handshake ClientHandshake;
            own [$($own)+]; tokens [NoNewTokens];
            keys [ZeroRttSending<<$choices as StateMakerChoices>::Crypto>];
            $($layout)*
        }
    };
    (
        for [$q:ident, $choices:ident, $protocol:ident, $clock:ident, $link_key:ident];
        side server [$($tokens:tt)+];
        $($layout:tt)*
    ) => {
        $crate::__v1_native_calls! {
            @declare for [$q, $choices, $protocol, $clock, $link_key];
            side server; handshake ServerHandshake;
            own [HandshakeDoneSource]; tokens [$($tokens)+];
            keys [ZeroRttReceiving<<$choices as StateMakerChoices>::Crypto, InstantOf<$choices>>];
            $($layout)*
        }
    };
    (
        @declare for $layout:tt;
        side $side:ident; handshake $handshake:ident;
        own $own:tt; tokens $tokens:tt; keys $early:tt;
        $(extensions before $before:tt; after $after:tt;
            retained $retained:tt; contributions $contributions:tt;)?
        extra_parts $extra:tt;
        scoped $scoped:tt
        $(@host $host:tt)?
    ) => {
        $crate::__v1_native_calls! {
            @formal_extensions $([$before $after $retained $contributions])?;
            for $layout; side $side; handshake $handshake;
            own $own; tokens $tokens; keys $early;
            extra_parts $extra;
            scoped $scoped
            $(@host $host)?
        }
    };
    (@formal_extensions; $($rest:tt)*) => {
        $crate::__v1_native_calls! {
            @formal_extensions [[] [] [NoAdditionalFeedback] []]; $($rest)*
        }
    };
    (@formal_extensions [$before:tt $after:tt $retained:tt $contributions:tt]; $($rest:tt)*) => {
        $crate::__v1_native_calls! {
            @paths before $before; after $after;
            driver [DriverPart]; mode [()]; plan [];
            retained $retained; contributions $contributions;
            $($rest)*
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
                    NoAdditionalFeedback, (EarlyFrameFeedbackCapability, EndedIntentCapability),
                >>
            ];
            own [$($own)+]; tokens [$($tokens)+]; keys [$($early)+];
            extra_parts [WatchDriver $(, $extra)*]; empty_writers [$watch];
            plan [RunLinkPathSend];
            retained [NoAdditionalFeedback];
            scoped { $($scoped)* }
        }
    };
    (
        @declare for $layout:tt;
        side server; handshake $handshake:ident;
        own $own:tt; tokens $tokens:tt; keys $early:tt;
        manual_paths [$order:ident; $owner:tt $part:tt $writer:tt];
        retained $retained:tt; contributions $contributions:tt;
        extra_parts $extra:tt;
        scoped $scoped:tt
    ) => {
        $crate::__v1_native_calls! {
            @manual_order $order [$owner $part $writer];
            driver [manual_path_calls::DriverPart]; mode [ManualPathCalls]; plan [RunLinkPathSend];
            retained $retained; contributions $contributions;
            for $layout; side server; handshake $handshake;
            own $own; tokens $tokens; keys $early;
            extra_parts $extra;
            scoped $scoped
        }
    };
    (@manual_order first $extension:tt; $($rest:tt)*) => {
        $crate::__v1_native_calls! { @paths before $extension; after []; $($rest)* }
    };
    (@manual_order last $extension:tt; $($rest:tt)*) => {
        $crate::__v1_native_calls! { @paths before []; after $extension; $($rest)* }
    };
    (
        @paths before $before:tt; after $after:tt;
        driver [$($driver:tt)+]; mode [$mode:ty]; plan $plan:tt;
        retained [$($retained:tt)+]; contributions $contributions:tt;
        for [$q:ident, $choices:ident, $protocol:ident, $clock:ident, $link_key:ident];
        side $side:ident; handshake $handshake:ident;
        own [$($own:tt)+]; tokens [$($tokens:tt)+]; keys [$($early:tt)+];
        extra_parts $extra:tt;
        scoped $scoped:tt
        $(@host $host:tt)?
    ) => {
        $crate::__v1_native_calls! {
            @owner wire []; before $before; after $after;
            for [$q, $choices, $protocol, $clock, $link_key];
            side $side; handshake [$handshake];
            owner [
                $($driver)+<Part, $choices, $protocol, FormalLayout<
                    $q, $($own)+, $($tokens)+, $($early)+,
                    $handshake, ReceiveCapability, SendPathCapability, AckCapability, GatherAllDriverContents,
                    $mode, $($retained)+, (EarlyFrameFeedbackCapability, EndedIntentCapability),
                >>
            ];
            own [$($own)+]; tokens [$($tokens)+]; keys [$($early)+];
            extra_parts $extra; empty_writers [];
            plan $plan; contributions $contributions; retained [$($retained)+];
            scoped $scoped
            $(@host $host)?
        }
    };
    (
        @owner wire [$([$($wire:tt)+]),*];
        before [$([$($before:tt)+] [$before_part:ty] $before_writer:tt),* $(,)?];
        after [$([$($after:tt)+] [$after_part:ty] $after_writer:tt),* $(,)?];
        for [$q:ident, $choices:ident, $protocol:ident, $clock:ident, $link_key:ident];
        side $side:ident; handshake [$($handshake:tt)*]; owner [$($owner:tt)+];
        own [$($own:tt)+]; tokens [$($tokens:tt)+]; keys [$($early:tt)+];
        extra_parts [$($extra:ident),*]; empty_writers [$($writer:ty),*];
        plan [$($plan:ident)?];
        $(contributions [$($contributions:tt)*];)?
        retained [$($retained:tt)+];
        scoped { $($scoped:tt)* }
        $(@host $host:tt)?
    ) => {
        $crate::__v1_native_calls! {
            @handshake [$($handshake)*]; side $side; for [$q, $choices, $protocol];
            own [$($own)+]; tokens [$($tokens)+];
            check [::sakuya_wire::parts::List![
                $((<$protocol as $crate::part::FirstParameterPosition<$before_part>>::Index,),)*
                $crate::v1::advancing::client_driver::CheckV1ZeroRtt<$protocol>,
                $((<$protocol as $crate::part::FirstParameterPosition<$after_part>>::Index,),)*
            ]];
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
            for $q; EndedIntentCapability, EndedIntentLoan;
            family [EndedIntentFeedback from $crate::v1::driver_declarations::EndedIntentFeedback];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])* $(, [$($wire)+])*];
            use each;
        }
        impl $crate::v1::driver_declarations::ReturnEndedIntents<
            <$protocol as $crate::send_strategy::SendIntentsOf>::SendIntents,
        > for EndedIntentCapability
        {
            fn return_intent<I: $crate::composition::__private::nitori_driver::need::Pos>(
                loan: &mut Self::Object<'_, I>,
                mut intent: &<$protocol as $crate::send_strategy::SendIntentsOf>::SendIntents,
            ) {
                loan.each(&mut intent);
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
        impl<I: $crate::composition::__private::nitori_driver::need::Pos> $crate::v1::advancing::HandshakeParameterWriter<$protocol>
            for WriteParametersLoan<'_, I>
        {
            fn write(&mut self, writing: &mut $crate::v1::parameters::WritingParameters<$protocol>) {
                self.each(writing);
            }
        }
        impl<I: $crate::composition::__private::nitori_driver::need::Pos> $crate::v1::advancing::HandshakeParameterResumer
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
            writer_before [$([$($before)+] [$before_part] $before_writer),*];
            writer_after [$([$($after)+] [$after_part] $after_writer),*];
            retained [$($retained)+];
            $(plan [$plan];)?
        }
        $crate::__v1_gather_driver_contents! {
            for [$q, $protocol]; family [DriverContents from $crate::v1::driver_declarations::DriverContents];
            parts [$([$($before)+],)* [$($owner)+], $([$($after)+],)* $([$extra],)* [$crate::composition::__private::nitori_driver_timer::Part<$q>]];
        }
        $crate::__v1_native_layout! {
            impl for $q, $choices, $protocol, $clock, $link_key;
            parts [$($($before)+,)* $($owner)+, $($($after)+,)* $($extra,)* $crate::composition::__private::nitori_driver_timer::Part<$q>];
            $(contributions [$($contributions)*];)?
            scoped {
                [CloseFromApplication] on [kind::Connection<$choices, $protocol>]
                    needs [Cap<CloseConnection<$choices, $protocol>>];
                $($scoped)*
            }
            $(@host $host)?
        }
        impl $crate::connection_driver::ConnectionOperations for $q {
            fn close_application(
                driver: &mut $crate::composition::__private::nitori_driver::driver::Driver<Self>,
                error: $crate::v1::ApplicationErrorOf<$choices>,
            ) -> ::core::result::Result<
                ::core::option::Option<()>,
                $crate::composition::__private::nitori_driver::driver::OperateError,
            > {
                driver.run_scoped::<kind::Connection<$choices, $protocol>, CloseFromApplication, _>(
                    &KeyAddress::here(),
                    |closing| $crate::v1::close_request::close_in_driver::<$choices, $protocol>(closing, error),
                )
            }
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
        own [$($own:tt)+]; tokens [NoNewTokens]; check [$check:ty];
    ) => {
        $crate::__v1_client_handshake! {
            $handshake; for [$q, $choices, $protocol]; side [$($own)+];
            writers [WriteParametersCapability]; resumers [ResumeParametersCapability];
            check [$check]; $(op [$op];)?
        }
    };
    (
        @bind $handshake:ident; op [$($op:ty)?]; side server;
        for [$q:ident, $choices:ident, $protocol:ident];
        own [HandshakeDoneSource]; tokens [NewTokenSource<$issuer:ty>]; check [$check:ty];
    ) => {
        $crate::__v1_server_handshake! {
            $handshake; for [$q, $choices, $protocol]; issuer [$issuer];
            writers [WriteParametersCapability]; resumers [ResumeParametersCapability];
            $(op [$op];)?
        }
    };
}
