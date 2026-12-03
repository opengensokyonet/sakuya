/// Bind the native handshake, receive, and send phases to one formal owner.
///
/// The watch fixtures provide `WatchDriver` and a `RunLinkPathSend` scope to
/// advance only the calls under test. An explicit watch handshake operation
/// generates `WatchHandshake` for that part to register. The extension
/// fixtures also drive those batches manually, retaining their control over
/// packet arrival and link handover.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_native_calls {
    (
        for [$q:ident, $choices:ident, $protocol:ident, $clock:ident, $link_key:ident];
        side client [$($own:tt)+];
        $(watch [$watch:ty] handshake [$($watch_op:ty)?];)?
        $(extension [$order:ident; $($extension:tt)+];
            writer_extension [$($writer_extension:tt)*]; retained [$($retained:tt)+];
            contributions [$($contributions:tt)*];)?
        extra_parts [$($extra:ident),*];
        scoped { $($scoped:tt)* }
    ) => {
        $crate::__v1_native_calls! {
            @declare for [$q, $choices, $protocol, $clock, $link_key];
            side client; handshake ClientHandshake;
            own [$($own)+]; tokens [NoNewTokens];
            keys [ZeroRttSending<<$choices as StateMakerChoices>::Crypto>];
            $(watch [$watch] handshake [$($watch_op)?];)?
            $(extension [$order; $($extension)+];
                writer_extension [$($writer_extension)*]; retained [$($retained)+];
                contributions [$($contributions)*];)?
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
                    (), NoAdditionalFeedback,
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
                    NoAdditionalFeedback,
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
            side $side; handshake [];
            owner [
                manual_calls::DriverPart<Part, $choices, $protocol, FormalLayout<
                    $q, $($own)+, $($tokens)+, $($early)+,
                    (), ReceiveCapability, SendPathCapability, AckCapability, GatherAllDriverContents, ManualCalls,
                    $($retained)+,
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
            owner [$($owner)+]; own [$($own)+]; tokens [$($tokens)+];
        }
        $crate::__v1_part_loans! {
            for $q; FrameDispatchCapability, FrameDispatchLoan;
            family [FrameReceivers];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])* $(, [$($wire)+])*];
            use dispatch;
        }
        $crate::__v1_part_loans! {
            for $q; FrameFeedbackCapability, FrameFeedbackLoan;
            family [FrameFeedback];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])* $(, [$($wire)+])*];
            use dispatch;
        }
        $crate::__v1_part_loans! {
            for $q; WriteParametersCapability, WriteParametersLoan;
            family [LocalParameterWriters];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])*];
            use each;
        }
        $crate::__v1_part_loans! {
            for $q; ResumeParametersCapability, ResumeParametersLoan;
            family [LocalParameterResumers];
            parts [$([$($before)+],)* [$($owner)+] $(, [$($after)+])*];
            use each;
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
            for [$q, $protocol];
            parts [$([$($before)+],)* [$($owner)+], $([$($after)+],)* $([$extra],)* [::nitori_driver_timer::Part<$q>]];
        }
        $crate::__v1_native_layout! {
            impl for $q, $choices, $protocol, $clock, $link_key;
            parts [$($($before)+,)* $($owner)+, $($($after)+,)* $($extra,)* ::nitori_driver_timer::Part<$q>];
            $(contributions [$($contributions)*];)?
            scoped { $($scoped)* }
        }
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
        owner [$($owner:tt)+]; own [$($own:tt)+]; tokens [NoNewTokens];
    ) => {
        $crate::__v1_client_handshake! {
            $handshake; for [$q, $choices, $protocol]; owner [$($owner)+]; side [$($own)+];
            $(op [$op];)?
        }
    };
    (
        @bind $handshake:ident; op [$($op:ty)?]; side server;
        for [$q:ident, $choices:ident, $protocol:ident];
        owner [$($owner:tt)+]; own [HandshakeDoneSource]; tokens [$($tokens:tt)+];
    ) => {
        $crate::__v1_server_handshake! {
            $handshake; for [$q, $choices, $protocol]; owner [$($owner)+]; tokens [$($tokens)+];
            $(op [$op];)?
        }
    };
}
