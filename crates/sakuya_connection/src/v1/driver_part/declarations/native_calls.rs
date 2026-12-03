/// Bind the native handshake, receive, and send phases to one formal owner.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_native_calls {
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
        extra_parts [$($extra:ident),*];
        scoped { $($scoped:tt)* }
    ) => {
        $crate::__v1_native_calls! {
            @declare for [$q, $choices, $protocol, $clock, $link_key];
            side server; handshake ServerHandshake;
            own [HandshakeDoneSource]; tokens [$($tokens)+];
            keys [ZeroRttReceiving<<$choices as StateMakerChoices>::Crypto, InstantOf<$choices>>];
            $(watch [$watch] handshake [$($watch_op)?];)?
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
            @owner for [$q, $choices, $protocol, $clock, $link_key];
            side $side; handshake [$handshake];
            owner [
                DriverPart<Part, $choices, $protocol, FormalLayout<
                    $q, $($own)+, $($tokens)+, $($early)+,
                    $handshake, ReceiveCapability, SendPathCapability, AckCapability, GatherAllDriverContents,
                >>
            ];
            own [$($own)+]; tokens [$($tokens)+]; keys [$($early)+];
            extra_parts [$($extra),*]; empty_writers [];
            plan [];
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
            @owner for [$q, $choices, $protocol, $clock, $link_key];
            side $side; handshake [$($watch_op)?];
            owner [
                manual_calls::DriverPart<Part, $choices, $protocol, FormalLayout<
                    $q, $($own)+, $($tokens)+, $($early)+,
                    (), ReceiveCapability, SendPathCapability, AckCapability, GatherAllDriverContents, ManualCalls,
                >>
            ];
            own [$($own)+]; tokens [$($tokens)+]; keys [$($early)+];
            extra_parts [WatchDriver $(, $extra)*]; empty_writers [$watch];
            plan [RunLinkPathSend];
            scoped { $($scoped)* }
        }
    };
    (
        @owner for [$q:ident, $choices:ident, $protocol:ident, $clock:ident, $link_key:ident];
        side $side:ident; handshake [$($handshake:tt)*]; owner [$($owner:tt)+];
        own [$($own:tt)+]; tokens [$($tokens:tt)+]; keys [$($early:tt)+];
        extra_parts [$($extra:ident),*]; empty_writers [$($writer:ty),*];
        plan [$($plan:ident)?];
        scoped { $($scoped:tt)* }
    ) => {
        $crate::__v1_native_calls! {
            @handshake [$($handshake)*]; side $side; for [$q, $choices, $protocol];
            owner [$($owner)+]; own [$($own)+]; tokens [$($tokens)+];
        }
        $crate::__v1_declared_ack! {
            AckCapability;
            owner [$($owner)+]; own [$($own)+]; tokens [$($tokens)+];
            delay [$crate::v1::ack::driver::AckDelayExponentIndex<$protocol>];
        }
        $crate::__v1_declared_migration! {
            ReceiveMigration; tokens [$($tokens)+];
        }
        $crate::__v1_declared_receive! {
            ReceiveCapability;
            owner [$($owner)+]; side [$($own)+]; keys [$($early)+];
            frames [ReceiveFrames<$choices, $protocol, $($own)+, AckCapability>];
            feedback [ReturnFrameFeedback<$choices, $protocol, $q, $($own)+, $($tokens)+>];
            migration [ReceiveMigration];
        }
        $crate::__v1_link_sender! {
            [$q], [$choices], [$protocol], [$($owner)+], [$($own)+], [$($tokens)+], [$($early)+];
            empty_content [$($extra),*]; empty_writers [$($writer),*];
            $(plan [$plan];)?
        }
        $crate::__v1_gather_driver_contents! {
            for [$q, $protocol];
            parts [[$($owner)+], $([$extra],)* [::nitori_driver_timer::Part<$q>]];
        }
        $crate::__v1_native_layout! {
            impl for $q, $choices, $protocol, $clock, $link_key;
            parts [$($owner)+, $($extra,)* ::nitori_driver_timer::Part<$q>];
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
