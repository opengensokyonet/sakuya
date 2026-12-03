// Shared declaration of the native v1 client test layouts.

macro_rules! formal_client {
    (connector [$($connector:tt)+]; scoped { $($scoped:tt)* }) => {
        formal_client! {
            @owner
            [
                DriverPart<Part, Choices, Protocol, FormalLayout<
                    Q, ClientOnlyState<common::TestTokenSink, ContinueOnRetry, $($connector)+>,
                    NoNewTokens, ZeroRttSending<<Choices as StateMakerChoices>::Crypto>,
                    ClientHandshake, ReceiveCapability, SendPathCapability, AckCapability, GatherAllDriverContents,
                >>
            ];
            side [ClientOnlyState<common::TestTokenSink, ContinueOnRetry, $($connector)+>];
            scoped { $($scoped)* }
        }
    };

    (@owner [$($owner:tt)+]; side [$($own:tt)+]; scoped { $($scoped:tt)* }) => {
        use nitori_driver::{
            capability::Capability,
            composition,
            driver::child_key_step,
            need::{EmptyPos, Members as _},
            nitori_hetero::list_pat,
            structure::KeyRoute,
        };
        use sakuya_connection::{
            share::PathKey,
            v1::{
                feedback::{
                    ReturnFrameFeedback, ReturnSurvivingFeedback,
                    __nitori_Capability_ReturnSurvivingFeedback,
                    __nitori_Contribute_ReturnFrameFeedback,
                },
                driver_declarations::*,
            },
        };

        type Root = kind::Connection<Choices, Protocol>;
        type Path = kind::LogicalPath<Choices, Protocol>;
        type Link = kind::LinkPath<Choices, Protocol>;
        type Recovery = kind::Recovery<Choices, Protocol>;

        sakuya_connection::__v1_client_handshake! {
            ClientHandshake; owner [$($owner)+]; side [$($own)+];
        }
        sakuya_connection::__v1_declared_ack! {
            AckCapability;
            owner [$($owner)+];
            own [$($own)+];
            tokens [NoNewTokens];
            delay [sakuya_connection::v1::ack::driver::AckDelayExponentIndex<Protocol>];
        }
        sakuya_connection::__v1_declared_migration! {
            ReceiveMigration; tokens [NoNewTokens];
        }
        sakuya_connection::__v1_declared_receive! {
            ReceiveCapability;
            owner [$($owner)+];
            side [$($own)+];
            keys [ZeroRttSending<<Choices as StateMakerChoices>::Crypto>];
            frames [ReceiveFrames<Choices, Protocol, $($own)+, AckCapability>];
            feedback [ReturnFrameFeedback<Choices, Protocol, Q, $($own)+, NoNewTokens>];
            migration [ReceiveMigration];
        }
        sakuya_connection::__v1_link_sender! {
            [Q], [Choices], [Protocol], [$($owner)+],
            [$($own)+], [NoNewTokens], [ZeroRttSending<<Choices as StateMakerChoices>::Crypto>],
        }

        fn below_link_path<K>(
            from: &KeyRoute<Root>,
            below: KeyAddress<Link, K>,
        ) -> KeyAddress<Root, K> {
            let path = child_key_step::<Root, Path, _>(from)
                .expect("the borrow origin must be below a logical path");
            let link = child_key_step::<Path, Link, _>(path.below)
                .expect("the borrow origin must be at or below a link path");
            KeyAddress::below::<Path, _, _>(
                *path.key,
                KeyAddress::below::<Link, _, _>(link.key.clone(), below),
            )
        }

        sakuya_connection::__v1_gather_driver_contents! {
            for [Q, Protocol];
            parts [[$($owner)+], [nitori_driver_timer::Part<Q>]];
        }

        composition! {
            impl for Q: kind::Connection<Choices, Protocol>, TestClock, ConnectionPriority;
            parts [$($owner)+, nitori_driver_timer::Part<Q>];
            views {
                pub RootView for kind::Connection<Choices, Protocol>;
                pub EstablishedView for kind::Established<Choices, Protocol>
                    under kind::Connection<Choices, Protocol>;
                pub EntryView for kind::LinkEntry<Choices, Protocol>
                    under kind::Connection<Choices, Protocol> key TestLinkId;
                pub PathView for kind::LogicalPath<Choices, Protocol>
                    under kind::Connection<Choices, Protocol> key PathKey<Protocol>;
                pub LinkView for kind::LinkPath<Choices, Protocol>
                    under kind::LogicalPath<Choices, Protocol> key TestLinkId;
                pub RecoveryView for kind::Recovery<Choices, Protocol>
                    under kind::LinkPath<Choices, Protocol>;
            }
            handlers [
                kind::Connection<Choices, Protocol>: kind::Connection<Choices, Protocol>,
                kind::LogicalPath<Choices, Protocol>: kind::LogicalPath<Choices, Protocol>,
                kind::LinkPath<Choices, Protocol>: kind::LinkPath<Choices, Protocol>,
            ];
            locators {
                [LinkClone<<Choices as ConnectionChoices>::Link>]
                    on [kind::LinkEntry<Choices, Protocol>] =>
                    |_, from| kind::link_entry_at::<Choices, Protocol>(from);
                [HandshakeConfirmation] on [kind::Connection<Choices, Protocol>] =>
                    |_, _| KeyAddress::<Root, Root>::here();
                [PacketNumbers] on [kind::LogicalPath<Choices, Protocol>] => |_, from| {
                    let path = child_key_step::<Root, Path, _>(from)
                        .expect(
                            "the borrow origin must be at or below a logical path for PacketNumbers",
                        );
                    KeyAddress::<Root, Root>::child::<Path, _>(*path.key)
                };
                [LinkPathRole<InstantOf<Choices>>] on [kind::LinkPath<Choices, Protocol>] =>
                    |_, from| below_link_path(from, KeyAddress::here());
                [RecoveryRtt<RttOf<Choices, Protocol>>] on [kind::Recovery<Choices, Protocol>] =>
                    |_, from| below_link_path(from, KeyAddress::child::<Recovery, _>(()));
            }
            scoped { $($scoped)* }
        }

        sakuya_connection::__v1_check_in_place_loss_feedback!(Q, Choices, Protocol);
    };
}
