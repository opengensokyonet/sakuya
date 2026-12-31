//! Stream exchanges and the waits to open and accept over the locked stream
//! set.
#![recursion_limit = "512"]

use common::{TestClock, TestLink, TestReceiver};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_hetero::list;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionComposition,
    send_strategy::ranked::RankedSendStrategy,
    share::SoleLogicalPath,
    v1::{self, retry::ContinueOnRetry, streams::locked::LockedStreamSetFamily},
};
use sakuya_test_support::common;

#[path = "common/handshake_native.rs"]
mod fixtures;
use fixtures::{ClientConfiguration, ServerConfiguration};

#[path = "handshake/driver_panic.rs"]
mod driver_panic;
#[path = "handshake/layer_call.rs"]
mod layer_call;
#[path = "handshake/locked_streams.rs"]
mod locked_streams;
#[allow(
    dead_code,
    reason = "the locked-stream tests use a subset of the handshake fixture"
)]
#[path = "handshake/loopback.rs"]
mod loopback;
#[path = "handshake/open_waiters.rs"]
mod open_waiters;
#[path = "handshake/reaction_panic.rs"]
mod reaction_panic;
#[path = "handshake/stream_ends.rs"]
mod stream_ends;
#[path = "handshake/stream_io.rs"]
mod stream_io;
#[path = "handshake/stream_results.rs"]
mod stream_results;
#[path = "handshake/streams.rs"]
mod streams;

#[global_allocator]
static ALLOCATOR: sakuya_test_support::measure::CountingAllocator =
    sakuya_test_support::measure::CountingAllocator;

include!("common/choices.rs");
choices!(
    pub ClientChoices,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>,
    LockedStreamSetFamily
);
choices!(
    pub ServerChoices,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    common::events::RecordingEvents,
    RankedSendStrategy<I>,
    LockedStreamSetFamily
);

struct Mine;
sakuya_connection::composition!(impl for Mine: ServerChoices => sakuya_v1_test_server);

type Parts = sakuya_wire::parts::List![v1::Part];
use locked_streams::ClientDriver;
type ServerDriver = Mine;

fn new_client(
    args: v1::ConnectionArgs<ClientChoices, Parts>,
    link: TestLink,
) -> sakuya_connection::v1::handshake::Started<ClientDriver> {
    let (start, args) = args.into_driver_inputs();
    sakuya_connection::connection_driver::Connection::start(
        TestClock,
        list![start],
        list![args, (), ()],
        SoleLogicalPath,
        link,
    )
}

fn new_server(
    args: v1::ConnectionArgs<ServerChoices, Parts>,
    link: TestLink,
) -> sakuya_connection::v1::handshake::Started<ServerDriver> {
    <Mine as ConnectionComposition>::connection(TestClock, list![args], SoleLogicalPath, link)
}

mod composition_hygiene {
    use super::*;
    use core::marker::PhantomData;

    struct GenericServerChoices<Tag>(PhantomData<fn() -> Tag>);

    impl<Tag: 'static> ConnectionChoices for GenericServerChoices<Tag> {
        type Clock = <ServerChoices as ConnectionChoices>::Clock;
        type Link = <ServerChoices as ConnectionChoices>::Link;
    }

    impl<Tag: 'static> v1::common_choices::V1Choices for GenericServerChoices<Tag> {
        type Side = <ServerChoices as v1::common_choices::V1Choices>::Side;
        type Host = Self;
    }

    impl<Tag: 'static> v1::state_choices::StateMakerChoices for GenericServerChoices<Tag> {
        type Crypto = <ServerChoices as v1::state_choices::StateMakerChoices>::Crypto;
        type ResetTokenRegistry =
            <ServerChoices as v1::state_choices::StateMakerChoices>::ResetTokenRegistry;
        type ConnectionIdIssuer =
            <ServerChoices as v1::state_choices::StateMakerChoices>::ConnectionIdIssuer;
    }

    impl<Tag: 'static> v1::MakerChoices for GenericServerChoices<Tag> {
        type Receiver = <ServerChoices as v1::MakerChoices>::Receiver;
    }

    impl<Tag: 'static> v1::common_choices::CommonHostChoices<GenericServerChoices<Tag>>
        for GenericServerChoices<Tag>
    {
        type ApplicationError = <ServerChoices as v1::common_choices::CommonHostChoices<
            ServerChoices,
        >>::ApplicationError;
        type SendStrategy<I: sakuya_connection::send_strategy::SendStrategyTypes> =
            <ServerChoices as v1::common_choices::CommonHostChoices<ServerChoices>>::SendStrategy<
                I,
            >;
        type ImmediateClosePolicy = <ServerChoices as v1::common_choices::CommonHostChoices<
            ServerChoices,
        >>::ImmediateClosePolicy;
        type Events<L> =
            <ServerChoices as v1::common_choices::CommonHostChoices<ServerChoices>>::Events<L>;
        type Streams =
            <ServerChoices as v1::common_choices::CommonHostChoices<ServerChoices>>::Streams;
    }

    impl<Tag: 'static> v1::state_choices::StateHostChoices<GenericServerChoices<Tag>>
        for GenericServerChoices<Tag>
    {
        type CryptoSendBuffer =
            <ServerChoices as v1::state_choices::StateHostChoices<ServerChoices>>::CryptoSendBuffer;
        type NoViablePathPolicy<K: sakuya_connection::layer::LogicalPathKey> =
            <ServerChoices as v1::state_choices::StateHostChoices<ServerChoices>>::NoViablePathPolicy<
                K,
            >;
        type ConnectionIdFactory = <ServerChoices as v1::state_choices::StateHostChoices<
            ServerChoices,
        >>::ConnectionIdFactory;
        type MigrationPolicy =
            <ServerChoices as v1::state_choices::StateHostChoices<ServerChoices>>::MigrationPolicy;
    }

    struct Target;
    sakuya_connection::composition!(impl for Target: GenericServerChoices<()> => ::sakuya_v1_test_server);

    mod inline_target {
        use super::*;
        struct Target;
        sakuya_connection::composition!(
            impl for Target: server GenericServerChoices<u8>, [v1::Part]
        );

        pub(super) fn assert_compiles() {
            fn check<C: ConnectionComposition>() {}
            check::<Target>();
        }
    }

    #[test]
    fn composition_handles_target_shadowing_generic_choices_and_leading_colon_path() {
        fn check<C: ConnectionComposition<Choices = GenericServerChoices<()>>>() {}
        check::<Target>();
        inline_target::assert_compiles();
    }
}
