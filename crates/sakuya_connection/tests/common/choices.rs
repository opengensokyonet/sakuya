/// The choices `$name` of the side `$side`, whose receiver of the
/// connection's events is `$events`, with the send strategy `$strategy`
/// (by default the ranked one) and the stream sets `$streams` (by default
/// the owned ones). `no_viable_path = $policy` picks the policy for loss of
/// the last usable path (by default the one that closes).
macro_rules! choices {
    ($name:ident, $($args:tt)+) => {
        choices!(pub(crate) $name, $($args)+);
    };
    ($(#[$attr:meta])* $vis:vis $name:ident, $side:ty, $events:ty) => {
        choices!(
            $(#[$attr])* $vis $name,
            $side,
            $events,
            sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>
        );
    };
    ($(#[$attr:meta])* $vis:vis $name:ident, $side:ty, $events:ty, no_viable_path = $policy:ty) => {
        choices!(
            $(#[$attr])* $vis $name,
            $side,
            $events,
            sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>,
            sakuya_connection::v1::streams::owned::OwnedStreamSetFamily,
            sakuya_connection::v1::crypto::send::OffsetMapCryptoSendBuffer,
            $policy
        );
    };
    ($(#[$attr:meta])* $vis:vis $name:ident, $side:ty, $events:ty, $strategy:ty) => {
        choices!(
            $(#[$attr])* $vis $name,
            $side,
            $events,
            $strategy,
            sakuya_connection::v1::streams::owned::OwnedStreamSetFamily
        );
    };
    ($(#[$attr:meta])* $vis:vis $name:ident, $side:ty, $events:ty, $strategy:ty, $streams:ty) => {
        choices!(
            $(#[$attr])* $vis $name,
            $side,
            $events,
            $strategy,
            $streams,
            sakuya_connection::v1::crypto::send::OffsetMapCryptoSendBuffer
        );
    };
    ($(#[$attr:meta])* $vis:vis $name:ident, $side:ty, $events:ty, $strategy:ty, $streams:ty, $crypto_send:ty) => {
        choices!(
            $(#[$attr])* $vis $name,
            $side,
            $events,
            $strategy,
            $streams,
            $crypto_send,
            sakuya_connection::v1::path_availability::CloseWithoutPath
        );
    };
    ($(#[$attr:meta])* $vis:vis $name:ident, $side:ty, $events:ty, $strategy:ty, $streams:ty, $crypto_send:ty, $policy:ty) => {
        $(#[$attr])*
        /// Connection choices for the test peer.
        $vis struct $name;
        impl ConnectionChoices for $name {
            type Clock = TestClock;
            type Link = TestLink;
        }
        impl v1::common_choices::V1Choices for $name {
            type Side = $side;
            type Host = Self;
        }
        impl v1::state_choices::StateMakerChoices for $name {
            type Crypto = AwsLcBackend;
            type ResetTokenRegistry = common::TestResetTokenRegistry;
            type ConnectionIdIssuer = common::TestConnectionIdIssuer;
        }
        impl v1::MakerChoices for $name {
            type Receiver = TestReceiver;
        }
        impl v1::common_choices::CommonHostChoices<$name> for $name {
            type ApplicationError = common::AppClose;
            type SendStrategy<I: sakuya_connection::send_strategy::SendStrategyTypes> = $strategy;
            type ImmediateClosePolicy = common::TestImmediateClosePolicy;
            type Events<L> = $events;
            type Streams = $streams;
        }
        impl v1::state_choices::StateHostChoices<$name> for $name {
            type CryptoSendBuffer = $crypto_send;
            type NoViablePathPolicy<K: sakuya_connection::layer::LogicalPathKey> = $policy;
            type ConnectionIdFactory = common::TestConnectionIdFactory;
            type MigrationPolicy = common::TestMigrationPolicy;
        }
    };
}
