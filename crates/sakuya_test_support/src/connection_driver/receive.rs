use std::cell::Cell;

use nitori_driver::{
    component::Part,
    id::Numbered,
    need::{Pos, Ref, View},
    nitori_hetero::{List, list_pat},
    react::{Reaction, ReactsTo},
    structure::Share,
};
use sakuya_connection::v1::{
    CloseCauseOf,
    close::CloseReasonRecord,
    component_events::{CloseReasonWritten, HandshakeConfirmed},
    confirmation::HandshakeConfirmation,
    events::{EventInitiator, StreamStateChange},
};
use sakuya_stream_v1::{connection::CloseReason, receive::ReceiveStreamState};
use sakuya_wire_v1::{role::Role, stream_id::StreamId};

use super::{ClientChoices, ClientRoot, Parts};
use crate::common::events;

/// Runs the receive observations that a test has enabled.
#[derive(Numbered)]
pub struct ObserveReceive;

impl<L> Part<L> for ObserveReceive {
    type Args = ();
    type Shares = List![
        Share<ClientRoot, List![], List![], List![
            ReactsTo<HandshakeConfirmed, ObserveConfirmation>,
            ReactsTo<CloseReasonWritten, ObserveCloseBeforeStream>,
        ]>,
    ];
}

macro_rules! observe_receive_share {
    (operations [$($callback:tt)+] ($($state:tt)*) ($view:ty)) => {
        $($callback)+! {
            $($state)* => [
                call [$crate::connection_driver::receive::ObserveConfirmation] [ObserveConfirmationLoan]
                    needs [<$crate::connection_driver::receive::ObserveConfirmation as
                        ::nitori_driver::react::Reaction<::sakuya_connection::v1::component_events::HandshakeConfirmed>>::Needs]
                    on [$crate::connection_driver::ClientRoot] from [$view] {
                        borrow ObserveConfirmationFields {
                            ref handshake_confirmation: ::sakuya_connection::v1::confirmation::HandshakeConfirmation,
                        }
                    }
                call [$crate::connection_driver::receive::ObserveCloseBeforeStream] [ObserveCloseLoan]
                    needs [<$crate::connection_driver::receive::ObserveCloseBeforeStream as
                        ::nitori_driver::react::Reaction<::sakuya_connection::v1::component_events::CloseReasonWritten>>::Needs]
                    on [$crate::connection_driver::ClientRoot] from [$view] output [list] {
                        borrow ObserveCloseInputs {
                            ref close_reason: $crate::connection_driver::receive::Reason,
                        }
                    }
            ]
        }
    };
    (reactions [$($callback:tt)+] ($($state:tt)*) (handshake_confirmed)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::connection_driver::receive::ObserveConfirmation]
                with [$crate::connection_driver::receive::ObserveConfirmation]
            ]
        }
    };
    (reactions [$($callback:tt)+] ($($state:tt)*) (close_reason_written)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::connection_driver::receive::ObserveCloseBeforeStream]
                with [$crate::connection_driver::receive::ObserveCloseBeforeStream]
            ]
        }
    };
    ([$($callback:tt)+] ($($state:tt)*) ()) => {
        $($callback)+! { $($state)* => [] }
    };
}
pub(super) use observe_receive_share;

#[derive(Clone, Copy)]
enum ConfirmationObservation {
    Disabled,
    CheckState,
    Count(usize),
}

thread_local! {
    static CONFIRMATIONS: Cell<ConfirmationObservation> = const { Cell::new(ConfirmationObservation::Disabled) };
    static STREAM_AFTER_CLOSE: Cell<Option<StreamId>> = const { Cell::new(None) };
}

/// Counts confirmation reactions while the observation is enabled.
pub struct ObserveConfirmation;

impl Reaction<HandshakeConfirmed> for ObserveConfirmation {
    type Needs = List![Ref<HandshakeConfirmation>];

    fn run<I: Pos>(list_pat![state]: View<'_, Self::Needs, I>, _: ()) {
        let observation = CONFIRMATIONS.get();
        if matches!(observation, ConfirmationObservation::Disabled) {
            return;
        }
        assert_eq!(*state, HandshakeConfirmation::Confirmed);
        if let ConfirmationObservation::Count(count) = observation {
            CONFIRMATIONS.set(ConfirmationObservation::Count(count + 1));
        }
    }
}

pub(super) type Reason = CloseReasonRecord<CloseCauseOf<ClientChoices, Parts>>;

/// Checks that the watched stream follows the peer close reaction.
pub struct ObserveCloseBeforeStream;

impl Reaction<CloseReasonWritten> for ObserveCloseBeforeStream {
    type Needs = List![Ref<Reason>];

    fn run<I: Pos>(list_pat![reason]: View<'_, Self::Needs, I>, _: ()) {
        if let Some(id) = STREAM_AFTER_CLOSE.take() {
            assert!(matches!(reason.reason(), Some(CloseReason::Peer(_))));
            assert!(!saw_complete_stream(id));
        }
    }
}

/// Check the state in every confirmation reaction on this thread.
pub fn check_confirmation_state() {
    CONFIRMATIONS.set(ConfirmationObservation::CheckState);
}

/// Also count confirmation reactions during the client's next polls.
pub fn count_confirmations() {
    CONFIRMATIONS.set(ConfirmationObservation::Count(0));
}

/// Read the count and continue checking the state in each reaction.
pub fn take_confirmation_count() -> Option<usize> {
    match CONFIRMATIONS.replace(ConfirmationObservation::CheckState) {
        ConfirmationObservation::Count(count) => Some(count),
        _ => None,
    }
}

/// Expect the peer's close to run before this stream's completion.
pub fn watch_close_before_stream(stream: StreamId) {
    STREAM_AFTER_CLOSE.set(Some(stream));
}

/// Read and disarm the stream watch. A close reaction consumes the watch.
pub fn take_watched_stream() -> Option<StreamId> {
    STREAM_AFTER_CLOSE.take()
}

/// Whether the client recorded remote completion of this stream.
pub fn saw_complete_stream(id: StreamId) -> bool {
    events::shared_recorded(Role::Client).iter().any(|event| {
        matches!(event, events::SharedRecorded::StreamState {
            stream_id,
            change: StreamStateChange::Receiving { new: Some(ReceiveStreamState::DataRecvd), .. },
            trigger: EventInitiator::Remote,
        } if *stream_id == id)
    })
}
