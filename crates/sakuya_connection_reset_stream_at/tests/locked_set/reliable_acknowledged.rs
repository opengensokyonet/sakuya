//! Waiting for the reliable part of a stream and the frame that ends it to be
//! acknowledged.

use sakuya_connection::v1::application_handles::stream::LocalSend as _;
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Wake, Waker},
};

use sakuya_connection::v1::application_handles::stream::SendConfirmation;
use sakuya_stream_reset_stream_at::send::ConfirmedResetAt;
use sakuya_stream_v1::{connection::LayerEnd, send::ConfirmedEnd};
use sakuya_wire_v1::frame::stop_sending::StopSendingFrame;

use super::*;

const DATA: StreamIntentKey = StreamIntentKey::Stream(StreamId::from_var_int(VarInt::from_u32(1)));
const RESET: StreamIntentKey =
    StreamIntentKey::ResetStream(StreamId::from_var_int(VarInt::from_u32(1)));

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// One wait for the reliable part of stream 1.
#[derive(Default)]
struct Waiting {
    wakes: Arc<Wakes>,
}

impl Waiting {
    fn poll(
        &mut self,
        writer: &mut Writer,
    ) -> Poll<Result<ConfirmedEnd<ConfirmedResetAt>, LayerEndedError<()>>> {
        let waker = Waker::from(Arc::clone(&self.wakes));
        writer
            .share
            .poll_confirmed(&mut Context::from_waker(&waker))
            .map_ok(|c| c.end)
    }

    /// Whether it was woken since this was last asked.
    fn woken(&self) -> bool {
        self.wakes.0.swap(0, Ordering::SeqCst) > 0
    }
}

fn code() -> ApplicationErrorCode {
    ApplicationErrorCode::new(v(3))
}

fn reset_at(writer: &mut Writer, reliable: u32) {
    writer
        .reset_at(code(), v(reliable))
        .expect("the reset is taken");
}

fn data_delivered(set: &mut ReliableSet, len: usize, fin: bool) {
    lent(set).on_frame_delivered(
        &mut publisher(),
        StreamSetFrameSummary::Stream(StreamSummary {
            stream_id: id(1),
            offset: v(0),
            len,
            fin,
        }),
    );
}

fn reset_delivered(set: &mut ReliableSet, summary: ResetStreamSummary) {
    lent(set).on_frame_delivered(
        &mut publisher(),
        StreamSetFrameSummary::ResetStream(summary),
    );
}

/// A stream whose ten bytes are in flight, with a wait that began while it was
/// open.
fn in_flight() -> (ReliableSet, (Writer, Reader), Waiting) {
    let mut set = reliable_client_set(true);
    let (mut writer, reader) = written_peer_stream(&mut set, 10);
    written(&mut set, DATA, 100);
    let mut waiting = Waiting::default();
    assert!(waiting.poll(&mut writer).is_pending());
    (set, (writer, reader), waiting)
}

#[test]
fn a_closed_stream_gives_its_final_size() {
    let (mut set, (mut writer, _reader), mut waiting) = in_flight();
    data_delivered(&mut set, 10, false);
    assert!(waiting.poll(&mut writer).is_pending(), "still open");
    writer.close().expect("open");
    written(&mut set, DATA, 100);
    assert!(waiting.poll(&mut writer).is_pending());
    waiting.woken();
    lent(&mut set).on_frame_delivered(
        &mut publisher(),
        StreamSetFrameSummary::Stream(StreamSummary {
            stream_id: id(1),
            offset: v(10),
            len: 0,
            fin: true,
        }),
    );
    assert!(waiting.woken());
    // the set reclaimed what it keeps of the direction, and the writer is
    // still held
    for _ in 0..2 {
        assert_eq!(
            waiting.poll(&mut writer),
            Poll::Ready(Ok(ConfirmedEnd::Fin))
        );
    }
}

#[test]
fn a_plain_reset_confirms_the_plain_code() {
    let (mut set, (mut writer, _reader), mut waiting) = in_flight();
    writer.reset(code()).expect("open");
    let reset = written_reset(&mut set, id(1));
    assert!(waiting.poll(&mut writer).is_pending());
    waiting.woken();
    reset_delivered(&mut set, reset);
    assert!(waiting.woken());
    assert_eq!(
        waiting.poll(&mut writer),
        Poll::Ready(Ok(ConfirmedEnd::Reset(ConfirmedResetAt::Plain(code()))))
    );
}

#[test]
fn a_reliable_reset_waits_for_its_frame_and_the_data_below_it() {
    let (mut set, (mut writer, _reader), mut waiting) = in_flight();
    reset_at(&mut writer, 6);
    let reset = written_reset(&mut set, id(1));
    reset_delivered(&mut set, reset);
    assert!(waiting.poll(&mut writer).is_pending(), "the data");
    waiting.woken();
    data_delivered(&mut set, 10, false);
    assert!(waiting.woken());
    assert_eq!(
        waiting.poll(&mut writer),
        Poll::Ready(Ok(ConfirmedEnd::Reset(ConfirmedResetAt::Reliable {
            code: code(),
            reliable_size: v(6)
        })))
    );
}

/// The size is the one in effect at the end, whether the application lowered
/// it or the answer to STOP_SENDING did.
#[test]
fn a_lowered_reliable_size_is_waited_for_instead() {
    let by_the_application: fn(&mut ReliableSet, &mut Writer) -> u32 = |_, writer| {
        reset_at(writer, 2);
        2
    };
    let by_stop_sending: fn(&mut ReliableSet, &mut Writer) -> u32 = |set, _| {
        let stop = StopSendingFrame::new(field(1), VarIntField::shortest(code()));
        lent(set)
            .on_stop_sending(&mut publisher(), stop)
            .expect("taken");
        0
    };
    for lower in [by_the_application, by_stop_sending] {
        let (mut set, (mut writer, _reader), mut waiting) = in_flight();
        reset_at(&mut writer, 6);
        let reset = written_reset(&mut set, id(1));
        assert!(waiting.poll(&mut writer).is_pending());
        waiting.woken();
        let lowered = lower(&mut set, &mut writer);
        let replacement = written_reset(&mut set, id(1));
        data_delivered(&mut set, 10, false);
        // the frame with the earlier size settles nothing
        reset_delivered(&mut set, reset);
        assert!(waiting.poll(&mut writer).is_pending());
        waiting.woken();
        reset_delivered(&mut set, replacement);
        assert!(waiting.woken());
        assert_eq!(
            waiting.poll(&mut writer),
            Poll::Ready(Ok(ConfirmedEnd::Reset(ConfirmedResetAt::Reliable {
                code: code(),
                reliable_size: v(lowered)
            })))
        );
    }
}

/// The layer's end and the driver's panic wake a wait that began after the
/// stream was reset, too.
#[test]
fn the_end_of_the_layer_ends_the_wait() {
    let ended: fn(&mut ReliableSet) =
        |set| lent(set).layer_ended(&mut publisher(), LayerEnd::ZeroRttRejected);
    let panicked: fn(&mut ReliableSet) = |set| lent(set).driver_panicked(LayerEnd::ZeroRttRejected);
    for end in [ended, panicked] {
        for reset in [false, true] {
            let (mut set, (mut writer, _reader), mut waiting) = in_flight();
            if reset {
                reset_at(&mut writer, 6);
                assert!(waiting.poll(&mut writer).is_pending());
            }
            waiting.woken();
            end(&mut set);
            assert!(waiting.woken(), "reset: {reset}");
            assert!(matches!(waiting.poll(&mut writer), Poll::Ready(Err(_))));
        }
    }
}

#[test]
fn dropping_the_wait_withdraws_it() {
    let (_set, (mut writer, _reader), waiting) = in_flight();
    let Waiting { wakes } = waiting;
    assert_eq!(Arc::strong_count(&wakes), 2);
    writer.withdraw_send_wait();
    assert_eq!(Arc::strong_count(&wakes), 1, "nothing keeps the waker");
}

mod fin_after_reset {
    use core::future::Future as _;

    use sakuya_connection::{
        send_strategy::ranked::KeyIntentTicket,
        v1::{
            application_handles::{layer_call::LayerCall, stream_layer::ApplicationStreams},
            streams::owned::{OwnedStreamSet, OwnedStreamSetConfig},
        },
    };

    use super::{super::await_reset::Layer, *};

    macro_rules! follow_fin {
        ($layer:expr, $Set:ty, $Ij:ty, $sending:expr, $ack_first:expr) => {{
            let layer: Layer<$Set> = $layer;
            layer.data();
            let call = LayerCall::new(
                layer.clone(),
                <$Set as ApplicationStreams<Layer<$Set>, $Ij, role::Client>>::accept_bi(),
            );
            let Poll::Ready(Ok((mut writer, _reader))) = pin!(call).poll(&mut context()) else {
                panic!("the peer opened a stream");
            };
            let write = Pin::new(&mut writer).poll_write(
                &mut context(),
                &mut Bytes::from_static(&[7; 10]),
                &(),
            );
            assert!(matches!(write, Poll::Ready(Ok(_))));
            writer.close().unwrap();
            let send = |key| written(&mut *layer.0.borrow_mut(), key, 100);
            assert!(matches!(
                send(DATA).as_slice(),
                [Read::Stream {
                    len: 10,
                    fin: true,
                    ..
                }]
            ));
            writer.reset_at(code(), v(4)).unwrap();
            assert!(matches!(
                send(RESET).as_slice(),
                [Read::ResetStreamAt { .. }]
            ));
            let ack = || {
                <$Set as StreamSet<(), TestTypes, ReliableStreamResets>>::on_frame_delivered(
                    &mut *layer.0.borrow_mut(),
                    &mut publisher(),
                    StreamSetFrameSummary::Stream(StreamSummary {
                        stream_id: id(1),
                        offset: v(0),
                        len: 10,
                        fin: true,
                    }),
                );
            };
            if $ack_first {
                ack();
            }
            let waiting = Waiting::default();
            let waker = Waker::from(Arc::clone(&waiting.wakes));
            assert!(
                writer
                    .poll_confirmed(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            assert_eq!($sending.get(), Some(SendStreamState::DataSent));
            let stop = Arc::new(Wakes::default());
            let stop_waker = Waker::from(stop.clone());
            assert!(
                writer
                    .poll_stopped(&mut Context::from_waker(&stop_waker))
                    .is_pending()
            );
            writer.reset(code()).unwrap();
            assert_eq!(
                waiting.wakes.0.load(Ordering::SeqCst),
                usize::from($ack_first)
            );
            assert_eq!(stop.0.load(Ordering::SeqCst), usize::from($ack_first));
            if !$ack_first {
                assert!(matches!(send(RESET).as_slice(), [Read::ResetStream { .. }]));
                assert_eq!($sending.get(), Some(SendStreamState::ResetSent));
                ack();
            }
            assert_eq!(waiting.wakes.0.load(Ordering::SeqCst), 1);
            assert_eq!(stop.0.load(Ordering::SeqCst), 1);
            drop((waker, stop_waker));
            assert_eq!(Arc::strong_count(&waiting.wakes), 1);
            assert_eq!(Arc::strong_count(&stop), 1);
            assert_eq!(writer.poll_stopped(&mut context()), Poll::Ready(Ok(None)));
            assert_eq!($sending.get(), Some(SendStreamState::DataRecvd));
            assert_eq!(
                pin!(writer.confirmation()).poll(&mut context()),
                Poll::Ready(Ok(SendConfirmation {
                    final_size: v(10),
                    end: ConfirmedEnd::Fin
                }))
            );
            assert!(send(RESET).is_empty());
        }};
    }

    #[test]
    fn a_plain_reset_can_use_full_delivery_after_a_reliable_reset_locked() {
        for ack_first in [true, false] {
            let sending = SendingState::default();
            let layer = Layer::new(
                LockedStreamSetConfig::default(),
                sending.clone(),
                TestPublish,
            );
            follow_fin!(layer, ReliableSet, (), sending, ack_first);
        }
    }

    #[test]
    fn a_plain_reset_can_use_full_delivery_after_a_reliable_reset_owned() {
        type Set = OwnedStreamSet<(), KeyIntentTicket, ReliableStreamResets, Urgency, SendingState>;
        for ack_first in [true, false] {
            let sending = SendingState::default();
            let layer = Layer::new(OwnedStreamSetConfig::default(), sending.clone(), ());
            follow_fin!(layer, Set, _, sending, ack_first);
        }
    }
}

mod replaced_reset {
    use core::future::Future as _;

    use sakuya_connection::{
        send_strategy::ranked::KeyIntentTicket,
        v1::{
            application_handles::{layer_call::LayerLender, stream_layer::ApplicationStreams},
            streams::owned::{OwnedStreamSet, OwnedStreamSetConfig},
        },
    };

    use super::{super::await_reset::Layer, *};

    type Owned = OwnedStreamSet<(), KeyIntentTicket, ReliableStreamResets, Urgency, SendingState>;

    enum OldFeedback {
        Acknowledged,
        Lost,
    }

    /// The first local unidirectional stream has no receiving part to
    /// delay reclamation. Both resets abandon the same byte without a FIN.
    macro_rules! replace_zero_prefix {
        ($Set:ty, $Ij:ty, $config:expr, $intake:expr, $feedback:expr) => {{
            let sending = SendingState::default();
            let layer = Layer::<$Set>::new($config, sending.clone(), $intake);
            let opened = layer.with(|set, publish| {
                <$Set as ApplicationStreams<Layer<$Set>, $Ij, role::Client>>::try_open_uni(
                    set, publish, &layer,
                )
            });
            let Ok(Ok(mut writer)) = opened else {
                panic!("the peer grants unidirectional streams");
            };
            let stream = writer.stream_id();
            let write = Pin::new(&mut writer).poll_write(
                &mut context(),
                &mut Bytes::from_static(&[7]),
                &(),
            );
            assert!(matches!(write, Poll::Ready(Ok(_))));
            let send = |key| written(&mut *layer.0.borrow_mut(), key, 100);
            assert_eq!(
                send(StreamIntentKey::Stream(stream)),
                [Read::Stream {
                    stream,
                    offset: v(0),
                    len: 1,
                    fin: false
                }]
            );

            let reset = || written_reset(&mut *layer.0.borrow_mut(), stream);
            writer.reset_at(code(), v(0)).unwrap();
            let old = reset();
            assert_eq!(old.acknowledged_state, SendTerminalState::DataRecvd);
            assert_eq!(old.final_size, v(1));
            assert_eq!(old.reliable_size, v(0));
            writer.reset(code()).unwrap();
            let plain = reset();
            assert_eq!(plain.acknowledged_state, SendTerminalState::ResetRecvd);
            assert_eq!(plain.final_size, old.final_size);
            assert_eq!(plain.reliable_size, old.reliable_size);
            assert_eq!(sending.get(), Some(SendStreamState::ResetSent));

            let delivered = |summary| {
                <$Set as StreamSet<(), TestTypes, ReliableStreamResets>>::on_frame_delivered(
                    &mut *layer.0.borrow_mut(),
                    &mut publisher(),
                    StreamSetFrameSummary::ResetStream(summary),
                );
            };
            let lost = |summary| {
                <$Set as StreamSet<(), TestTypes, ReliableStreamResets>>::on_frame_lost(
                    &mut *layer.0.borrow_mut(),
                    &mut publisher(),
                    StreamSetFrameSummary::ResetStream(summary),
                );
            };
            match $feedback {
                OldFeedback::Acknowledged => delivered(old),
                OldFeedback::Lost => lost(old),
            }
            assert_eq!(sending.get(), Some(SendStreamState::ResetSent));
            assert!(!sending.reclaimed());
            assert!(
                pin!(writer.confirmation())
                    .poll(&mut context())
                    .is_pending()
            );
            assert!(send(StreamIntentKey::ResetStream(stream)).is_empty());

            lost(plain);
            let retry = reset();
            assert_eq!(retry, plain);
            assert_eq!(sending.get(), Some(SendStreamState::ResetSent));
            delivered(retry);
            assert_eq!(sending.get(), Some(SendStreamState::ResetRecvd));
            assert!(sending.reclaimed());
            assert_eq!(
                pin!(writer.confirmation()).poll(&mut context()),
                Poll::Ready(Ok(SendConfirmation {
                    final_size: v(1),
                    end: ConfirmedEnd::Reset(ConfirmedResetAt::Plain(code()))
                }))
            );
        }};
    }

    #[test]
    fn acknowledging_reset_at_zero_does_not_acknowledge_the_plain_reset_locked() {
        replace_zero_prefix!(
            ReliableSet,
            (),
            LockedStreamSetConfig::default(),
            TestPublish,
            OldFeedback::Acknowledged
        );
    }

    #[test]
    fn acknowledging_reset_at_zero_does_not_acknowledge_the_plain_reset_owned() {
        replace_zero_prefix!(
            Owned,
            _,
            OwnedStreamSetConfig::default(),
            (),
            OldFeedback::Acknowledged
        );
    }

    #[test]
    fn losing_reset_at_zero_does_not_repeat_the_plain_reset_locked() {
        replace_zero_prefix!(
            ReliableSet,
            (),
            LockedStreamSetConfig::default(),
            TestPublish,
            OldFeedback::Lost
        );
    }

    #[test]
    fn losing_reset_at_zero_does_not_repeat_the_plain_reset_owned() {
        replace_zero_prefix!(
            Owned,
            _,
            OwnedStreamSetConfig::default(),
            (),
            OldFeedback::Lost
        );
    }
}
