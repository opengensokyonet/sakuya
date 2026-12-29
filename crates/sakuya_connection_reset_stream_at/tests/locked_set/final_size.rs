//! The final size of a stream whose reset keeps a reliable part: how far the
//! peer still owes, and the final size of a reset that keeps one of this
//! side's.

use core::{future::Future as _, pin::pin};
use std::sync::atomic::Ordering;

use kasen_handshake::role;
use nitori_sync::{IntoShared, LocalShare};
use sakuya_connection::{
    send_strategy::ranked::KeyIntentTicket,
    v1::{
        application_handles::{
            layer_call::{LayerCall, LayerLender},
            stream::{LocalSend, PeerEnd, PeerReceive, ResetWhen},
            stream_layer::ApplicationStreams,
        },
        events::NoEvents,
        streams::owned::{OwnedStreamSet, OwnedStreamSetConfig},
    },
};
use sakuya_stream_v1::send_options::{SendOptions, urgency::Urgency};

use super::{
    await_reset::{Layer, Wakes},
    *,
};

/// Ten bytes written through `writer`.
fn write_ten<W>(writer: &mut W, options: &SendOptions<Urgency, AnyActiveLinkPath>)
where
    W: Unpin
        + nitori_io::PollWriteExt<
            SendOptions<Urgency, AnyActiveLinkPath>,
            Family: nitori_io::Write<SendOptions<Urgency, AnyActiveLinkPath>>,
        >,
{
    let written = core::pin::Pin::new(writer).poll_write(
        &mut context(),
        &mut Bytes::from_static(&[1; 10]),
        options,
    );
    assert!(matches!(written,Poll::Ready(Ok(Some(segment))) if segment.count.get()==10));
}

/// The wait for the peer's end gives the reliable size as what it still owes,
/// and is woken as the peer lowers it; then this side's reset at four bytes
/// fixes the final size of the sending.
macro_rules! the_owed_end_follows_the_reliable_size {
    ($layer:expr, $Set:ty, $Ij:ty) => {{
        let layer: Layer<$Set> = $layer;
        layer.data();
        let accept = LayerCall::new(
            layer.clone(),
            <$Set as ApplicationStreams<Layer<$Set>, $Ij, role::Client>>::accept_bi(),
        );
        let Poll::Ready(Ok((_writer, reader))) = pin!(accept).poll(&mut context()) else {
            panic!("the peer opened a stream");
        };
        let mut reader = IntoShared::<LocalShare>::into_shared(reader);
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        let woken = || wakes.0.load(Ordering::SeqCst);

        assert!(reader.poll_peer_end(&mut cx).is_pending());
        let mut narrower = reader.clone();
        let narrow_wakes = Arc::new(Wakes::default());
        let narrow_task = Waker::from(narrow_wakes.clone());
        assert!(narrower
            .poll_peer_reset(&mut Context::from_waker(&narrow_task), ResetWhen::OwedBelow(v(5)))
            .is_pending());
        layer.partial_reset();
        assert_eq!(woken(), 1);
        assert!(matches!(
            reader.poll_peer_end(&mut cx),
            Poll::Ready(Ok(PeerEnd::Reset(answer))) if answer.reliable_size() == v(8)
        ));
        assert!(reader.poll_peer_reset(&mut cx, ResetWhen::OwedBelow(v(8))).is_pending());
        layer.partial_reset();
        assert_eq!(woken(), 1, "the same reset says nothing new");
        <$Set as StreamSet<(), TestTypes, ReliableStreamResets>>::on_reset_frame(
            &mut layer.0.borrow_mut(),
            &mut publisher(),
            reset_stream_at(1, 3, 20, 12),
        )
        .expect("an older reset");
        assert_eq!(woken(), 1);
        assert_eq!(narrow_wakes.0.load(Ordering::SeqCst), 0);

        <$Set as StreamSet<(), TestTypes, ReliableStreamResets>>::on_reset_frame(
            &mut layer.0.borrow_mut(),
            &mut publisher(),
            reset_stream_at(1, 3, 20, 5),
        )
        .expect("a lower reliable size");
        assert_eq!(woken(), 2);
        assert_eq!(narrow_wakes.0.load(Ordering::SeqCst), 0);
        assert!(matches!(
            reader.poll_peer_reset(&mut cx, ResetWhen::OwedBelow(v(8))),
            Poll::Ready(Ok(Some(answer))) if answer.reliable_size() == v(5)
        ));

        assert!(reader.poll_peer_reset(&mut cx, ResetWhen::OwedBelow(v(5))).is_pending());
        <$Set as StreamSet<(), TestTypes, ReliableStreamResets>>::on_reset_stream(
            &mut layer.0.borrow_mut(),
            &mut publisher(),
            reset_stream_with_code(1, 3, 20),
        )
        .expect("a reset that owes nothing");
        assert_eq!(woken(), 3);
        assert_eq!(narrow_wakes.0.load(Ordering::SeqCst), 1);
        assert!(matches!(
            reader.poll_peer_reset(&mut cx, ResetWhen::OwedBelow(v(5))),
            Poll::Ready(Ok(Some(answer))) if answer.reliable_size() == v(0)
        ));
        assert!(matches!(reader.accounted_end(), Ok(end) if end == v(20)));

        let lender = layer.clone();
        let opened = lender.with(|set, publish| {
            <$Set as ApplicationStreams<Layer<$Set>, $Ij, role::Client>>::try_open_uni(
                set, publish, &lender,
            )
        });
        let Ok(Ok(mut writer)) = opened else {
            panic!("a stream");
        };
        let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
        write_ten(&mut writer.share, &options);
        assert!(writer.poll_final_size(&mut cx).is_pending());
        writer
            .reset_at(ApplicationErrorCode::new(v(4)), v(4))
            .expect("the peer allows it");
        assert_eq!(woken(), 4);
        assert!(matches!(
            writer.poll_final_size(&mut cx),
            Poll::Ready(Ok(size)) if size == v(4)
        ));
    }};
}

#[test]
fn the_owed_end_of_the_locked_set_follows_the_reliable_size() {
    let layer = Layer::new(
        LockedStreamSetConfig::default(),
        SendingState::default(),
        TestPublish,
    );
    the_owed_end_follows_the_reliable_size!(layer, ReliableSet, ());
}

#[test]
fn the_owed_end_of_the_owned_set_follows_the_reliable_size() {
    type Set = OwnedStreamSet<(), KeyIntentTicket, ReliableStreamResets>;
    let layer = Layer::new(OwnedStreamSetConfig::default(), NoEvents, ());
    the_owed_end_follows_the_reliable_size!(layer, Set, _);
}
