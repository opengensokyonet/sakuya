use super::*;
use crate::first_flight::ReadOnly;
use kasen_handshake::server::engine::FirstClientHello;

// The only capability offered to the adapter is ordered byte input.
struct Ordered;

struct InitialView<'v> {
    input: &'v mut CryptoReceiver<FragmentedCryptoReceiveBuffer>,
    consumed: &'v mut usize,
}

impl ReceiverFamily for Ordered {
    type ReceiverView<'v> = InitialView<'v>;
}

impl Read for Ordered {
    type Metadata = ();
    type Error = !;

    fn poll_read<'v, B: BufMut + ?Sized>(
        view: Pin<&mut InitialView<'v>>,
        cx: &mut Context<'_>,
        output: &mut B,
    ) -> Poll<Result<Option<ReadSegment<()>>, !>>
    where
        Self: 'v,
    {
        let initial = view.get_mut();
        let receiver = pin!(Pin::new(&mut *initial.input).view());
        let result = <CryptoReceiver<FragmentedCryptoReceiveBuffer> as Read>::poll_read(
            receiver, cx, output,
        );
        if let Poll::Ready(Ok(Some(segment))) = &result {
            *initial.consumed += segment.count.get();
        }
        result
    }
}

pub(super) fn preread(
    client: &mut Side,
    server: &mut Side,
    limits: MessageLimits,
) -> FirstClientHello {
    let mut sent = Vec::new();
    for (level, bytes) in client.output.drain(..) {
        assert_eq!(level, CryptoLevel::Initial);
        sent.extend_from_slice(&bytes);
    }
    let (prefix, rest) = sent.split_at(sent.len() / 2);
    assert!(!prefix.is_empty());
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut reading = pin!(LentCall::<ReadOnly<Ordered>, _>::new(
        ReadFirstClientHello::new(limits)
    ));
    let mut advance = |side: &mut Side| {
        let view = pin!(InitialView {
            input: &mut side.input,
            consumed: &mut side.initial_read,
        });
        reading
            .as_mut()
            .poll_return_with_views(view, &mut Context::from_waker(&waker))
    };

    server.receive(CryptoLevel::Initial, prefix);
    assert!(advance(server).is_pending());
    assert_eq!(server.initial_read, prefix.len());
    let before = wakes.0.load(Ordering::Relaxed);
    server.receive(CryptoLevel::Initial, rest);
    assert!(wakes.0.load(Ordering::Relaxed) > before);
    let Poll::Ready(first) = advance(server) else {
        panic!("the complete ClientHello was delivered")
    };
    let first = first.unwrap();
    assert_eq!(first.encoded().encoded().as_ref(), sent.as_slice());
    assert_eq!(server.initial_read, sent.len());
    assert_eq!(server.input.reading(), CryptoLevel::Initial);
    assert!(server.events.is_empty());
    first
}

#[test]
fn a_split_client_hello_read_without_level_access_completes_the_handshake() {
    let clock = tls::tls_clock();
    exchange(
        tls::client_configuration(&clock, 1),
        tls::server_configuration_with_tickets(&clock, one_ticket(&clock, 1)),
        ClientHello::ReadOnly,
        EarlyDataOutcome::NotOffered,
        Tickets::Issued,
    );
}
