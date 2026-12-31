//! Keep the UDP binding alive, but drop its receive driver.

use super::super::incoming_attempts::close_and_check_waker_release;
use super::*;
use futures_util::FutureExt as _;
use sakuya_endpoint_v1::{
    binding::Accepting,
    endpoint::{BindingHandle, BindingStoppedError, EndpointBindingDriver},
    incoming::{InitialInputError, ReadClientHelloError, StartIncomingError},
};
use sakuya_wire_v1::header::VERSION;
use sakuya_wire_v2::VERSION as V2;

type Driver = EndpointBindingDriver<Udp, UdpBinding<TokioClock>, Accepting>;

struct Receiving<F> {
    endpoint: Endpoint<Udp>,
    generated: Arc<AtomicU64>,
    _handle: BindingHandle<UdpBinding<TokioClock>, Udp>,
    driver: Option<Pin<Box<Driver>>>,
    service: Pin<Box<F>>,
    incoming: Attempts,
    connection: Configured<ServerConnectionConfig<ServerChoices, Parts>, ServerStarts>,
    _peer: UdpBinding<TokioClock>,
    link: UdpLink<TokioClock>,
}

async fn receiving() -> Receiving<impl Future<Output = ()>> {
    let generated = Arc::new(AtomicU64::new(0x5e5e_0000_0000_0000));
    let mut config = endpoint_config();
    config.connection_ids = counted_ids(Arc::clone(&generated));
    let Listening {
        endpoint,
        attempts: incoming,
        service,
        connection,
    } = listen(config, server_config());
    let socket = bind();
    let address = socket.local_address();
    let declarations = BindingDeclarations {
        fully_deployed_versions: Some(vec![V2, VERSION]),
        ..Default::default()
    };
    let (handle, driver) = endpoint
        .add_accepting_binding(socket, declarations)
        .unwrap();
    let peer = bind();
    let link = within("the peer takes a link", peer.connect(address))
        .await
        .unwrap();
    Receiving {
        endpoint,
        generated,
        _handle: handle,
        driver: Some(Box::pin(driver)),
        service: Box::pin(service),
        connection,
        incoming,
        _peer: peer,
        link,
    }
}

impl<F: Future<Output = ()>> Receiving<F> {
    // Only the binding driver runs. The datagram is charged until it is
    // read: to the unclaimed quota while admission has yet to consume it, or
    // to the incoming one in the receiver of the attempt it belongs to.
    async fn deliver(&mut self, packet: Bytes) {
        let used = |endpoint: &Endpoint<Udp>| {
            let used = endpoint.quota_used_bytes();
            used.unclaimed + used.incoming
        };
        let before = used(&self.endpoint);
        send_on(&self.link, packet).await;
        let driver = self.driver.as_mut().unwrap();
        within(
            "the datagram reaches routing",
            poll_fn(|cx| {
                assert!(driver.as_mut().poll(cx).is_pending());
                if used(&self.endpoint) == before {
                    return Poll::Pending;
                }
                Poll::Ready(())
            }),
        )
        .await;
    }

    async fn register(
        &mut self,
        packet: Bytes,
    ) -> RegisteredInput<Udp, AeadAddressTokens<AwsLcBackend>> {
        self.deliver(packet).await;
        assert!(self.service.as_mut().now_or_never().is_none());
        self.incoming
            .try_recv()
            .expect("the first datagram was registered")
    }

    async fn publish(&mut self, packet: Bytes) -> ReadyInput<Udp, AeadAddressTokens<AwsLcBackend>> {
        let input = self.register(packet).await;
        let input = input.initial_arrived().now_or_never().unwrap().unwrap();
        assert_eq!(input.fully_deployed_versions(), &[V2, VERSION]);
        input
    }

    fn stop(&mut self) {
        drop(self.driver.take().unwrap());
    }

    async fn finish(self) {
        assert!(self.driver.is_none());
        assert_eq!(self.endpoint.quota_used_bytes().incoming, 0);
        assert_eq!(self.endpoint.registration_count(), 0);
        drop(self.incoming);
        self.endpoint.close();
        within(
            "admission finishes after the registrations are released",
            self.service,
        )
        .await;
        assert_eq!(self.endpoint.quota_used_bytes().unclaimed, 0);
    }
}

#[test]
fn stopped_driver_wakes_the_initial_wait_but_leaves_queued_initials_usable() {
    run(async {
        let mut server = receiving().await;
        let scid = [0x42; 4];
        let early = |id| long_packet(false, &[id; 8], &scid, 120);
        let waiting = server.register(early(1)).await;
        let facts = waiting.facts().clone();
        let first_link = waiting.first_link_id().clone();
        let queued = server.register(early(2)).await;
        let closing = server.register(early(3)).await;
        let hello = minimal_client_hello();
        for id in [2, 3] {
            server
                .deliver(sealed_initial_datagram(&[id; 8], &scid, 0, 0, &hello))
                .await;
        }

        let error =
            close_and_check_waker_release(waiting.initial_arrived(), || server.stop()).unwrap_err();
        assert!(matches!(
            error.source,
            InitialInputError::BindingStopped {
                source: BindingStoppedError
            }
        ));
        assert_eq!(error.input.facts(), &facts);
        assert_eq!(error.input.first_link_id(), &first_link);
        let ready = queued.initial_arrived().now_or_never().unwrap().unwrap();
        assert_eq!(ready.fully_deployed_versions(), &[V2, VERSION]);
        assert_eq!(server.endpoint.quota_used_bytes().unclaimed, 0);

        server.endpoint.close();
        let before = server.endpoint.quota_used_bytes();
        let closed = closing
            .initial_arrived()
            .now_or_never()
            .unwrap()
            .unwrap_err();
        assert!(matches!(
            closed.source,
            InitialInputError::EndpointClosed { .. }
        ));
        assert_eq!(server.endpoint.quota_used_bytes(), before);
        drop((error, ready, closed));
        server.finish().await;
    });
}

#[test]
fn stopped_driver_returns_partial_reads_and_allows_a_queued_client_hello_to_finish() {
    run(async {
        let mut server = receiving().await;
        let hello = minimal_client_hello();
        let scid = [0x42; 4];
        let split = 20;
        let first = |id| sealed_initial_datagram(&[id; 8], &scid, 0, 0, &hello[..split]);
        let reading = server.publish(first(1)).await;
        let facts = reading.facts().clone();
        let incomplete = server.publish(first(2)).await;
        let complete = server.publish(first(3)).await;
        let closing = server
            .publish(sealed_initial_datagram(&[4; 8], &scid, 0, 0, &hello))
            .await;
        server
            .deliver(sealed_initial_datagram(
                &[3; 8],
                &scid,
                1,
                split as u64,
                &hello[split..],
            ))
            .await;

        let Err(ReadClientHelloError::InitialInput {
            input: interrupted,
            source:
                InitialInputError::BindingStopped {
                    source: BindingStoppedError,
                },
        }) = close_and_check_waker_release(read_client_hello!(reading), || server.stop())
        else {
            panic!("the reader should recover its partial flight");
        };
        assert_eq!(interrupted.facts(), &facts);
        assert_eq!(interrupted.fully_deployed_versions(), &[V2, VERSION]);
        let Some(Err(ReadClientHelloError::InitialInput {
            input: short,
            source:
                InitialInputError::BindingStopped {
                    source: BindingStoppedError,
                },
        })) = read_client_hello!(incomplete).now_or_never()
        else {
            panic!("a new read cannot wait for more input after the driver stops");
        };
        assert_eq!(short.fully_deployed_versions(), &[V2, VERSION]);
        let complete = read_client_hello!(complete)
            .now_or_never()
            .unwrap()
            .unwrap();
        let parsed = complete.first_client_hello().unwrap();
        assert_eq!(parsed.encoded().encoded(), hello.as_slice());
        assert_eq!(complete.fully_deployed_versions(), &[V2, VERSION]);
        server.endpoint.close();
        let before = server.endpoint.quota_used_bytes();
        let Some(Err(ReadClientHelloError::InitialInput {
            input: closed,
            source: InitialInputError::EndpointClosed { .. },
        })) = read_client_hello!(closing).now_or_never()
        else {
            panic!("endpoint closure takes priority even with the entire ClientHello ready");
        };
        assert_eq!(server.endpoint.quota_used_bytes(), before);
        drop((interrupted, short, complete, closed));
        server.finish().await;
    });
}

#[test]
fn stopped_driver_refuses_first_local_ids_before_and_after_preread() {
    use sakuya_endpoint_v1::zero_length::ZeroLengthLocalCidInUseError;

    run(async {
        let mut server = receiving().await;
        let hello = minimal_client_hello();
        let first = |id| sealed_initial_datagram(&[id; 8], &[0x42; 4], 0, 0, &hello);
        let direct = server.publish(first(1)).await;
        let facts = direct.facts().clone();
        let preread = server.publish(first(2)).await;
        let preread = within("read the whole ClientHello", read_client_hello!(preread))
            .await
            .unwrap();
        let parsed = preread.first_client_hello().unwrap();
        assert_eq!(parsed.encoded().encoded(), hello.as_slice());
        let mut zero = server.publish(first(3)).await;
        zero.use_zero_length_local_cid().unwrap();
        let before = server.endpoint.quota_used_bytes();
        let generated = server.generated.load(Ordering::Relaxed);
        server.stop();

        let Err(StartIncomingError::BindingStopped {
            input: mut direct,
            source: BindingStoppedError,
            config,
        }) = direct.start::<Server>(server.connection.clone())
        else {
            panic!("a direct start still needs the original binding");
        };
        assert_eq!(direct.facts(), &facts);
        let Err(StartIncomingError::BindingStopped {
            input: preread,
            config,
            ..
        }) = preread.start(config)
        else {
            panic!("prereading the ClientHello does not replace the driver");
        };
        let again = preread.first_client_hello().unwrap();
        assert_eq!(again.encoded().encoded(), hello.as_slice());
        assert_eq!(preread.fully_deployed_versions(), &[V2, VERSION]);
        let Err(StartIncomingError::BindingStopped {
            input: zero,
            config,
            ..
        }) = zero.start::<Server>(config)
        else {
            panic!("a zero-length ID still needs the original binding");
        };
        assert_eq!(server.generated.load(Ordering::Relaxed), generated);
        assert_eq!(server.endpoint.quota_used_bytes(), before);
        assert_eq!(server.endpoint.registration_count(), 3);
        assert!(matches!(
            direct.use_zero_length_local_cid(),
            Err(ZeroLengthLocalCidInUseError)
        ));
        // The attempt that was given back still occupied the local end.
        drop(zero);
        direct.use_zero_length_local_cid().unwrap();

        server.endpoint.close();
        let Err(StartIncomingError::EndpointClosed { input, .. }) = preread.start(config) else {
            panic!("endpoint closure takes precedence");
        };
        assert_eq!(input.fully_deployed_versions(), &[V2, VERSION]);
        drop((direct, input));
        server.finish().await;
    });
}
