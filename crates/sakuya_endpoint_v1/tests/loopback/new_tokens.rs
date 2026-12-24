//! When the endpoint counts a NEW_TOKEN token as accepted, on the loopback
//! interface.

use super::*;
use nitori_hetero::sum::inject;
use sakuya_endpoint_v1::address_token::{NewTokenAddress, NewTokenIssuer as _};

use sakuya_endpoint_v1::unmatched::{
    admission::{Admission, InitialDisposition, ServerLoad},
    queue::{InitialQueue, queued},
};

// These cases must inspect the admission decision before registering.
pub(super) fn manual_input() -> (Endpoint<Udp>, InitialQueue<Udp>) {
    let queues = queued::<Udp>(NonZeroUsize::MIN);
    let receiver = queues.receiver;
    #[cfg(all(feature = "test-util", feature = "passthrough_experiment"))]
    let receiver = host_queue::unobserved(receiver);
    let endpoint = Endpoint::new(endpoint_config(), Default::default(), receiver).unwrap();
    (endpoint, queues.initials)
}

#[cfg(feature = "test-util")]
#[test]
fn a_single_incoming_connection_takes_the_whole_flight_routed_before_registration() {
    run(async {
        let tokens = aead_tokens();
        let Listening {
            endpoint,
            attempts: mut incoming,
            service,
            ..
        } = listen(endpoint_config(), server_config_with(tokens.clone()));
        let socket = bind();
        let address = socket.local_address();
        let (_handle, driver) = endpoint
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);

        let socket = bind();
        let peer: PeerOf<Udp> = inject(socket.local_address());
        let link = within("a link to the server", socket.connect(address))
            .await
            .unwrap();
        let token = AddressTokens::<PeerOf<Udp>>::new_token_issuer(&tokens)
            .issue(&peer, sakuya_wire_v1::header::VERSION, UtcDateTime::now())
            .unwrap();
        let dcid = [0x42; 8];
        let scid = [0x5c; 4];
        let flight = [
            long_packet(false, &dcid, &scid, 120),
            long_packet(false, &dcid, &scid, 180),
            initial_with_token(&dcid, &scid, &token, 1200),
        ];
        let bytes: usize = flight.iter().map(Bytes::len).sum();
        for datagram in flight {
            send_on(&link, datagram).await;
        }

        // No service task is running yet. Even the last datagram must have
        // missed the registration before we let the first one create it.
        within("all datagrams await a receiver", async {
            while endpoint.quota_used_bytes().unclaimed < bytes {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let waiting = endpoint.quota_used_bytes();
        assert_eq!(waiting.unclaimed, bytes);
        assert_eq!(waiting.incoming, 0);
        let service = tokio::task::spawn_local(service);
        let input = registered(&mut incoming).await;
        assert!(input.facts().born_from_zero_rtt);
        let input = within(
            "the same attempt receives its Initial",
            input.initial_arrived(),
        )
        .await
        .unwrap();
        assert_eq!(
            input.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        let held = endpoint.quota_used_bytes();
        assert_eq!(held.incoming, bytes);
        assert_eq!(held.unclaimed, 0);
        assert_eq!(endpoint.dropped_input_counts(), Default::default());
        // Every byte belongs to this one incoming connection.
        drop(input);
        assert_eq!(endpoint.quota_used_bytes().incoming, 0);
        drop(incoming);
        endpoint.close();
        within("the endpoint stops", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
    });
}

#[cfg(feature = "test-util")]
#[test]
fn a_late_initial_uses_its_new_token_only_when_the_incoming_connection_keeps_it() {
    use core::{future::poll_fn, task::Poll};

    run(async {
        const EARLY: usize = 120;
        const INITIAL: usize = 1200;
        const FOLLOWING: usize = 180;
        const BLOCK: usize = 16 * 1024;
        // More than the fixed memory of the two records of the block.
        const RECORDS: usize = 1024;

        let tokens = aead_tokens();
        let mut config = server_config_with(tokens.clone());
        // Enough for one receive block even after both 0-RTT datagrams
        // have been taken, but not for an Initial beside that block.
        config.routing.incoming_byte_capacity = EARLY + FOLLOWING + BLOCK + RECORDS;
        let server = server_on(config);
        let mut incoming = server.attempts;
        let socket = bind();
        let peer: PeerOf<Udp> = inject(socket.local_address());
        let link = within("a link to the server", socket.connect(server.address))
            .await
            .unwrap();
        let token = AddressTokens::<PeerOf<Udp>>::new_token_issuer(&tokens)
            .issue(&peer, sakuya_wire_v1::header::VERSION, UtcDateTime::now())
            .unwrap();
        let dcid = [0x42; 8];
        let scid = [0x5c; 4];
        let initial = initial_with_token(&dcid, &scid, &token, INITIAL);
        send_on(&link, long_packet(false, &dcid, &scid, EARLY)).await;
        let input = registered(&mut incoming).await;
        assert!(input.facts().born_from_zero_rtt);
        let mut arrived = pin!(input.initial_arrived());

        // Wait for each arrival in order. The incoming connection claims
        // each at once, so routing keeps no copy.
        send_on(&link, initial.clone()).await;
        within("the Initial is queued first", async {
            while server.endpoint.quota_used_bytes().incoming <= EARLY + BLOCK {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let first_queued = server.endpoint.quota_used_bytes().incoming;
        send_on(&link, long_packet(false, &dcid, &scid, FOLLOWING)).await;
        within("both datagrams are queued", async {
            while server.endpoint.quota_used_bytes().incoming == first_queued {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let queued = server.endpoint.quota_used_bytes();
        assert_eq!(queued.unclaimed, 0);
        assert!(queued.incoming <= EARLY + BLOCK + RECORDS);
        assert_eq!(server.endpoint.dropped_input_counts(), Default::default());

        // Taking the Initial leaves the block charged for the trailing
        // 0-RTT. Taking that last datagram then releases the whole block.
        assert!(
            poll_fn(|cx| Poll::Ready(arrived.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        let dropped = server.endpoint.dropped_input_counts();
        assert_eq!(dropped.incoming_queue_bytes_full, 1);
        let held = server.endpoint.quota_used_bytes();
        assert_eq!(held.incoming, EARLY + FOLLOWING);
        assert_eq!(held.unclaimed, 0);

        send_on(&link, initial).await;
        let input = within("the retransmitted Initial fits", arrived)
            .await
            .unwrap();
        assert_eq!(
            input.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        assert_eq!(
            server.endpoint.quota_used_bytes().incoming,
            EARLY + FOLLOWING + INITIAL
        );

        // An ordinary Initial for a different attempt consults the same record.
        send_on(
            &link,
            initial_with_token(&[0x43; 8], &scid, &token, INITIAL),
        )
        .await;
        let other = registered(&mut incoming).await;
        assert!(!other.facts().born_from_zero_rtt);
        assert_eq!(other.facts().token, ReturnedToken::InvalidNewToken);
        assert_eq!(server.endpoint.dropped_input_counts(), dropped);
        drop((input, other));
        assert_eq!(server.endpoint.quota_used_bytes().incoming, 0);
        drop(incoming);
        server.endpoint.close();
        let (service, driver) = server.drivers;
        within("the endpoint stops", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
    });
}

#[cfg(feature = "test-util")]
fn protected_initial_with_token(dcid: &[u8], scid: &[u8], token: &[u8], len: usize) -> Bytes {
    use sakuya_packet_protection_v1::{
        backend::AEAD_TAG_LEN,
        header_protection::HeaderProtectionKey,
        initial::{INITIAL_AEAD, InitialSecrets},
        packet_key::PacketKey,
        packet_number::TruncatedPacketNumber,
    };
    use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
    use sakuya_wire_v1::{
        header::{LongPacketHeader, codec::write_long_packet_header},
        packet_number::PacketNumber,
    };

    let dcid = ConnectionId::new(dcid).unwrap();
    let scid = ConnectionId::new(scid).unwrap();
    let secrets = InitialSecrets::derive(&AwsLcBackend, &dcid).unwrap();
    let packet_key = PacketKey::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client).unwrap();
    let header_key =
        HeaderProtectionKey::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client).unwrap();
    let pn = PacketNumber::ZERO;
    let truncated = TruncatedPacketNumber::encode(pn, None).unwrap();
    let pn_length = truncated.encoded_len();
    let token = Bytes::copy_from_slice(token);
    let probe = LongPacketHeader::initial(
        dcid,
        scid,
        VarIntWidth::Two,
        token.clone(),
        pn_length,
        VarIntField::new(VarInt::ZERO, VarIntWidth::Two).unwrap(),
    )
    .unwrap();
    let mut probe_bytes = Vec::new();
    write_long_packet_header(&mut probe_bytes, probe);
    let length = VarInt::try_from(len - probe_bytes.len()).unwrap();
    let header = LongPacketHeader::initial(
        dcid,
        scid,
        VarIntWidth::Two,
        token,
        pn_length,
        VarIntField::new(length, VarIntWidth::Two).unwrap(),
    )
    .unwrap();
    let pn_offset = header.packet_number_offset();
    let mut packet = Vec::with_capacity(len);
    write_long_packet_header(&mut packet, header);
    packet.extend_from_slice(truncated.as_bytes());
    let header_len = packet.len();
    assert!(len >= header_len + AEAD_TAG_LEN);
    packet.resize(len, 0);
    packet_key.seal(pn, &mut packet, header_len).unwrap();
    header_key.apply(&mut packet, pn_offset).unwrap();
    Bytes::from(packet)
}

#[cfg(feature = "test-util")]
#[test]
fn a_late_invalid_retry_token_returns_a_close_without_first_flight_space() {
    use futures_util::FutureExt as _;
    use sakuya_endpoint_v1::incoming::{InitialArrivedError, InitialInputError};
    use sakuya_wire_v1::header::VERSION;

    run(async {
        const EARLY: usize = 120;
        const INITIAL: usize = 1200;
        const FOLLOWING: usize = 180;
        const BLOCK: usize = 16 * 1024;
        // More than the fixed memory of the two records of the block.
        const RECORDS: usize = 1024;

        let tokens = aead_tokens();
        let mut config = server_config_with(tokens.clone());
        config.routing.incoming_byte_capacity = EARLY + FOLLOWING + BLOCK + RECORDS;
        let server = server_on(config);
        let mut incoming = server.attempts;
        let socket = bind();
        let peer: PeerOf<Udp> = inject(socket.local_address());
        let link = within("a link to the server", socket.connect(server.address))
            .await
            .unwrap();

        // A genuine Retry token for another UDP port does not validate
        // for the peer that returns it.
        let other_socket = bind();
        let other: PeerOf<Udp> = inject(other_socket.local_address());
        let original_dcid = ConnectionId::new(&[0x41; 8]).unwrap();
        let now = UtcDateTime::now();
        let token = tokens
            .issue_retry(&other, &original_dcid, VERSION, now)
            .unwrap();
        assert_eq!(
            tokens.validate(&token, &peer, VERSION, now),
            TokenOutcome::InvalidRetry
        );

        let dcid = [0x42; 8];
        let scid = [0x5c; 4];
        send_on(&link, long_packet(false, &dcid, &scid, EARLY)).await;
        let input = registered(&mut incoming).await;
        let facts = input.facts().clone();
        assert!(facts.born_from_zero_rtt);
        send_on(
            &link,
            protected_initial_with_token(&dcid, &scid, &token, INITIAL),
        )
        .await;
        within("the Initial is queued first", async {
            while server.endpoint.quota_used_bytes().incoming <= EARLY + BLOCK {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let first_queued = server.endpoint.quota_used_bytes().incoming;
        send_on(&link, long_packet(false, &dcid, &scid, FOLLOWING)).await;
        within("both datagrams are queued", async {
            while server.endpoint.quota_used_bytes().incoming == first_queued {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let queued = server.endpoint.quota_used_bytes();
        assert_eq!(queued.unclaimed, 0);
        assert!(queued.incoming <= EARLY + BLOCK + RECORDS);
        let before = server.endpoint.dropped_input_counts();
        assert_eq!(before, Default::default());

        // The trailing 0-RTT keeps the block charged. The rejected
        // Initial needs no space in the first flight to produce a close.
        let Some(Err(InitialArrivedError {
            input,
            source: InitialInputError::InvalidRetryToken { response },
        })) = input.initial_arrived().now_or_never()
        else {
            panic!(
                "expected the registered input and its close in one poll, held {:?}, drops {:?}",
                server.endpoint.quota_used_bytes(),
                server.endpoint.dropped_input_counts()
            );
        };
        assert_eq!(input.facts(), &facts);
        let held = server.endpoint.quota_used_bytes();
        assert_eq!(held, queued);
        assert_eq!(server.endpoint.dropped_input_counts(), before);

        // The next wait takes only the remaining 0-RTT, releasing the
        // block. Even after cancellation the response can still be sent.
        {
            let mut waiting = pin!(input.initial_arrived());
            assert!(waiting.as_mut().now_or_never().is_none());
            let drained = server.endpoint.quota_used_bytes();
            assert_eq!(drained.incoming, EARLY + FOLLOWING);
        }
        assert_eq!(server.endpoint.quota_used_bytes().incoming, 0);
        assert_eq!(server.endpoint.dropped_input_counts(), before);
        let expected = response.payload.clone();
        within("send the close", response.send()).await.unwrap();
        let received = within("the close arrives", link.recv()).await.unwrap();
        assert_eq!(&received.payload()[..], &expected[..]);

        drop(incoming);
        server.endpoint.close();
        let (service, driver) = server.drivers;
        within("the endpoint stops", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
    });
}

#[test]
fn process_reapplies_the_load_policy_when_registration_loses_the_new_token() {
    use sakuya_endpoint_v1::retry::{
        PresentedToken, StatelessRetryDecision, StatelessRetryInput, StatelessRetryPolicy,
    };
    use std::cell::Cell;

    struct Interleaved<F> {
        load: ServerLoad,
        seen: RefCell<Vec<PresentedToken>>,
        register_first: Cell<Option<F>>,
    }

    impl<F: FnOnce()> StatelessRetryPolicy<PeerOf<Udp>> for Interleaved<F> {
        fn decide(&self, input: &StatelessRetryInput<'_, PeerOf<Udp>>) -> StatelessRetryDecision {
            assert_eq!(input.waiting_incoming, self.load.waiting);
            assert_eq!(input.incoming_capacity, self.load.capacity);
            self.seen.borrow_mut().push(input.token);
            let decision = LoadStatelessRetryPolicy::default().decide(input);
            // Commit A after the decision for B but before B can register.
            if let Some(register) = self.register_first.take() {
                register();
            }
            decision
        }
    }

    run(async {
        const INITIAL: usize = 1200;
        const SCID: &[u8] = &[0x5c; 4];
        let (endpoint, mut inputs) = manual_input();
        let binding = bind();
        let address = binding.local_address();
        let (_binding, driver) = endpoint
            .add_accepting_binding(binding, BindingDeclarations::default())
            .unwrap();
        let task = tokio::task::spawn_local(driver);
        let socket = bind();
        let peer: PeerOf<Udp> = inject(socket.local_address());
        let link = within("connect to the endpoint", socket.connect(address))
            .await
            .unwrap();
        let tokens = aead_tokens();
        let token = AddressTokens::<PeerOf<Udp>>::new_token_issuer(&tokens)
            .issue(&peer, sakuya_wire_v1::header::VERSION, UtcDateTime::now())
            .unwrap();
        let plan = server_config_with(tokens);
        let admission = Admission::<Udp, _>::new(plan.tokens, plan.limits.used_new_tokens_capacity);
        let busy = ServerLoad {
            waiting: 1,
            capacity: NonZeroUsize::MIN,
        };
        send_on(&link, initial_with_token(&[1; 8], SCID, &token, INITIAL)).await;
        let a = within("Initial A", inputs.next()).await.unwrap().take();
        let InitialDisposition::Continue(first) = admission
            .check(a, &LoadStatelessRetryPolicy::default(), busy)
            .unwrap()
        else {
            panic!("the fresh token should exempt A from Retry");
        };
        let valid = ReturnedToken::NewToken(NewTokenAddress::Validated);
        assert_eq!(first.facts().token, valid);

        send_on(&link, initial_with_token(&[2; 8], SCID, &token, INITIAL)).await;
        let b = within("Initial B", inputs.next()).await.unwrap().take();
        let winner = Cell::new(None);
        let policy = Interleaved {
            load: busy,
            seen: RefCell::new(Vec::new()),
            register_first: Cell::new(Some(|| {
                winner.set(Some(first.register().unwrap().expect("A registers first")));
            })),
        };
        let InitialDisposition::Reply(retry) = admission.process(b, &policy, busy).unwrap() else {
            panic!("B must lose the exemption and receive Retry under load");
        };
        assert_eq!(
            policy.seen.into_inner(),
            [
                PresentedToken::NewToken(NewTokenAddress::Validated),
                PresentedToken::InvalidNewToken,
            ]
        );
        let (dcid, _, _) = read_retry(&retry.payload, &ConnectionId::new(&[2; 8]).unwrap());
        assert_eq!(dcid.as_bytes(), SCID);
        let registered = winner.take().expect("A still owns the only receiver");
        assert_eq!(registered.facts().token, valid);
        #[cfg(feature = "test-util")]
        {
            assert_eq!(endpoint.quota_used_bytes().unclaimed, 0);
            assert_eq!(endpoint.quota_used_bytes().incoming, INITIAL);
        }
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(endpoint.registration_count(), 1);
        drop((registered, retry));
        #[cfg(feature = "test-util")]
        assert_eq!(endpoint.quota_used_bytes().incoming, 0);
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(endpoint.registration_count(), 0);
        endpoint.close();
        within("binding ends", task).await.unwrap();
    });
}

#[test]
fn a_new_token_of_an_initial_dropped_on_a_full_queue_is_accepted_later() {
    run(async {
        let tokens = aead_tokens();
        let plan = server_config_with(tokens.clone());
        let (endpoint, mut inputs) = manual_input();
        let address = bind();
        let local = address.local_address();
        let (_, driver) = endpoint
            .add_accepting_binding(address, BindingDeclarations::default())
            .unwrap();
        let task = tokio::task::spawn_local(driver);
        let admission = Admission::<Udp, _>::new(plan.tokens, plan.limits.used_new_tokens_capacity);
        let capacity = NonZeroUsize::new(2).unwrap();
        let (send, mut incoming) = tokio::sync::mpsc::channel(capacity.get());
        let load = || ServerLoad {
            waiting: capacity.get() - send.capacity(),
            capacity,
        };
        let socket = bind();
        let peer: PeerOf<Udp> = inject(socket.local_address());
        let link = within("a link to the server", socket.connect(local))
            .await
            .unwrap();
        let scid = [0x5c; 4];
        let token = AddressTokens::<PeerOf<Udp>>::new_token_issuer(&tokens)
            .issue(&peer, sakuya_wire_v1::header::VERSION, UtcDateTime::now())
            .unwrap();

        // Fill the host queue. The next tokenless Initial gets a Retry.
        for id in [1, 2] {
            send_on(&link, long_packet(true, &[id; 8], &scid, 1200)).await;
            let input = within("queued Initial", inputs.next())
                .await
                .unwrap()
                .take();
            let InitialDisposition::Continue(registered) =
                admission.process(input, &plan.policy, load()).unwrap()
            else {
                panic!("the first two attempts fit");
            };
            send.try_send(registered).unwrap();
        }
        assert_eq!(send.capacity(), 0);
        send_on(&link, long_packet(true, &[0x0f; 8], &scid, 1200)).await;
        let input = within("tokenless Initial", inputs.next())
            .await
            .unwrap()
            .take();
        let InitialDisposition::Reply(retry) =
            admission.check(input, &plan.policy, load()).unwrap()
        else {
            panic!("full load should trigger Retry");
        };
        within("send Retry", retry.send()).await.unwrap();
        let received = within("receive Retry", link.recv()).await.unwrap();
        read_retry(received.payload(), &ConnectionId::new(&[0x0f; 8]).unwrap());

        // A valid token passes the policy, but no host slot is available.
        // Decline before registration so this token remains unused.
        let with_token = initial_with_token(&[0x03; 8], &scid, &token, 1200);
        send_on(&link, with_token.clone()).await;
        let input = within("first token presentation", inputs.next())
            .await
            .unwrap()
            .take();
        let InitialDisposition::Continue(checked) =
            admission.check(input, &plan.policy, load()).unwrap()
        else {
            panic!("a valid token should not be retried");
        };
        assert_eq!(
            checked.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        assert!(matches!(
            send.try_reserve(),
            Err(tokio::sync::mpsc::error::TrySendError::Full(()))
        ));
        drop(checked);

        let first = registered(&mut incoming).await;
        send_on(&link, with_token).await;
        let input = within("retransmitted token", inputs.next())
            .await
            .unwrap()
            .take();
        let InitialDisposition::Continue(checked) =
            admission.check(input, &plan.policy, load()).unwrap()
        else {
            panic!("there is room now");
        };
        let slot = send.try_reserve().unwrap();
        slot.send(checked.register().unwrap().unwrap());
        let second = registered(&mut incoming).await;
        let final_input = registered(&mut incoming).await;
        assert_eq!(second.facts().token, ReturnedToken::Absent);
        assert_eq!(
            final_input.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        drop((first, second, final_input));
        endpoint.close();
        within("binding ends", task).await.unwrap();
    });
}

#[test]
fn registration_rechecks_a_new_token_without_bypassing_the_receiver_or_policy() {
    use sakuya_endpoint_v1::unmatched::admission::AdmissionError;

    run(async {
        const INITIAL: usize = 1200;
        const SCID: &[u8] = &[0x5c; 4];
        let tokens = aead_tokens();
        let (endpoint, mut inputs) = manual_input();
        let binding = bind();
        let address = binding.local_address();
        let (_binding, driver) = endpoint
            .add_accepting_binding(binding, BindingDeclarations::default())
            .unwrap();
        let task = tokio::task::spawn_local(driver);
        let socket = bind();
        let peer: PeerOf<Udp> = inject(socket.local_address());
        let link = within("connect to the endpoint", socket.connect(address))
            .await
            .unwrap();
        let token = AddressTokens::<PeerOf<Udp>>::new_token_issuer(&tokens)
            .issue(&peer, sakuya_wire_v1::header::VERSION, UtcDateTime::now())
            .unwrap();
        let plan = server_config_with(tokens);
        let admission = Admission::<Udp, _>::new(plan.tokens, plan.limits.used_new_tokens_capacity);
        let policy = LoadStatelessRetryPolicy::default();
        let busy = ServerLoad {
            waiting: 1,
            capacity: NonZeroUsize::MIN,
        };
        let idle = ServerLoad { waiting: 0, ..busy };
        let valid = ReturnedToken::NewToken(NewTokenAddress::Validated);

        // Check all presentations before publishing anything. Even under load
        // each one qualifies independently until the first registration.
        let (first, second, third, fourth) = {
            let mut check = async |id: u8| {
                let packet = initial_with_token(&[id; 8], SCID, &token, INITIAL);
                send_on(&link, packet.clone()).await;
                let input = within("Initial to check", inputs.next())
                    .await
                    .unwrap()
                    .take();
                assert_eq!(input.datagram().as_ref(), packet.as_ref());
                let InitialDisposition::Continue(checked) =
                    admission.check(input, &policy, busy).unwrap()
                else {
                    panic!("checking a token must not consume it");
                };
                assert_eq!(checked.facts().token, valid);
                checked
            };
            (
                check(1).await,
                check(2).await,
                check(3).await,
                check(4).await,
            )
        };
        let winner = first.register().unwrap().expect("the first receiver");
        assert_eq!(winner.facts().token, valid);
        let original = second.input().datagram().payload().as_ptr();
        let Err(AdmissionError::NewTokenChanged { input }) = second.register() else {
            panic!("a stale decision must return the original Initial");
        };
        assert_eq!(input.datagram().payload().as_ptr(), original);
        assert_eq!(
            input.datagram().as_ref(),
            initial_with_token(&[2; 8], SCID, &token, INITIAL).as_ref()
        );
        #[cfg(feature = "test-util")]
        {
            assert_eq!(endpoint.quota_used_bytes().unclaimed, 3 * INITIAL);
            assert_eq!(endpoint.quota_used_bytes().incoming, INITIAL);
        }
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(endpoint.registration_count(), 1);

        let InitialDisposition::Reply(retry) = admission.process(input, &policy, busy).unwrap()
        else {
            panic!("the changed token no longer exempts this attempt from Retry");
        };
        within("send Retry", retry.send()).await.unwrap();
        {
            let received = within("receive Retry", link.recv()).await.unwrap();
            let (dcid, _, _) = read_retry(received.payload(), &ConnectionId::new(&[2; 8]).unwrap());
            assert_eq!(dcid.as_bytes(), SCID);
        }

        let Err(AdmissionError::NewTokenChanged { input }) = third.register() else {
            panic!("only the host may reapply the policy at a different load");
        };
        let InitialDisposition::Continue(unvalidated) =
            admission.process(input, &policy, idle).unwrap()
        else {
            panic!("the idle server accepts an unvalidated address");
        };
        assert_eq!(unvalidated.facts().token, ReturnedToken::InvalidNewToken);

        // A matching 0-RTT datagram has acquired a receiver since the
        // fourth check. That receiver must actually get the held Initial.
        send_on(&link, long_packet(false, &[4; 8], SCID, 120)).await;
        let early = within("0-RTT", inputs.next()).await.unwrap().take();
        let InitialDisposition::Continue(receiver) =
            admission.process(early, &policy, idle).unwrap()
        else {
            panic!("the fourth attempt should still be unregistered");
        };
        assert!(receiver.facts().born_from_zero_rtt);
        assert!(matches!(fourth.register(), Ok(None)));
        let ready = within(
            "the original receiver takes the Initial",
            receiver.initial_arrived(),
        )
        .await
        .unwrap();
        assert_eq!(ready.facts().token, ReturnedToken::InvalidNewToken);
        assert_eq!(winner.facts().token, valid);
        drop((winner, unvalidated, ready));
        #[cfg(feature = "test-util")]
        {
            assert_eq!(endpoint.quota_used_bytes().unclaimed, 0);
            assert_eq!(endpoint.quota_used_bytes().incoming, 0);
        }
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(endpoint.registration_count(), 0);
        assert_eq!(endpoint.dropped_input_counts(), Default::default());
        endpoint.close();
        within("binding ends", task).await.unwrap();
    });
}
