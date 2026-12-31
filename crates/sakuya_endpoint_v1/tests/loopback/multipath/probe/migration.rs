//! The probe's steps after its address is challenged: finishing the validation,
//! streams, acknowledgments on another path, migration and retiring the old ID.

use super::*;

impl Probe {
    // `challenge` is what `arrive` returned.
    pub(in super::super) async fn finish_validation(
        &self,
        client: &RefCell<ClientState>,
        server: &RefCell<ServerState>,
        (number, remote_challenge): (PacketNumber, [u8; 8]),
    ) -> PacketNumber {
        self.check_isolation(server);
        // Packet numbers need not be contiguous: this one skips 2.
        let response = packet(client, self.target, 3, |payload| {
            write_path_response_frame(payload, PathResponseFrame::new(remote_challenge));
        });
        let start = std::time::Instant::now();
        send_on(&self.link, response).await;
        loop {
            let seen = links(server, EXTRA);
            if let [link] = seen.as_slice()
                && link.role == LinkPathRoleKind::Active
            {
                assert_eq!(link.peer, self.binding.local_address());
                assert_eq!(link.validation, AddressValidation::Validated);
                assert!(link.responses.is_empty());
                break;
            }
            assert!(
                start.elapsed() < DEADLINE,
                "no switch after validation: {seen:?}"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(links(server, PathId::ZERO), self.initial);
        check_table(server, State::Open);
        number
    }

    // The client fixture uses separate unidirectional streams on the
    // original and migrated links of this same logical path.
    pub(in super::super) async fn send_stream(
        &self,
        client: &RefCell<ClientState>,
        number: u8,
        index: u64,
        data: &[u8],
    ) {
        use sakuya_var_int::{VarIntField, VarIntWidth};
        use sakuya_wire_v1::{
            frame::stream::{StreamFrame, codec::write_stream_frame_with_length},
            stream_id::{Directionality, Initiator, StreamId},
        };

        let id = StreamId::new(Initiator::Client, Directionality::Unidirectional, index).unwrap();
        let stream = StreamFrame::with_length(
            VarIntField::shortest(id),
            None,
            VarIntWidth::One,
            data,
            true,
        )
        .unwrap();
        let datagram = packet(client, self.target, number, |payload| {
            write_stream_frame_with_length(payload, stream);
        });
        send_on(&self.link, datagram).await;
    }

    pub(in super::super) async fn acknowledge_on_another_path(
        &self,
        client: &RefCell<ClientState>,
        server: &RefCell<ServerState>,
        number: PacketNumber,
    ) -> NonEmptyCid {
        use sakuya_var_int::VarIntField;
        use sakuya_wire_multipath::frame::path_ack::{PathAckFrame, codec::write_path_ack_frame};
        use sakuya_wire_v1::frame::ack::{AckFrame, codec::write_ack_frame};

        assert!(links(server, CARRIER).is_empty());
        let original_target = links(server, EXTRA);
        let carrier = destination(server, CARRIER, 0);
        assert_ne!(self.target.id, carrier.id);
        let before = acknowledgments(server, CARRIER);
        assert_eq!(before, (None, None));
        assert_eq!(acknowledgments(server, EXTRA), (None, None));
        let ack = PathAckFrame::from_packet_ranges(
            VarIntField::shortest(EXTRA),
            [number..=number],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap();
        // Reuse the validated four-tuple, with a different destination
        // ID and packet number space. This is the carrier's first packet.
        // The client disclosed this spare ID on path zero.
        let spare = client_id(client, EXTRA, 1);
        // An ACK frame names path zero whichever path carries it (RFC 10069
        // §2.3): here it acknowledges path zero's packets acknowledged so
        // far again, and none of the carrier's, which has sent nothing.
        let (_, path_zero) = acknowledgments(server, PathId::ZERO);
        let path_zero = path_zero.expect("the client acknowledged path zero");
        let plain = AckFrame::from_packet_ranges(
            [PacketNumber::ZERO..=path_zero],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap();
        let datagram = packet(client, carrier, 0, |payload| {
            write_ping_frame(payload, PingFrame);
            write_path_ack_frame(payload, ack);
            write_ack_frame(payload, plain);
        });
        let start = std::time::Instant::now();
        send_on(&self.link, datagram).await;
        loop {
            let range = acknowledgments(server, EXTRA);
            if range != (None, None) {
                assert_eq!(range, (Some(number), Some(number)));
                break;
            }
            assert!(
                start.elapsed() < DEADLINE,
                "no acknowledgment for {number}: {range:?}"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(acknowledgments(server, CARRIER), before);
        assert!(acknowledgments(server, PathId::ZERO).1 >= Some(path_zero));
        // The client disclosed its IDs for the carrier path as well, so
        // the server validates the carrier's link path. The client answers.
        let carrier_return_id = client_id(client, CARRIER, 0);
        let (_, carrier_challenge) =
            within("the server challenges the client on path two", async {
                let mut replies = Replies::default();
                loop {
                    let datagram = self.link.recv().await.unwrap();
                    let wire = datagram.payload();
                    // Packets of path one also come to this port.
                    if wire[1..].starts_with(carrier_return_id.as_bytes()) {
                        replies.observe(client, CARRIER, carrier_return_id, wire);
                    }
                    if let Some(challenge) = replies.challenge {
                        break challenge;
                    }
                }
            })
            .await;
        let response = packet(client, carrier, 1, |payload| {
            write_path_response_frame(payload, PathResponseFrame::new(carrier_challenge));
        });
        send_on(&self.link, response).await;
        let carrying = links(server, CARRIER);
        let [link] = carrying.as_slice() else {
            panic!("{carrying:?}")
        };
        assert_eq!(link.peer, self.binding.local_address());
        assert_eq!(link.validation, AddressValidation::Validated);
        assert_eq!(links(server, EXTRA), original_target);
        assert_eq!(links(server, PathId::ZERO), self.initial);
        check_table(server, State::Open);
        spare
    }

    pub(in super::super) async fn migrate(
        &self,
        client: &RefCell<ClientState>,
        server: &RefCell<ServerState>,
        address: SocketAddr,
        return_id: NonEmptyCid,
        acknowledged: PacketNumber,
    ) -> Probe {
        let carrier = links(server, CARRIER);
        let target = destination(server, EXTRA, 1);
        assert_eq!(self.target.path, target.path);
        assert_ne!(self.target.id, target.id);
        let binding = bind();
        let new_peer = binding.local_address();
        assert_ne!(new_peer, self.binding.local_address());
        let link = within("a new port on the existing path", binding.connect(address))
            .await
            .unwrap();
        let data = *b"migrate!";
        let probe = packet(client, target, 5, |payload| {
            write_path_challenge_frame(payload, PathChallengeFrame::new(data));
        });
        send_on(&link, probe).await;
        let (number, challenge) =
            receive_probe(&link, client, return_id, data, Some(acknowledged)).await;
        assert!(
            number > acknowledged,
            "the server kept the path's packet number space"
        );
        let probing = links(server, EXTRA);
        assert!(
            probing
                .iter()
                .any(|entry| entry.role == LinkPathRoleKind::Active
                    && entry.peer == self.binding.local_address())
        );
        assert!(
            probing
                .iter()
                .any(|entry| entry.role == LinkPathRoleKind::Candidate
                    && entry.peer == new_peer
                    && entry.validation == AddressValidation::NotValidated)
        );

        // The response verifies the new address. PING makes this packet
        // non-probing, so the server may switch the same path to it.
        let response = packet(client, target, 6, |payload| {
            write_path_response_frame(payload, PathResponseFrame::new(challenge));
            write_ping_frame(payload, PingFrame);
        });
        let start = std::time::Instant::now();
        send_on(&link, response).await;
        loop {
            let seen = links(server, EXTRA);
            let mut active = seen
                .iter()
                .filter(|entry| entry.role == LinkPathRoleKind::Active);
            if let Some(entry) = active.next()
                && entry.peer == new_peer
            {
                assert_eq!(entry.validation, AddressValidation::Validated);
                assert!(active.next().is_none());
                break;
            }
            assert!(
                start.elapsed() < DEADLINE,
                "migration did not switch: {seen:?}"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(
            acknowledgments(server, EXTRA),
            (Some(acknowledged), Some(acknowledged))
        );
        assert_eq!(links(server, CARRIER), carrier);
        assert_eq!(links(server, PathId::ZERO), self.initial);
        check_table(server, State::Open);
        Probe {
            initial: links(server, PathId::ZERO),
            binding,
            link,
            target,
        }
    }

    pub(in super::super) async fn retire_old_id(
        &self,
        client: &RefCell<ClientState>,
        server: &RefCell<ServerState>,
        migrated: &Probe,
    ) {
        use sakuya_var_int::VarIntField;
        use sakuya_wire_multipath::frame::path_connection_id::{
            PathRetireConnectionIdFrame, codec::write_path_retire_connection_id_frame,
        };

        let initial = registered(server, PathId::ZERO);
        let carrying = registered(server, CARRIER);
        let before = registered(server, EXTRA);
        assert_eq!(before, [(0, self.target.id), (1, migrated.target.id)]);
        assert_eq!(old_registration(server), (true, None));
        let frame = PathRetireConnectionIdFrame::new(
            VarIntField::shortest(EXTRA),
            VarIntField::shortest(VarInt::ZERO),
        );
        // The packet uses sequence zero on a different path. Only the
        // target's sequence zero retires, however often it is reported.
        let datagram = packet(client, destination(server, CARRIER, 0), 2, |payload| {
            write_path_retire_connection_id_frame(payload, frame);
            write_path_retire_connection_id_frame(payload, frame);
        });
        let start = std::time::Instant::now();
        send_on(&self.link, datagram).await;
        let after = loop {
            let current = registered(server, EXTRA);
            if current != before {
                let [(1, kept), (2, replacement)] = current.as_slice() else {
                    panic!("expected one replacement: {current:?}")
                };
                assert_eq!(*kept, migrated.target.id);
                assert!(
                    !initial
                        .iter()
                        .chain(&before)
                        .chain(&carrying)
                        .any(|(_, old)| old == replacement)
                );
                break current;
            }
            assert!(
                start.elapsed() < DEADLINE,
                "no retirement on path one: {current:?}"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        // This is the only retirement on the path. The controlled-clock
        // handshake test checks the exact boundary and repeated frames.
        let (retained, deadline) = old_registration(server);
        assert_eq!(retained, deadline.is_some());
        within("the old destination ID registration expires", async {
            while old_registration(server).0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(deadline.is_none_or(|at| std::time::Instant::now() >= at));
        assert_eq!(old_registration(server), (false, None));
        assert_eq!(registered(server, EXTRA), after);
        assert_eq!(registered(server, PathId::ZERO), initial);
        assert_eq!(registered(server, CARRIER), carrying);
        assert_eq!(links(server, PathId::ZERO), self.initial);
        check_table(server, State::Open);
    }
}

fn old_registration(server: &RefCell<ServerState>) -> (bool, Option<InstantOf<ServerChoices>>) {
    use sakuya_connection::{clock::LinkIdOf, v1::connection_ids::LocalConnectionIdRegistrationOf};
    server
        .borrow_mut()
        .operate(&ServerPath::at(EXTRA), |view| {
            let local =
                ViewField::<PathLocalConnectionIdsOf<ServerChoices>>::field(&view).local_strategy();
            let deadline = LocalConnectionIdStrategy::<
                LinkIdOf<ServerChoices>,
                InstantOf<ServerChoices>,
                LocalConnectionIdRegistrationOf<ServerChoices>,
            >::next_deadline(local);
            (local.is_registered(0), deadline)
        })
        .unwrap()
        .unwrap()
}

fn registered(server: &RefCell<ServerState>, path: PathId) -> Vec<(u64, NonEmptyCid)> {
    server
        .borrow_mut()
        .operate(&ServerPath::at(path), |view| {
            let local =
                ViewField::<PathLocalConnectionIdsOf<ServerChoices>>::field(&view).local_strategy();
            assert_eq!(local.issuance_error(), None);
            let active: Vec<_> = local.active().collect();
            for &(sequence, _) in &active {
                assert!(local.is_registered(sequence));
            }
            let last = active.last().expect("the path keeps active IDs").0;
            assert_eq!(
                local.next_sequence_number(),
                Some(VarInt::new(last + 1).unwrap())
            );
            active
        })
        .unwrap()
        .unwrap()
}

fn acknowledgments(
    server: &RefCell<ServerState>,
    path: PathId,
) -> (Option<PacketNumber>, Option<PacketNumber>) {
    server
        .borrow_mut()
        .operate(&ServerPath::at(path), |view| {
            let spaces = ViewField::<PacketNumbers>::field(&view);
            let state = spaces
                .0
                .get(PacketNumberSpaceKind::ApplicationData)
                .unwrap();
            (state.smallest_acked(), state.largest_acked())
        })
        .unwrap()
        .unwrap()
}
