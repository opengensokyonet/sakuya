//! The probe's steps around an abandoned path: the abandonment itself, what the
//! path still does or no longer does, and a candidate link path over its address.

use super::*;

impl Probe {
    // The peer's PATH_ABANDON ends this path's sending (RFC 10069 §3.4).
    // The same packet carries a challenge that an open path would answer
    // on this link, and stream data that shows the server processed it.
    pub(in super::super) async fn abandon(
        &self,
        client: &RefCell<ClientState>,
        number: u8,
        index: u64,
        data: &[u8],
    ) -> [u8; 8] {
        use sakuya_var_int::{VarIntField, VarIntWidth};
        use sakuya_wire_multipath::frame::path_abandon::{
            PathAbandonFrame, codec::write_path_abandon_frame,
        };
        use sakuya_wire_v1::{
            frame::stream::{StreamFrame, codec::write_stream_frame_with_length},
            stream_id::{Directionality, Initiator, StreamId},
        };

        let challenge = *b"abandons";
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
            write_path_abandon_frame(
                payload,
                PathAbandonFrame::new(
                    VarIntField::shortest(EXTRA),
                    VarIntField::shortest(TransportErrorCode::NO_ERROR),
                ),
            );
            write_path_challenge_frame(payload, PathChallengeFrame::new(challenge));
            write_stream_frame_with_length(payload, stream);
        });
        send_on(&self.link, datagram).await;
        challenge
    }

    // Call after the server has read the stream from `abandon`. Packets
    // sent before the abandonment may still arrive, but none may answer
    // the challenge that came with it.
    pub(in super::super) async fn check_silent(
        &self,
        client: &RefCell<ClientState>,
        server: &RefCell<ServerState>,
        return_id: NonEmptyCid,
        challenge: [u8; 8],
    ) {
        type Side = SendSide<ServerChoices, Parts>;
        assert!(
            server
                .borrow_mut()
                .operate(&Side::at(EXTRA), |_| ())
                .unwrap()
                .is_none(),
            "the abandoned path keeps its send side"
        );
        let mut largest = None;
        let until = tokio::time::Instant::now() + Duration::from_millis(200);
        while let Ok(datagram) = tokio::time::timeout_at(until, self.link.recv()).await {
            let datagram = datagram.unwrap();
            assert!(
                !echoes(
                    client,
                    return_id,
                    datagram.payload(),
                    &mut largest,
                    challenge
                ),
                "the abandoned path answered a challenge"
            );
        }
        assert_eq!(links(server, PathId::ZERO), self.initial);
    }

    // Before the abandonment, a probe from another port on this path makes
    // the server build a candidate there.
    pub(in super::super) async fn start_candidate(
        &self,
        client: &RefCell<ClientState>,
        server: &RefCell<ServerState>,
        address: SocketAddr,
        number: u8,
    ) -> Probe {
        let binding = bind();
        let peer = binding.local_address();
        let link = within("a candidate port on path one", binding.connect(address))
            .await
            .unwrap();
        let datagram = packet(client, self.target, number, |payload| {
            write_path_challenge_frame(payload, PathChallengeFrame::new(*b"candidat"));
        });
        send_on(&link, datagram).await;
        within("the server builds the candidate", async {
            while !links(server, EXTRA)
                .iter()
                .any(|seen| seen.peer == peer && seen.role == LinkPathRoleKind::Candidate)
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        Probe {
            initial: links(server, PathId::ZERO),
            binding,
            link,
            target: self.target,
        }
    }

    // Call right after `abandon` is sent. The abandonment ends the
    // candidate at once and moves the active link path to `Settling`, which
    // lasts three probe timeouts, far longer than this polls.
    pub(in super::super) async fn check_settling(
        &self,
        server: &RefCell<ServerState>,
        candidate: &Probe,
    ) {
        let active = self.binding.local_address();
        let candidate = candidate.binding.local_address();
        let start = std::time::Instant::now();
        let seen = loop {
            let seen = links(server, EXTRA);
            if seen
                .iter()
                .all(|link| link.role != LinkPathRoleKind::Active && link.peer != candidate)
            {
                break seen;
            }
            assert!(start.elapsed() < DEADLINE, "the abandonment left {seen:?}");
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        assert!(
            seen.iter()
                .any(|link| link.peer == active && link.role == LinkPathRoleKind::Settling),
            "{seen:?}"
        );
        assert!(
            seen.iter()
                .all(|link| link.role == LinkPathRoleKind::Settling),
            "{seen:?}"
        );
    }

    // After the abandonment, a packet on this path from a new port goes to
    // the receiver without a link path for the port. It carries a
    // challenge and stream data that shows the server processed it.
    pub(in super::super) async fn arrive_after_abandon(
        &self,
        client: &RefCell<ClientState>,
        address: SocketAddr,
        number: u8,
        index: u64,
        data: &[u8],
    ) -> Probe {
        use sakuya_var_int::{VarIntField, VarIntWidth};
        use sakuya_wire_v1::{
            frame::stream::{StreamFrame, codec::write_stream_frame_with_length},
            stream_id::{Directionality, Initiator, StreamId},
        };

        let binding = bind();
        let link = within("a new port after the abandonment", binding.connect(address))
            .await
            .unwrap();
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
            write_path_challenge_frame(payload, PathChallengeFrame::new(*b"too late"));
            write_stream_frame_with_length(payload, stream);
        });
        send_on(&link, datagram).await;
        Probe {
            initial: self.initial.clone(),
            binding,
            link,
            target: self.target,
        }
    }

    // Call after the server has read the stream from `arrive_after_abandon`:
    // the port has no link path, and the server sends nothing to it, not
    // even an answer to the challenge. The logical path can end meanwhile.
    pub(in super::super) async fn check_no_link_path(&self, server: &RefCell<ServerState>) {
        let peer = self.binding.local_address();
        assert!(links(server, EXTRA).iter().all(|link| link.peer != peer));
        let sent = tokio::time::timeout(Duration::from_millis(200), self.link.recv()).await;
        assert!(
            sent.is_err(),
            "the server sent to a port without a link path"
        );
        assert!(
            links_if_any(server, EXTRA)
                .unwrap_or_default()
                .iter()
                .all(|link| link.peer != peer)
        );
        assert_eq!(links(server, PathId::ZERO), self.initial);
    }

    // Once the retention interval has passed and the settling link path
    // has ended, whichever comes last, the server ends the logical path
    // and, its send side already gone, the path entry.
    pub(in super::super) async fn check_path_ended(&self, server: &RefCell<ServerState>) {
        type Root = Connection<ServerChoices, Parts>;
        type Entry = PathEntry<ServerChoices, Parts>;
        let entry = KeyAddress::<Root, _>::child::<Entry, _>(EXTRA);
        within("the abandoned path ends", async {
            while server
                .borrow_mut()
                .operate(&entry, |_| ())
                .unwrap()
                .is_some()
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        assert!(links_if_any(server, EXTRA).is_none());
        assert_eq!(links(server, PathId::ZERO), self.initial);
    }
}
