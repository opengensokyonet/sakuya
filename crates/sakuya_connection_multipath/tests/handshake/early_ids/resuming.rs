//! A packet can wait for its link path while a different path closes the connection.

use super::*;
use common::events::{self, Recorded};
use nitori_driver::{need::EmptyPos, react::Reaction};
use sakuya_connection::{
    kind::LinkPath,
    send_strategy::LinkPathRoleKind,
    v1::{
        aead_usage::AeadUsage,
        component_events::PathValidationConcluded,
        events::{CloseTrigger, EventInitiator},
        input::driver::{PathInput, WakeValidation},
    },
};
use sakuya_var_int::VarIntWidth;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        connection_close::{
            CloseErrorCode, ConnectionCloseFrame, codec::write_connection_close_frame,
        },
        crypto::{CryptoFrame, codec::write_crypto_frame},
    },
};

type ServerPath = LogicalPath<ServerChoices, Parts>;
type ServerLink = LinkPath<ServerChoices, Parts>;

// The fixture only registers a receiver for path zero. Give the already
// prepared second path a separate router and an empty queue. Wake the
// waiting receive call through the old input so it can arm the new queue.
fn route_path_one(pair: &mut Connected, id: ConnectionId) -> Routing {
    let (routing, receiver) = Routing::new(&[id]);
    pair.server
        .operate(&ServerPath::at(ADDITIONAL_PATH), |view| {
            type Input = PathInput<ServerChoices, Parts>;
            let input = ViewField::<Input>::into_field(view);
            let replacement = Input::new(Some(receiver), input.limits());
            let mut old = std::mem::replace(input, replacement);
            <WakeValidation<ServerChoices, Parts> as Reaction<PathValidationConcluded>>::run::<
                EmptyPos,
            >(&mut old, ());
        })
        .unwrap()
        .expect("the server prepared path one");
    assert!(pair.server_outer.poll(&mut pair.server).is_pending());
    routing
}

fn crypto_payload() -> Vec<u8> {
    let mut crypto = Vec::new();
    write_crypto_frame(
        &mut crypto,
        CryptoFrame::new(
            VarIntField::shortest(VarInt::ZERO),
            VarIntWidth::One,
            &b"x"[..],
        )
        .unwrap(),
    );
    crypto
}

#[test]
fn a_packet_waiting_for_a_candidate_is_dropped_when_the_other_path_drains() {
    let mut pair = connect(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
    );
    let id = cid(&[0x71; 8]);
    let routing = route_path_one(&mut pair, id);
    let extra = link();
    let candidate = ServerPath::below(
        ADDITIONAL_PATH,
        KeyAddress::child::<ServerLink, _>(extra.clone()),
    );
    assert!(pair.server.operate(&candidate, |_| ()).unwrap().is_none());

    let crypto = crypto_payload();
    let mut close = Vec::new();
    write_connection_close_frame(
        &mut close,
        ConnectionCloseFrame::new(
            CloseErrorCode::Application {
                code: VarIntField::shortest(VarInt::from_u32(7).into()),
            },
            VarIntWidth::One,
            &b"bye"[..],
        )
        .unwrap(),
    );
    let (waiting, closing) = pair
        .client
        .operate(&KeyAddress::<Root, Root>::here(), |view| {
            let keys = ViewField::<Keys>::field(&view);
            (
                seal_packet(keys, ADDITIONAL_PATH, id, 1000, &crypto),
                seal_packet(keys, PathId::ZERO, cid(&SERVER_CID), 1001, &close),
            )
        })
        .unwrap()
        .unwrap();

    // Both receivers are ready before the poll. The first yields to
    // install its candidate, giving the second the next receive turn.
    let from = events::recorded(Role::Server).len();
    routing.deliver(waiting, &extra);
    pair.server_routing.deliver(closing, &pair.server_link);
    assert!(pair.server_outer.poll(&mut pair.server).is_pending());

    // This link could only have been created after the CRYPTO packet
    // authenticated. It was still a candidate when path zero drained it.
    let role = link_role!(pair.server, ServerChoices, ADDITIONAL_PATH, &extra)
        .expect("the new link path was admitted before the close");
    assert_eq!(role, LinkPathRoleKind::Draining);
    let recorded = events::recorded(Role::Server);
    let observed = &recorded[from..];
    let closed = observed
        .iter()
        .position(|event| {
            matches!(
                event,
                Recorded::Closed {
                    initiator: EventInitiator::Remote,
                    trigger: CloseTrigger::PeerClose
                }
            )
        })
        .expect("the server received the peer close on path zero");
    assert!(observed[closed + 1..].iter().any(|event| matches!(
        event,
        Recorded::Dropped { level: Some(EncryptionLevel::OneRtt), reason } if reason == "Draining"
    )), "{observed:?}");
    assert!(
        !observed.iter().any(|event| matches!(
            event,
            Recorded::Received {
                level: EncryptionLevel::OneRtt,
                number: 1000,
                ..
            }
        )),
        "{observed:?}"
    );
}

/// Beyond the integrity limit no packet is processed any more (RFC 9001 §6.6),
/// also none that was opened before: the close ends the candidate, which has
/// no recovery layer yet.
#[test]
fn a_packet_waiting_for_a_candidate_is_dropped_when_the_other_path_crosses_the_integrity_limit() {
    let mut pair = connect(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
    );
    let id = cid(&[0x71; 8]);
    let routing = route_path_one(&mut pair, id);
    let extra = link();
    let crypto = crypto_payload();
    let (waiting, forged) = pair
        .client
        .operate(&KeyAddress::<Root, Root>::here(), |view| {
            let keys = ViewField::<Keys>::field(&view);
            (
                seal_packet(keys, ADDITIONAL_PATH, id, 1000, &crypto),
                seal_packet(keys, PathId::ZERO, cid(&SERVER_CID), 1001, &crypto),
            )
        })
        .unwrap()
        .unwrap();
    let mut forged = forged.to_vec();
    *forged.last_mut().unwrap() ^= 1;
    type ServerRoot = Connection<ServerChoices, Parts>;
    pair.server
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            // no AEAD has a higher limit
            *ViewField::<AeadUsage>::into_field(view) = AeadUsage::having_failed(1 << 52);
        })
        .unwrap()
        .unwrap();

    let from = events::recorded(Role::Server).len();
    routing.deliver(waiting, &extra);
    pair.server_routing
        .deliver(Bytes::from(forged), &pair.server_link);
    assert!(pair.server_outer.poll(&mut pair.server).is_pending());

    let recorded = events::recorded(Role::Server);
    let observed = &recorded[from..];
    let closed = observed
        .iter()
        .position(|event| {
            matches!(
                event,
                Recorded::Closed {
                    initiator: EventInitiator::Local,
                    ..
                }
            )
        })
        .expect("the forged packet on path zero closed the connection");
    assert!(
        observed[closed + 1..].iter().any(|event| matches!(
            event,
            Recorded::Dropped { level: Some(EncryptionLevel::OneRtt), reason } if reason == "NoLinkPath"
        )),
        "{observed:?}"
    );
    assert!(
        !observed.iter().any(|event| matches!(
            event,
            Recorded::Received {
                level: EncryptionLevel::OneRtt,
                number: 1000,
                ..
            }
        )),
        "{observed:?}"
    );
}
