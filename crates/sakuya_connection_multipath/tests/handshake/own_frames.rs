//! A path's own application ACK and connection ID frames once the
//! handshake concludes with the multipath extension: PATH_ACK,
//! PATH_NEW_CONNECTION_ID and PATH_RETIRE_CONNECTION_ID, on path zero as
//! on the others, never the version 1 frames, which name path zero (RFC
//! 10069 §2.3, §3.2). Initial and Handshake packets keep their ACK frames.
//! The version 1 frames the peer sends still name path zero, and those
//! later in the packet that abandons path zero are ignored (§4).

use super::*;
use sakuya_wire_multipath::{
    error::APPLICATION_ABANDON_PATH,
    frame::path_abandon::{PathAbandonFrame, codec::write_path_abandon_frame},
};
use sakuya_wire_v1::frame::{
    FrameRun,
    new_connection_id::{NewConnectionIdFrame, codec::write_new_connection_id_frame},
    retire_connection_id::{RetireConnectionIdFrame, codec::write_retire_connection_id_frame},
};

// The ACK and connection ID frames of one packet the client sent, in
// either form.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Forms {
    level: EncryptionLevel,
    // Whether it went on path one, to the server's ID 0x51 or 0x52.
    on_path_one: bool,
    // ACK frames: the Largest Acknowledged.
    acks: Vec<u64>,
    // NEW_CONNECTION_ID and RETIRE_CONNECTION_ID frames: the sequence number.
    new_ids: Vec<u64>,
    retired: Vec<u64>,
    // The multipath forms: the path and the number, as in `Carried`.
    path_acks: Vec<(PathId, u64)>,
    path_new_ids: Vec<(PathId, u64)>,
    path_retired: Vec<(PathId, u64)>,
}

impl Forms {
    // Whether it carries one of the version 1 frames.
    fn has_v1_frames(&self) -> bool {
        !(self.acks.is_empty() && self.new_ids.is_empty() && self.retired.is_empty())
    }

    // Whether it carries one of the multipath frames.
    fn has_path_frames(&self) -> bool {
        !(self.path_acks.is_empty() && self.path_new_ids.is_empty() && self.path_retired.is_empty())
    }
}

// The packets the client sent from its `from`th sent packet on.
fn forms_from(from: usize) -> Vec<Forms> {
    let headers = common::events::sent_headers(Role::Client);
    common::events::sent_details(Role::Client)
        .into_iter()
        .zip(headers)
        .skip(from)
        .map(|((level, _, _, payload), header)| {
            let mut packet = Forms {
                level,
                on_path_one: level == EncryptionLevel::OneRtt
                    && (header[1..9] == [0x51; 8] || header[1..9] == [0x52; 8]),
                acks: Vec::new(),
                new_ids: Vec::new(),
                retired: Vec::new(),
                path_acks: Vec::new(),
                path_new_ids: Vec::new(),
                path_retired: Vec::new(),
            };
            for frame in Frames::new(&payload[..], PhantomData::<Parts>) {
                match frame.unwrap() {
                    Sum2::V0(FrameRun::Ack(ack)) => packet
                        .acks
                        .push(u64::from(ack.largest_acknowledged().get())),
                    Sum2::V0(FrameRun::NewConnectionId(new)) => {
                        packet.new_ids.push(u64::from(new.sequence_number().get()))
                    }
                    Sum2::V0(FrameRun::RetireConnectionId(retire)) => packet
                        .retired
                        .push(u64::from(retire.sequence_number().get())),
                    Sum2::V1(Frame::PathAck(ack)) => packet.path_acks.push((
                        ack.path_id().get(),
                        u64::from(ack.ack().largest_acknowledged().get()),
                    )),
                    Sum2::V1(Frame::PathNewConnectionId(new)) => packet
                        .path_new_ids
                        .push((new.path_id().get(), u64::from(new.sequence_number().get()))),
                    Sum2::V1(Frame::PathRetireConnectionId(retire)) => packet.path_retired.push((
                        retire.path_id().get(),
                        u64::from(retire.sequence_number().get()),
                    )),
                    _ => {}
                }
            }
            packet
        })
        .collect()
}

pub(super) fn ack_carriers(from: usize, path: PathId, largest: u64) -> Vec<bool> {
    forms_from(from)
        .into_iter()
        .filter(|packet| packet.path_acks.contains(&(path, largest)))
        .map(|packet| packet.on_path_one)
        .collect()
}

// The next sequence number path zero's local strategy issues.
fn next_local_sequence(links: &TwoLinks) -> VarInt {
    use sakuya_connection::v1::connection_ids::PathLocalConnectionIdsOf;

    links
        .client
        .borrow_mut()
        .operate(&Path::at(PathId::ZERO), |view| {
            ViewField::<PathLocalConnectionIdsOf<ClientChoices>>::field(&view)
                .local_strategy()
                .next_sequence_number()
                .unwrap()
        })
        .unwrap()
        .expect("path zero is there")
}

fn abandon_path_zero(payload: &mut Vec<u8>) {
    write_path_abandon_frame(
        payload,
        PathAbandonFrame::new(
            VarIntField::shortest(PathId::ZERO),
            VarIntField::shortest(APPLICATION_ABANDON_PATH),
        ),
    );
}

fn retire_v1(payload: &mut Vec<u8>, sequence: u32) {
    write_retire_connection_id_frame(
        payload,
        RetireConnectionIdFrame::new(VarIntField::shortest(VarInt::from_u32(sequence))),
    );
}

fn disclose_v1(payload: &mut Vec<u8>, sequence: u32, retire_prior_to: u32, byte: u8) {
    write_new_connection_id_frame(
        payload,
        NewConnectionIdFrame::new(
            VarIntField::shortest(VarInt::from_u32(sequence)),
            VarIntField::shortest(VarInt::from_u32(retire_prior_to)),
            NonEmptyCid::new(cid(&[byte; 8])).unwrap(),
            StatelessResetToken::new([byte; 16]),
        )
        .unwrap(),
    );
}

// The handshake's Initial and Handshake packets acknowledge with ACK
// frames. Once confirmed, path zero acknowledges with PATH_ACK, discloses
// with PATH_NEW_CONNECTION_ID and retires with PATH_RETIRE_CONNECTION_ID,
// while the peer's version 1 frames still name path zero.
#[test]
fn path_zero_writes_its_own_frames_in_the_multipath_form_once_confirmed() {
    let mut pair = pair();
    let client = &mut pair.client;
    assert!(confirmed!(client, ClientChoices, Role::Client));
    let handshake: Vec<_> = forms_from(0)
        .into_iter()
        .filter(|packet| packet.level != EncryptionLevel::OneRtt)
        .collect();
    assert!(
        handshake.iter().any(|packet| !packet.acks.is_empty()),
        "{handshake:?}"
    );
    assert!(
        handshake.iter().all(|packet| !packet.has_path_frames()),
        "{handshake:?}"
    );

    let from = sent_count();
    let mut payload = PING.to_vec();
    // The client retires the server's IDs below sequence four, and replaces
    // its own sequence one.
    disclose_v1(&mut payload, 4, 4, 0x54);
    retire_v1(&mut payload, 1);
    deliver(&mut pair, 1000, &payload);
    run_pair(&mut pair, 50);
    assert_eq!(
        offers(&mut pair, PathId::ZERO).unwrap(),
        [(4, cid(&[0x54; 8]))]
    );
    let sent: Vec<_> = forms_from(from)
        .into_iter()
        .filter(|packet| packet.level == EncryptionLevel::OneRtt)
        .collect();
    assert!(
        sent.iter().all(|packet| !packet.has_v1_frames()),
        "{sent:?}"
    );
    let path_frames = |frames: fn(&Forms) -> &Vec<(PathId, u64)>| -> Vec<(PathId, u64)> {
        sent.iter()
            .flat_map(|packet| frames(packet).clone())
            .collect()
    };
    assert!(
        path_frames(|packet| &packet.path_acks).contains(&(PathId::ZERO, 1000)),
        "{sent:?}"
    );
    assert!(
        path_frames(|packet| &packet.path_retired).contains(&(PathId::ZERO, 0)),
        "{sent:?}"
    );
    let disclosed = path_frames(|packet| &packet.path_new_ids);
    assert!(
        !disclosed.is_empty() && disclosed.iter().all(|(path, _)| *path == PathId::ZERO),
        "{sent:?}"
    );
    assert_open(&mut pair.client.connection().borrow_mut());
}

// Path one, with its own active link path, acknowledges its packets with
// PATH_ACK and retires with PATH_RETIRE_CONNECTION_ID in its own packets:
// an ACK frame there would acknowledge path zero's packets instead, and
// a RETIRE_CONNECTION_ID would retire one of path zero's IDs.
#[test]
fn path_one_writes_its_own_frames_in_the_multipath_form() {
    let mut links = TwoLinks::new();
    let from = sent_count();
    {
        let mut client = links.client.borrow_mut();
        arrive(&mut client, ADDITIONAL_PATH, 0..=1);
        wake_senders(&mut client, &links.path_zero);
    }
    links.poll();
    let mut payload = Vec::new();
    disclose_retiring_before(&mut payload, 2, 0x53, 1);
    links.deliver(1002, &payload);
    let start = common::now();
    for tick in 1..=50 {
        advance_to(start + ms(tick));
        links.poll();
    }
    let sent = forms_from(from);
    let own: Vec<_> = sent.iter().filter(|packet| packet.on_path_one).collect();
    assert!(own.iter().all(|packet| !packet.has_v1_frames()), "{sent:?}");
    assert!(
        own.iter()
            .any(|packet| packet.path_acks.contains(&(ADDITIONAL_PATH, 1))),
        "{sent:?}"
    );
    assert!(
        own.iter()
            .any(|packet| packet.path_retired.contains(&(ADDITIONAL_PATH, 0))),
        "{sent:?}"
    );
    // Path zero's own packets carry none of the version 1 frames either.
    assert!(
        sent.iter()
            .filter(|packet| packet.level == EncryptionLevel::OneRtt)
            .all(|packet| !packet.has_v1_frames()),
        "{sent:?}"
    );
    assert_open(&mut links.client.borrow_mut());
}

// In the packet carrying PATH_ABANDON for path zero, a later
// NEW_CONNECTION_ID that conflicts with path zero's sequence zero is
// ignored, as a PATH_NEW_CONNECTION_ID for path zero would be, though
// path zero's send side ends only after the packet.
#[test]
fn a_new_connection_id_after_path_zero_is_abandoned_in_the_same_packet_is_ignored() {
    let mut links = TwoLinks::new();
    let mut payload = Vec::new();
    abandon_path_zero(&mut payload);
    // Sequence zero is the server's handshake ID: another ID for it
    // violates RFC 9000 §19.15.
    disclose_v1(&mut payload, 0, 0, 0x99);
    links.deliver(1002, &payload);
    assert_open(&mut links.client.borrow_mut());
}

// Likewise a later RETIRE_CONNECTION_ID issues no new ID for path zero.
#[test]
fn a_retire_connection_id_after_path_zero_is_abandoned_in_the_same_packet_is_ignored() {
    let mut links = TwoLinks::new();
    let before = next_local_sequence(&links);
    assert!(before > VarInt::from_u32(1));
    let mut payload = Vec::new();
    abandon_path_zero(&mut payload);
    retire_v1(&mut payload, 1);
    links.deliver(1002, &payload);
    assert_eq!(next_local_sequence(&links), before);
    assert_open(&mut links.client.borrow_mut());
}

#[path = "own_acks.rs"]
mod own_acks;
