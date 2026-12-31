//! Frames of a path that another path's packets carry (RFC 10069 §§4.1,
//! 4.4–4.5): ACKs and connection ID frames when no active link path can
//! carry the minimum, and ACKs after a send side ends.
//!
//! A dedicated receiver routes PING packets to path one. To isolate wakes,
//! `arrive` records packets directly without the receive notification.

use super::*;
use core::{marker::PhantomData, ops::RangeInclusive};
use nitori_driver::nitori_hetero::sum::Sum2;
use sakuya_connection::v1::driver_declarations::{
    PathAckObligationsOf, PathReceiveJournals, PathSendJournalsOf,
};
use sakuya_recovery_v1::{
    ack_obligation::AckObligation as _,
    packet_number_space::PacketNumberSpaceKind::ApplicationData, send_journals::SendJournals as _,
};
use sakuya_wire_multipath::frame::{
    Frame,
    path_ack::{PathAckFrame, codec::write_path_ack_frame},
};
use sakuya_wire_v1::{encryption_level::EncryptionLevel, frame::set::Frames};

type Client = Transport<client::ClientDriver>;

// The path frames one 1-RTT packet carries, by the path they name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Carried {
    number: u64,
    // Whether it went on path one, to the server's ID 0x51 or 0x52.
    on_path_one: bool,
    // PATH_ACK frames: the path and its Largest Acknowledged.
    acks: Vec<(PathId, u64)>,
    // PATH_NEW_CONNECTION_ID frames: the path and the sequence number.
    new_ids: Vec<(PathId, u64)>,
    // PATH_RETIRE_CONNECTION_ID frames: the path and the sequence number.
    retired: Vec<(PathId, u64)>,
}

impl Carried {
    fn names(&self, path: PathId) -> bool {
        [&self.acks, &self.new_ids, &self.retired]
            .into_iter()
            .flatten()
            .any(|(named, _)| *named == path)
    }
}

// The 1-RTT packets `role` sent from its `from`th sent packet on, with
// the frames they carry for other paths than their own: a path writes its
// own in the same forms (`own_frames.rs`).
fn carried_from(role: Role, from: usize) -> Vec<Carried> {
    let headers = common::events::sent_headers(role);
    common::events::sent_details(role)
        .into_iter()
        .zip(headers)
        .skip(from)
        .filter(|((level, ..), _)| *level == EncryptionLevel::OneRtt)
        .map(|((_, number, _, payload), header)| {
            let mut packet = Carried {
                number,
                on_path_one: header[1..9] == [0x51; 8] || header[1..9] == [0x52; 8],
                acks: Vec::new(),
                new_ids: Vec::new(),
                retired: Vec::new(),
            };
            for frame in Frames::new(&payload[..], PhantomData::<Parts>) {
                match frame.unwrap() {
                    Sum2::V1(Frame::PathAck(ack)) => packet.acks.push((
                        ack.path_id().get(),
                        u64::from(ack.ack().largest_acknowledged().get()),
                    )),
                    Sum2::V1(Frame::PathNewConnectionId(new)) => packet
                        .new_ids
                        .push((new.path_id().get(), u64::from(new.sequence_number().get()))),
                    Sum2::V1(Frame::PathRetireConnectionId(retire)) => packet.retired.push((
                        retire.path_id().get(),
                        u64::from(retire.sequence_number().get()),
                    )),
                    _ => {}
                }
            }
            let own = if packet.on_path_one {
                ADDITIONAL_PATH
            } else {
                PathId::ZERO
            };
            for frames in [&mut packet.acks, &mut packet.new_ids, &mut packet.retired] {
                frames.retain(|(path, _)| *path != own);
            }
            packet
        })
        .collect()
}

// Packets `numbers` of `path` arrived now, each ack-eliciting.
fn arrive(client: &mut Client, path: PathId, numbers: RangeInclusive<u64>) {
    let at = common::now();
    let runs: Vec<_> = client
        .operate(&Path::at(path), |view| {
            let journal = ViewField::<PathReceiveJournals<Duration>>::into_field(view)
                .spaces_mut()
                .get_mut(ApplicationData)
                .expect("the path receives 1-RTT packets");
            numbers
                .clone()
                .map(|number| {
                    let number = PacketNumber::new(number).unwrap();
                    let below = journal.received_run_below(number);
                    let admission = journal.admit(number).expect("a new packet");
                    journal.record(admission, at, None);
                    (number, below)
                })
                .collect()
        })
        .unwrap()
        .expect("the logical path exists");
    client
        .operate(&Path::at(path), |view| {
            let obligation = ViewField::<PathAckObligationsOf<ClientChoices>>::into_field(view)
                .spaces_mut()
                .get_mut(ApplicationData)
                .expect("the path acknowledges 1-RTT packets");
            for (number, below) in runs {
                obligation.record(number, at, true, false, below);
            }
        })
        .unwrap()
        .unwrap();
}

// Stand in for the notification of `arrive`'s packets: wake every sender,
// as `WakeCarriers` does for a path that cannot send its own ACK frames.
fn wake_senders(client: &mut Client, link: &TestLinkId) {
    use multipath::driver_declarations::PathControlPending;
    use sakuya_connection::{
        kind::LinkPath,
        v1::{driver_declarations::WakeLinkPlanners, send_planning::DriverLinkPathPlannerOf},
    };

    let link = Path::below(
        PathId::ZERO,
        KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(link.clone()),
    );
    client
        .operate(&link, |view| {
            let planner =
                ViewField::<DriverLinkPathPlannerOf<ClientChoices, Parts>>::into_field(view);
            WakeLinkPlanners::<ClientChoices, Parts, PathControlPending, DatagramAcceptance>::wake(
                core::iter::once(planner),
            );
        })
        .unwrap()
        .unwrap();
}

// The packet number ranges a path's receive journal holds.
fn received(client: &mut Client, path: PathId) -> Vec<RangeInclusive<u64>> {
    client
        .operate(&Path::at(path), |view| {
            ViewField::<PathReceiveJournals<Duration>>::into_field(view)
                .spaces_mut()
                .get_mut(ApplicationData)
                .unwrap()
                .ranges()
                .iter()
                .map(|range| u64::from(*range.start())..=u64::from(*range.end()))
                .collect()
        })
        .unwrap()
        .unwrap()
}

// A PATH_ACK for every packet the client has sent on path zero but `lost`.
pub(super) fn ack_path_zero_except(client: &mut Client, lost: &[u64]) -> Vec<u8> {
    let next = client
        .operate(&Path::at(PathId::ZERO), |view| {
            ViewField::<PathSendJournalsOf<ClientChoices, Parts>>::into_field(view)
                .journals_mut()
                .get(ApplicationData)
                .unwrap()
                .next_packet_number()
        })
        .unwrap()
        .unwrap();
    let mut lost = lost.to_vec();
    lost.sort_unstable();
    // Descending ranges, each ending below the next lost packet.
    let mut ranges = Vec::new();
    let mut top = u64::from(next);
    for &number in lost.iter().rev() {
        if number + 1 < top {
            ranges.push(number + 1..=top - 1);
        }
        top = number;
    }
    if top > 0 {
        ranges.push(0..=top - 1);
    }
    let mut payload = Vec::new();
    write_path_ack_frame(
        &mut payload,
        PathAckFrame::from_packet_ranges(
            VarIntField::shortest(PathId::ZERO),
            ranges.into_iter().map(|range| {
                PacketNumber::new(*range.start()).unwrap()
                    ..=PacketNumber::new(*range.end()).unwrap()
            }),
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap(),
    );
    payload
}

// A packet with only a PING frame.
const PING: [u8; 1] = [0x01];

// Let the client send a packet a while after the ones it sent so far, and
// before any probe timeout: two PING packets, numbered `number` and the
// next, which it acknowledges at once. An acknowledgment of that packet
// alone declares the earlier ones lost by the time threshold.
fn prompt_ack(links: &mut TwoLinks, number: u32) {
    advance_to(common::now() + ms(5));
    links.deliver(number, &PING);
    links.deliver(number + 1, &PING);
}

fn prompt_pair_ack(pair: &mut Connected, number: u32) {
    advance_to(common::now() + ms(5));
    deliver(pair, number, &PING);
    deliver(pair, number + 1, &PING);
}

// Advance tick by tick for up to `ticks` milliseconds, calling `poll` at
// each, until a client packet from its `from`th sent packet on satisfies
// `found`; then the time and the packet.
fn run_until(
    mut poll: impl FnMut(),
    from: usize,
    ticks: u64,
    found: impl Fn(&Carried) -> bool,
) -> Option<(Duration, Carried)> {
    let start = common::now();
    for tick in 0..=ticks {
        advance_to(start + ms(tick));
        poll();
        if let Some(packet) = carried_from(Role::Client, from).into_iter().find(&found) {
            return Some((common::now(), packet));
        }
    }
    None
}

// The peer retires the ID of path one's first disclosure. Path one has no
// link path, so path zero carries the PATH_RETIRE_CONNECTION_ID, and its
// resend once that packet is lost.
#[test]
fn retirement_of_a_path_without_link_path_goes_on_path_zero_and_again_after_loss() {
    let mut links = TwoLinks::prepared();
    let path_zero = offers_of(&links, PathId::ZERO);
    let from = sent_count();
    let mut payload = Vec::new();
    disclose_retiring_before(&mut payload, 2, 0x53, 1);
    links.deliver(1002, &payload);
    let sent = carried_from(Role::Client, from);
    let carriers: Vec<_> = sent
        .iter()
        .filter(|packet| !packet.retired.is_empty())
        .collect();
    assert_eq!(carriers.len(), 1, "{sent:?}");
    assert_eq!(carriers[0].retired, [(ADDITIONAL_PATH, 0)]);
    assert!(!carriers[0].on_path_one);
    let lost = carriers[0].number;

    prompt_ack(&mut links, 1003);
    let from = sent_count();
    let payload = ack_path_zero_except(&mut links.client.borrow_mut(), &[lost]);
    links.deliver(1005, &payload);
    let (_, again) = run_until(
        || links.poll(),
        from,
        1000,
        |packet| !packet.retired.is_empty(),
    )
    .expect("the retirement was sent again");
    assert_eq!(again.retired, [(ADDITIONAL_PATH, 0)]);
    assert!(!again.on_path_one);
    assert_eq!(offers_of(&links, PathId::ZERO), path_zero);
    assert_open(&mut links.client.borrow_mut());
}

fn offers_of(links: &TwoLinks, path: PathId) -> Option<Vec<(u64, ConnectionId)>> {
    links
        .client
        .borrow_mut()
        .operate(&Side::at(path), |view| {
            let ids = ViewField::<PathDestinationConnectionIdsOf<ClientChoices>>::field(&view);
            DestinationConnectionIdStrategy::<
                TestLinkId,
                Duration,
                common::TestResetTokenRegistrar,
            >::offer(ids.destination(), &links.path_zero)
            .map(|offer| (offer.sequence, offer.id))
            .collect()
        })
        .unwrap()
}

fn assert_open(client: &mut Client) {
    client
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            let close =
                ViewField::<CloseReasonRecord<v1::CloseCauseOf<ClientChoices, Parts>>>::field(
                    &view,
                );
            assert!(close.reason().is_none(), "{:?}", close.reason());
        })
        .unwrap()
        .unwrap();
}

// The client's nodes for `path`: entry, send side, logical path.
fn nodes_of(links: &TwoLinks, path: PathId) -> (bool, bool, bool) {
    let mut client = links.client.borrow_mut();
    let entry = KeyAddress::<Root, Root>::child::<Entry, _>(path);
    (
        client.operate(&entry, |_| ()).unwrap().is_some(),
        client.operate(&Side::at(path), |_| ()).unwrap().is_some(),
        client.operate(&Path::at(path), |_| ()).unwrap().is_some(),
    )
}

// The peer abandons path one. Its late packets are acknowledged on path
// zero, from path one's own journal and obligation, until its retention
// ends; a PATH_ACK lost in a packet with nothing else is not repeated before
// more of them arrive, and no connection ID frame for path one follows the
// abandonment.
#[test]
fn an_abandoned_paths_acknowledgments_go_on_path_zero_until_its_retention_ends() {
    let mut links = TwoLinks::prepared();
    let mut payload = Vec::new();
    abandon(&mut payload);
    links.deliver(1002, &payload);
    assert_eq!(nodes_of(&links, ADDITIONAL_PATH), (true, false, true));
    let from_abandonment = sent_count();
    let path_zero_received = received(&mut links.client.borrow_mut(), PathId::ZERO);

    let from = sent_count();
    {
        let mut client = links.client.borrow_mut();
        arrive(&mut client, ADDITIONAL_PATH, 0..=1);
        wake_senders(&mut client, &links.path_zero);
    }
    links.poll();
    let sent = carried_from(Role::Client, from);
    assert!(
        sent.iter()
            .any(|packet| packet.acks.contains(&(ADDITIONAL_PATH, 1))),
        "{sent:?}"
    );
    assert!(sent.iter().all(|packet| !packet.on_path_one));
    // Path one's packets stay out of path zero's journal.
    assert_eq!(
        received(&mut links.client.borrow_mut(), PathId::ZERO),
        path_zero_received
    );
    // Their acknowledgment trims path one's journal.
    let payload = path_zero_ack(&mut links.client.borrow_mut());
    links.deliver(1003, &payload);
    assert_eq!(
        received(&mut links.client.borrow_mut(), ADDITIONAL_PATH),
        []
    );

    let from = sent_count();
    {
        let mut client = links.client.borrow_mut();
        arrive(&mut client, ADDITIONAL_PATH, 2..=3);
        wake_senders(&mut client, &links.path_zero);
    }
    links.poll();
    let sent = carried_from(Role::Client, from);
    let carrier = sent
        .iter()
        .find(|packet| packet.acks.contains(&(ADDITIONAL_PATH, 3)))
        .unwrap_or_else(|| panic!("{sent:?}"))
        .number;
    prompt_ack(&mut links, 1004);
    let from = sent_count();
    let payload = ack_path_zero_except(&mut links.client.borrow_mut(), &[carrier]);
    links.deliver(1006, &payload);
    let repeated = run_until(
        || links.poll(),
        from,
        50,
        |packet| packet.names(ADDITIONAL_PATH),
    );
    assert!(repeated.is_none(), "{repeated:?}");
    let from = sent_count();
    {
        let mut client = links.client.borrow_mut();
        arrive(&mut client, ADDITIONAL_PATH, 4..=5);
        wake_senders(&mut client, &links.path_zero);
    }
    links.poll();
    let sent = carried_from(Role::Client, from);
    let next = sent
        .iter()
        .find(|packet| packet.names(ADDITIONAL_PATH))
        .unwrap_or_else(|| panic!("{sent:?}"));
    assert_eq!(next.acks, [(ADDITIONAL_PATH, 5)]);
    assert!(!next.on_path_one);

    // The retention ends the logical path; nothing names path one after.
    let start = common::now();
    let mut tick = 0;
    while nodes_of(&links, ADDITIONAL_PATH).2 {
        tick += 1;
        assert!(tick <= 2000, "the retention did not end within 2 s");
        advance_to(start + ms(tick));
        links.poll();
    }
    let ended = sent_count();
    let start = common::now();
    for tick in 1..=200 {
        advance_to(start + ms(tick));
        links.poll();
    }
    let sent = carried_from(Role::Client, from_abandonment);
    assert!(
        sent.iter()
            .all(|packet| packet.new_ids.is_empty() && packet.retired.is_empty()),
        "{sent:?}"
    );
    assert!(
        carried_from(Role::Client, ended)
            .iter()
            .all(|packet| !packet.names(ADDITIONAL_PATH))
    );
    let payload = path_zero_ack(&mut links.client.borrow_mut());
    links.deliver(1007, &payload);
    assert!(!nodes_of(&links, ADDITIONAL_PATH).2);
    assert_open(&mut links.client.borrow_mut());
}

// After the peer abandons path one, a late packet on it arms its ACK
// delay. Nothing else is due on path zero by then, so only the expiring
// ACK delay of path one wakes path zero to carry its PATH_ACK.
#[test]
fn an_abandoned_paths_ack_delay_wakes_path_zero() {
    let mut links = TwoLinks::prepared();
    // Path zero has nothing outstanding and nothing to acknowledge.
    let start = common::now();
    advance_to(start + ms(30));
    links.poll();
    let payload = path_zero_ack(&mut links.client.borrow_mut());
    links.deliver(1002, &payload);

    // A late packet of path one, due by `delay` later; path zero carries
    // its PATH_ACK with the retirement it sends for path one.
    let arrived = common::now();
    let delay = ms(25);
    arrive(&mut links.client.borrow_mut(), ADDITIONAL_PATH, 0..=0);
    advance_to(arrived + ms(8));
    let from = sent_count();
    let mut payload = Vec::new();
    disclose_retiring_before(&mut payload, 2, 0x53, 1);
    links.deliver(1003, &payload);
    let sent = carried_from(Role::Client, from);
    let carrier = sent
        .iter()
        .find(|packet| packet.acks.contains(&(ADDITIONAL_PATH, 0)))
        .unwrap_or_else(|| panic!("{sent:?}"));
    assert_eq!(carrier.retired, [(ADDITIONAL_PATH, 0)]);
    let lost = carrier.number;

    // The peer abandons path one, and the carrier is lost once the
    // client's answer is acknowledged. Path one's ACK is due again by its
    // first deadline; path zero's own is due later, and the retirement
    // of the abandoned path is not sent again.
    advance_to(arrived + ms(12));
    let mut payload = Vec::new();
    abandon(&mut payload);
    links.deliver(1004, &payload);
    assert_eq!(nodes_of(&links, ADDITIONAL_PATH), (true, false, true));
    advance_to(arrived + ms(13));
    let from = sent_count();
    let payload = ack_path_zero_except(&mut links.client.borrow_mut(), &[lost]);
    links.deliver(1005, &payload);
    let sent = carried_from(Role::Client, from);
    assert!(
        sent.iter().all(|packet| !packet.names(ADDITIONAL_PATH)),
        "{sent:?}"
    );

    let (at, packet) = run_until(
        || links.poll(),
        from,
        60,
        |packet| packet.names(ADDITIONAL_PATH),
    )
    .expect("path one's PATH_ACK was sent");
    assert_eq!(packet.acks, [(ADDITIONAL_PATH, 0)]);
    assert!(packet.retired.is_empty());
    assert!(
        at <= arrived + delay,
        "sent at {at:?}, due by {:?}",
        arrived + delay
    );
}

// Path one and path two are prepared without link paths. One datagram of
// path zero carries both paths' PATH_ACK and PATH_NEW_CONNECTION_ID
// frames; when it is lost, each frame returns to its own path and is sent
// again.
// A path with an active link path and a send side carries its own frames:
// path zero writes none of them.
#[test]
fn a_path_with_its_own_link_path_carries_its_own_frames() {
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
    let sent = carried_from(Role::Client, from);
    assert!(
        sent.iter()
            .filter(|packet| !packet.on_path_one)
            .all(|packet| !packet.names(ADDITIONAL_PATH)),
        "{sent:?}"
    );
    assert_open(&mut links.client.borrow_mut());
}

fn disclose_on(payload: &mut Vec<u8>, path: PathId, sequence: u8, byte: u8, floor: u8) {
    write_path_new_connection_id_frame(
        payload,
        PathNewConnectionIdFrame::new(
            VarIntField::shortest(path),
            VarIntField::shortest(VarInt::from(sequence)),
            VarIntField::shortest(VarInt::from(floor)),
            NonEmptyCid::new(cid(&[byte; 8])).unwrap(),
            StatelessResetToken::new([byte; 16]),
        )
        .unwrap(),
    );
}

// The frames a run of packets carries for other paths, as sets: the
// PATH_ACK and the PATH_RETIRE_CONNECTION_ID frames.
type Targets = (
    std::collections::BTreeSet<(PathId, u64)>,
    std::collections::BTreeSet<(PathId, u64)>,
);

fn targets(packets: &[Carried]) -> Targets {
    (
        packets
            .iter()
            .flat_map(|packet| packet.acks.clone())
            .collect(),
        packets
            .iter()
            .flat_map(|packet| packet.retired.clone())
            .collect(),
    )
}

// Poll the client of `pair` for `ticks` milliseconds.
fn run_pair(pair: &mut Connected, ticks: u64) {
    let start = common::now();
    for tick in 1..=ticks {
        advance_to(start + ms(tick));
        assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    }
}

// Path one and path two are prepared without link paths, and the peer
// retires the first ID of each. Once the retirements are lost, one
// datagram of path zero carries both paths' PATH_ACK and
// PATH_RETIRE_CONNECTION_ID frames; lost in turn, each frame returns to
// the path it names and is sent again.
#[test]
fn one_datagram_carries_two_paths_acks_and_retirements_and_each_returns_to_its_path() {
    let two = PathId::new(2);
    let mut pair = connect(multipath_args(Some(two)), initially_limited());
    let mut payload = Vec::new();
    for (path, byte) in [(ADDITIONAL_PATH, 0x51), (two, 0x61)] {
        disclose_on(&mut payload, path, 0, byte, 0);
        disclose_on(&mut payload, path, 1, byte + 1, 0);
    }
    write_max_path_id_frame(
        &mut payload,
        MaxPathIdFrame::new(VarIntField::shortest(two)),
    );
    deliver(&mut pair, 1000, &payload);
    run_pair(&mut pair, 5);
    for path in [ADDITIONAL_PATH, two] {
        assert!(
            pair.client
                .operate(&Path::at(path), |_| ())
                .unwrap()
                .is_some(),
            "path {path} is prepared"
        );
    }
    let from = sent_count();
    let mut payload = Vec::new();
    for (path, byte) in [(ADDITIONAL_PATH, 0x53), (two, 0x63)] {
        disclose_on(&mut payload, path, 2, byte, 1);
    }
    deliver(&mut pair, 1001, &payload);
    let sent = carried_from(Role::Client, from);
    let first: Vec<_> = sent
        .iter()
        .filter(|packet| !packet.retired.is_empty())
        .map(|packet| packet.number)
        .collect();
    let retired = [(ADDITIONAL_PATH, 0), (two, 0)].into();
    assert_eq!(targets(&sent).1, retired, "{sent:?}");

    // Packets of both paths arrive after the client's next packet, then
    // the retirements are lost: one datagram carries all four frames.
    prompt_pair_ack(&mut pair, 1002);
    arrive(
        &mut pair.client.connection().borrow_mut(),
        ADDITIONAL_PATH,
        0..=1,
    );
    arrive(&mut pair.client.connection().borrow_mut(), two, 0..=1);
    let from = sent_count();
    let payload = ack_path_zero_except(&mut pair.client.connection().borrow_mut(), &first);
    deliver(&mut pair, 1004, &payload);
    run_pair(&mut pair, 5);
    let again = carried_from(Role::Client, from);
    let carrier = again
        .iter()
        .find(|packet| packet.acks.len() == 2)
        .unwrap_or_else(|| panic!("{again:?}"));
    assert_eq!(carrier.acks, [(ADDITIONAL_PATH, 1), (two, 1)]);
    assert_eq!(carrier.retired, [(ADDITIONAL_PATH, 0), (two, 0)]);
    assert!(again.iter().all(|packet| packet.number == carrier.number
        || !(packet.names(ADDITIONAL_PATH) || packet.names(two))));
    let resent = targets(&again);
    let second = carrier.number;

    // Lost again, every frame is sent again for the path it names.
    prompt_pair_ack(&mut pair, 1005);
    let from = sent_count();
    let lost: Vec<_> = first.iter().copied().chain([second]).collect();
    let payload = ack_path_zero_except(&mut pair.client.connection().borrow_mut(), &lost);
    deliver(&mut pair, 1007, &payload);
    run_pair(&mut pair, 5);
    let third = carried_from(Role::Client, from);
    assert_eq!(targets(&third), resent, "{third:?}");
    assert_open(&mut pair.client.connection().borrow_mut());
}

#[path = "own_frames.rs"]
mod own_frames;

// Six other paths are prepared without link paths, more send sides than a
// fill loan keeps inline. Path zero's datagrams carry the PATH_RETIRE and
// PATH_ACK frames of every one of them, and its own packets are
// acknowledged.
#[test]
fn path_zero_carries_the_frames_of_more_other_paths_than_a_loan_keeps_inline() {
    let last = PathId::new(6);
    let others: Vec<PathId> = (1..=6).map(PathId::new).collect();
    // Path zero and six more: the client's budget holds all seven.
    let mut pair = connect(multipath_args(Some(last)), initially_limited());
    let byte = |path: PathId| 0x70 + 0x10 * u8::try_from(path.get()).unwrap();
    let mut payload = Vec::new();
    for &path in &others {
        disclose_on(&mut payload, path, 0, byte(path), 0);
        disclose_on(&mut payload, path, 1, byte(path) + 1, 0);
    }
    write_max_path_id_frame(
        &mut payload,
        MaxPathIdFrame::new(VarIntField::shortest(last)),
    );
    deliver(&mut pair, 1000, &payload);
    run_pair(&mut pair, 5);
    for &path in &others {
        assert!(
            pair.client
                .operate(&Path::at(path), |_| ())
                .unwrap()
                .is_some(),
            "path {path} is prepared"
        );
    }

    // The peer retires the first ID of each: path zero carries all six.
    let from = sent_count();
    let mut payload = Vec::new();
    for &path in &others {
        disclose_on(&mut payload, path, 2, byte(path) + 2, 1);
    }
    deliver(&mut pair, 1001, &payload);
    let sent = carried_from(Role::Client, from);
    let retired = others.iter().map(|&path| (path, 0)).collect();
    assert_eq!(targets(&sent).1, retired, "{sent:?}");

    // Packets of every path arrive after the client's next packet, and the
    // client's packets on path zero are acknowledged: the acknowledgments
    // of all six paths go on path zero.
    prompt_pair_ack(&mut pair, 1002);
    for &path in &others {
        arrive(&mut pair.client.connection().borrow_mut(), path, 0..=1);
    }
    let from = sent_count();
    let payload = ack_path_zero_except(&mut pair.client.connection().borrow_mut(), &[]);
    deliver(&mut pair, 1004, &payload);
    run_pair(&mut pair, 5);
    let again = carried_from(Role::Client, from);
    let acked = others.iter().map(|&path| (path, 1)).collect();
    assert_eq!(targets(&again).0, acked, "{again:?}");
    assert_open(&mut pair.client.connection().borrow_mut());
}

fn set_path_one_ceiling(links: &TwoLinks, ceiling: usize) {
    use sakuya_connection::role::ActiveLinkPath;

    common::set_link_ceiling(&links.extra, ceiling);
    common::report_link_ceiling_changed(&links.extra);
    links.poll();
    links
        .client
        .borrow_mut()
        .operate(&Side::at(ADDITIONAL_PATH), |view| {
            assert!(ViewField::<ActiveLinkPath<TestLinkId>>::field(&view).is_active(&links.extra));
        })
        .unwrap()
        .expect("path one still has a send side");
}

fn ping_path_one(links: &mut TwoLinks, routing: &Routing, id: ConnectionId, number: u32) {
    let over = links.extra.clone();
    symmetric_nat::deliver_on_c_prime(links, routing, &over, id, number, &PING);
    let received = received(&mut links.client.borrow_mut(), ADDITIONAL_PATH);
    assert!(
        received
            .iter()
            .any(|range| range.contains(&u64::from(number)))
    );
}

#[test]
fn path_zero_acknowledges_a_ping_on_an_active_path_below_the_minimum() {
    let mut links = TwoLinks::new();
    let id = cid(&[0x71; 8]);
    let routing = symmetric_nat::route_path_one(&links, id);
    set_path_one_ceiling(&links, 1172);
    let from = sent_count();
    ping_path_one(&mut links, &routing, id, 0);
    advance_to(common::now() + ms(25));
    links.poll();
    assert_eq!(own_frames::ack_carriers(from, ADDITIONAL_PATH, 0), [false]);
    assert!(sent_from(from).iter().all(|packet| !packet.on_path_one));
}

#[test]
fn losing_the_minimum_wakes_path_zero_for_an_already_due_ack() {
    let links = TwoLinks::new();
    // Leave an immediate ACK pending without notifying either sender.
    arrive(&mut links.client.borrow_mut(), ADDITIONAL_PATH, 0..=1);
    let from = sent_count();
    set_path_one_ceiling(&links, 1172);
    assert_eq!(own_frames::ack_carriers(from, ADDITIONAL_PATH, 1), [false]);
}

#[test]
fn an_active_path_resumes_its_own_acks_at_the_minimum() {
    let mut links = TwoLinks::new();
    let id = cid(&[0x71; 8]);
    let routing = symmetric_nat::route_path_one(&links, id);
    set_path_one_ceiling(&links, 1172);
    let from = sent_count();
    ping_path_one(&mut links, &routing, id, 0);
    advance_to(common::now() + ms(25));
    links.poll();
    assert_eq!(own_frames::ack_carriers(from, ADDITIONAL_PATH, 0), [false]);

    set_path_one_ceiling(&links, 1200);
    let from = sent_count();
    ping_path_one(&mut links, &routing, id, 1);
    // Give path zero a packet to fill while path one's ACK can ride along.
    let arrived = common::now();
    prompt_ack(&mut links, 1002);
    assert!(sent_from(from).iter().any(|packet| !packet.on_path_one));
    advance_to(arrived + ms(25));
    links.poll();
    assert_eq!(own_frames::ack_carriers(from, ADDITIONAL_PATH, 1), [true]);
}

#[test]
fn path_zero_carries_retirements_of_an_active_path_below_the_minimum() {
    let mut links = TwoLinks::new();
    set_path_one_ceiling(&links, 1172);
    let from = sent_count();
    let mut payload = Vec::new();
    disclose_retiring_before(&mut payload, 2, 0x53, 1);
    links.deliver(1002, &payload);
    let sent = carried_from(Role::Client, from);
    assert!(
        sent.iter()
            .any(|packet| !packet.on_path_one && packet.retired.contains(&(ADDITIONAL_PATH, 0))),
        "{sent:?}"
    );
}
