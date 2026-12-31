//! This endpoint abandons a path: its PATH_ABANDON, the send side that ends with
//! it, and the datagrams sealed, handed to the link or lost around it.

use super::*;

// The client abandons prepared path one itself. The frame goes out on path
// zero, path one's send side ends with it, and the logical path waits for
// the peer's answer, which starts its retention and is not answered again.
#[test]
fn a_local_abandonment_ends_the_send_side_and_waits_for_the_answer() {
    use nitori_driver::{nitori_hetero::list_pat, request::NodeRequest};
    use sakuya_connection::kind::{ConnectionRequest, StartInitialPath};
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    let mut pair = with_reservation();
    let mut payload = Vec::new();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &payload);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, true, true));

    let root = KeyAddress::<Root, Root>::here();
    pair.client
        .test_lend::<_, StartInitialPath<ClientChoices, Parts>, _>(
            &root,
            |list_pat![requests, _]| {
                requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AbandonPath {
                        path: ADDITIONAL_PATH,
                        error: APPLICATION_ABANDON_PATH,
                    },
                ));
            },
        )
        .unwrap()
        .unwrap();
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    assert_eq!(
        answer(&mut pair, ADDITIONAL_PATH),
        Some(Answering::InFlight)
    );
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, false, true));
    assert!(!retained(&mut pair, ADDITIONAL_PATH));
    acknowledge_path_zero(&mut pair, 1002);
    assert_eq!(answer(&mut pair, ADDITIONAL_PATH), None);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, false, true));

    payload.clear();
    abandon(&mut payload);
    deliver(&mut pair, 1003, &payload);
    assert!(retained(&mut pair, ADDITIONAL_PATH));
    assert_eq!(answer(&mut pair, ADDITIONAL_PATH), None);
    let start = common::now();
    let mut tick = 0;
    while nodes(&mut pair, ADDITIONAL_PATH) != (false, false, false) {
        tick += 1;
        assert!(tick <= 2000, "the retention did not end within 2 s");
        advance_to(start + ms(tick));
        assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    }
    assert_open(&mut pair);
}

// The packets among `sent` that carry path one's PATH_ABANDON, in the
// order sent: whether each went on path one, and its error code.
fn carriers(sent: &[SentPacket]) -> Vec<(bool, TransportErrorCode)> {
    sent.iter()
        .filter_map(|packet| Some((packet.on_path_one, packet.abandons?)))
        .collect()
}

// Path zero's congestion window is full, so path one carries its own
// PATH_ABANDON. That datagram goes to the link and is the path's last,
// though the streams still have data for it. The frame is handed back
// with the rest of what path one had in flight, so path zero sends it
// once more.
#[test]
fn a_path_sends_nothing_after_the_datagram_carrying_its_own_abandonment() {
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    let (mut links, _first) = TwoLinks::path_zero_full();
    // fits in what the send buffer limit leaves beside the first
    let _second = links.queue_stream(12_000);
    let from = sent_count();
    links.abandon_path_one();
    links.poll();
    let sent = sent_from(from);
    let on_one = on_path_one(sent.clone());
    let (last, before) = on_one.split_last().expect("path one sent");
    assert_eq!(last.abandons, Some(APPLICATION_ABANDON_PATH), "{sent:?}");
    assert!(before.iter().all(|packet| packet.abandons.is_none()));
    assert_eq!(
        carriers(&sent),
        [
            (true, APPLICATION_ABANDON_PATH),
            (false, APPLICATION_ABANDON_PATH)
        ],
        "{sent:?}"
    );
    assert_eq!(links.accepted_on_extra(), on_one.len());
    assert!(!links.has_send_side());

    links.check_silent_while_path_zero_sends_the_stream();
}

// With both paths open, path zero carries path one's PATH_ABANDON. Path
// one sends nothing after it, though the stream has data left.
#[test]
fn a_path_sends_nothing_after_another_path_carries_its_abandonment() {
    let mut links = TwoLinks::new();
    let _stream = links.queue_stream(16_000);
    let from = sent_count();
    links.abandon_path_one();
    links.poll();
    let sealed = sent_from(from);
    let carrier = sealed
        .iter()
        .position(|packet| packet.abandons.is_some())
        .expect("a path carried the abandonment");
    assert!(!sealed[carrier].on_path_one, "{sealed:?}");
    assert!(
        sealed[carrier..].iter().all(|packet| !packet.on_path_one),
        "{sealed:?}"
    );
    assert!(!links.has_send_side());
    common::take_sent_markings();

    links.check_silent_while_path_zero_sends_the_stream();
}

// Path zero's congestion window is full and the link keeps path one's
// batch of two datagrams of stream data. The link takes the first, the
// client abandons path one, and the abandonment goes into a third datagram,
// which the link keeps with the second: the send side has ended. Returns the
// links, the stream data, and the count of packets sent before the stream.
fn abandoned_while_the_link_keeps_two_datagrams() -> (TwoLinks, impl Sized, usize) {
    use common::SendOutcome::Hold;

    let (links, first) = TwoLinks::path_zero_full();
    links.drain_path_one();
    let from = sent_count();
    common::plan_sends([Hold(1), Hold(1)]);
    let stream = links.queue_stream(2_000);
    links.poll();
    assert_eq!(
        common::take_batch_sizes(),
        [2],
        "two datagrams wait on the link"
    );
    // Path one's sender wakes before path zero's, so path one carries the
    // abandonment.
    common::release_held_send();
    links.abandon_path_one();
    links.poll();
    // The link took the first datagram. The second waits again with the
    // one carrying the abandonment, and the send side has ended.
    assert_eq!(links.accepted_on_extra(), 1);
    assert_eq!(common::take_batch_sizes(), [2]);
    assert!(!links.has_send_side());
    (links, (first, stream), from)
}

// The link keeps path one's batch while the client abandons the path,
// then takes one datagram at a time. The datagrams sealed up to the one
// carrying the abandonment all reach the link, after the send side ended.
#[test]
fn a_local_abandonment_hands_the_sealed_datagrams_to_the_link() {
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    let (links, _held, from) = abandoned_while_the_link_keeps_two_datagrams();
    common::release_held_send();
    links.poll();
    assert_eq!(links.accepted_on_extra(), 2);
    // Path zero carries the abandonment the link took, as the link takes it
    // (see the next test): a batch of one datagram, besides path one's.
    assert_eq!(common::take_batch_sizes(), [1, 1]);
    let sealed = on_path_one(sent_from(from));
    assert_eq!(sealed.len(), 3, "{sealed:?}");
    assert_eq!(sealed[2].abandons, Some(APPLICATION_ABANDON_PATH));
    assert!(
        sealed[..2]
            .iter()
            .all(|packet| packet.stream && packet.abandons.is_none())
    );
}

// What the link takes after the send side ended does not wait for a loss to
// go back to its frame sources, as what it took before does not. Path one's
// packets are neither acknowledged nor declared lost, and path one sends
// nothing more, yet path zero carries the abandonment as the link takes the
// datagram with it, and all of the stream data the two datagrams held once
// path zero's window opens.
#[test]
fn datagrams_the_link_takes_after_a_local_abandonment_go_back_at_once() {
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    let (mut links, _held, from) = abandoned_while_the_link_keeps_two_datagrams();
    let abandoned = sent_count();
    common::release_held_send();
    links.poll();
    assert_eq!(links.accepted_on_extra(), 2);
    let sealed: Vec<_> = stream_data_from(from)
        .into_iter()
        .filter(|(on_path_one, ..)| *on_path_one)
        .collect();
    let stream = sealed.first().expect("path one sealed stream data").1;
    assert!(sealed.iter().all(|(_, id, _)| *id == stream), "{sealed:?}");
    assert_eq!(covered_bytes(&sealed, true, stream), 2_000, "{sealed:?}");
    // The abandonment goes out on path zero at once, before any packet of
    // path zero is acknowledged, though its window is full.
    let sent = sent_from(abandoned);
    assert_eq!(
        carriers(&sent),
        [
            (true, APPLICATION_ABANDON_PATH),
            (false, APPLICATION_ABANDON_PATH)
        ],
        "{sent:?}"
    );

    // Path zero's packets are acknowledged, and its window opens.
    let payload = path_zero_ack(&mut links.client.borrow_mut());
    links.deliver(2000, &payload);
    let start = common::now();
    for tick in 1..=1000 {
        advance_to(start + ms(tick));
        links.poll();
    }
    let resent = stream_data_from(abandoned);
    assert_eq!(covered_bytes(&resent, false, stream), 2_000, "{resent:?}");
    let later = sent_from(abandoned);
    assert_eq!(
        on_path_one(later.clone()).len(),
        2,
        "path one sent only the datagrams the link took: {later:?}"
    );
    assert_eq!(
        carriers(&later),
        [
            (true, APPLICATION_ABANDON_PATH),
            (false, APPLICATION_ABANDON_PATH)
        ],
        "the abandonment is not sent a third time: {later:?}"
    );
    assert_eq!(links.accepted_on_extra(), 0);
}

// Both copies of the abandonment, the one path one carried and the one path
// zero carried, are acknowledged: path one's through path zero. The second
// acknowledgment finds the client's own abandonment settled, which is
// harmless.
#[test]
fn both_copies_of_a_local_abandonment_acknowledged_end_it_once() {
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    let (mut links, _first) = TwoLinks::path_zero_full();
    let from = sent_count();
    links.abandon_path_one();
    links.poll();
    let sent = sent_from(from);
    assert_eq!(
        carriers(&sent),
        [
            (true, APPLICATION_ABANDON_PATH),
            (false, APPLICATION_ABANDON_PATH)
        ],
        "{sent:?}"
    );
    assert!(client_answer(&mut links.client.borrow_mut(), ADDITIONAL_PATH).is_some());

    let payload = path_ack(&mut links.client.borrow_mut(), ADDITIONAL_PATH);
    links.deliver(2000, &payload);
    assert_eq!(
        client_answer(&mut links.client.borrow_mut(), ADDITIONAL_PATH),
        None,
        "the copy on path one ends the abandonment's wait"
    );
    let payload = path_zero_ack(&mut links.client.borrow_mut());
    links.deliver(2001, &payload);
    let start = common::now();
    for tick in 1..=1000 {
        advance_to(start + ms(tick));
        links.poll();
    }
    assert_eq!(
        client_answer(&mut links.client.borrow_mut(), ADDITIONAL_PATH),
        None
    );
    assert_client_open(&mut links.client.borrow_mut());
    assert!(!links.has_send_side());
}

// The same, but the peer abandons path one while the link keeps the
// batch: what the link did not take is dropped.
#[test]
fn a_peer_abandonment_drops_the_sealed_datagrams_the_link_did_not_take() {
    use common::SendOutcome::Hold;

    let (mut links, _first) = TwoLinks::path_zero_full();
    links.drain_path_one();
    let from = sent_count();
    common::plan_sends([Hold(1)]);
    let _stream = links.queue_stream(2_000);
    links.poll();
    assert_eq!(
        common::take_batch_sizes(),
        [2],
        "two datagrams wait on the link"
    );
    let mut payload = Vec::new();
    abandon(&mut payload);
    links.deliver(1002, &payload);
    assert!(!links.has_send_side());
    common::release_held_send();
    links.poll();
    assert_eq!(links.accepted_on_extra(), 1);
    let start = common::now();
    for tick in 1..=100 {
        advance_to(start + ms(tick));
        links.poll();
    }
    assert_eq!(links.accepted_on_extra(), 0);
    assert_eq!(on_path_one(sent_from(from)).len(), 1);
}

// Path one's own datagram carried the abandonment and is never
// acknowledged. The frame does not wait for that datagram to be lost: it
// goes again on path zero at once, with the same error code. Path zero's
// copy is acknowledged, and in the ten seconds after it neither path sends
// the frame a third time.
#[test]
fn an_abandonment_its_own_path_carried_is_sent_again_on_another_path_at_once() {
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    let (mut links, _first) = TwoLinks::path_zero_full();
    let from = sent_count();
    links.abandon_path_one();
    links.poll();
    let sent = sent_from(from);
    assert_eq!(
        carriers(&sent),
        [
            (true, APPLICATION_ABANDON_PATH),
            (false, APPLICATION_ABANDON_PATH)
        ],
        "{sent:?}"
    );
    assert_eq!(
        on_path_one(sent.clone())
            .last()
            .map(|packet| packet.abandons),
        Some(Some(APPLICATION_ABANDON_PATH)),
        "{sent:?}"
    );
    let payload = path_zero_ack(&mut links.client.borrow_mut());
    let from = sent_count();
    links.deliver(2000, &payload);
    let start = common::now();
    for tick in 1..=10_000 {
        advance_to(start + ms(tick));
        links.poll();
    }
    let later = sent_from(from);
    assert_eq!(carriers(&later), [], "{later:?}");
    assert!(later.iter().all(|packet| !packet.on_path_one), "{later:?}");
}
