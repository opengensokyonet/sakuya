//! The sockets as addresses leave and come back.

use super::*;

#[test]
fn an_address_on_several_interfaces_has_one_socket_with_the_lowest_of_them() {
    run(async {
        let mut interfaces = interfaces(&[(3, &["192.0.2.5/24"]), (2, &["192.0.2.5/24"])]);
        let coverage = host(IpVersions::V4);
        let sockets = open(&coverage, 443, &interfaces).unwrap();
        assert_eq!(asked(), [at("192.0.2.5:443")]);
        let first = Arc::downgrade(&socket_at(&sockets, "192.0.2.5:443"));

        // It is not that of the higher one.
        interfaces.apply(leaves(3, "192.0.2.5/24"));
        interfaces.apply(comes(3, "192.0.2.5/24"));
        assert!(follow(&sockets, &coverage, &interfaces).sockets.is_empty());
        assert!(first.upgrade().is_some());

        interfaces.apply(leaves(2, "192.0.2.5/24"));
        sockets.keep(&interfaces);
        assert!(open_at(&sockets).is_empty());
        assert!(first.upgrade().is_none());
        follow(&sockets, &coverage, &interfaces);
        assert_eq!(open_at(&sockets), [at("192.0.2.5:443")]);
        // The new one is that of the interface that is left.
        interfaces.apply(comes(2, "192.0.2.5/24"));
        interfaces.apply(leaves(2, "192.0.2.5/24"));
        assert!(follow(&sockets, &coverage, &interfaces).sockets.is_empty());
    });
}

#[test]
fn a_socket_stays_when_a_lower_interface_gets_its_address_too() {
    run(async {
        let mut interfaces = interfaces(&[(2, &[]), (3, &["192.0.2.5/24"])]);
        let coverage = host(IpVersions::V4);
        let sockets = open(&coverage, 443, &interfaces).unwrap();
        let first = Arc::downgrade(&socket_at(&sockets, "192.0.2.5:443"));
        interfaces.apply(comes(2, "192.0.2.5/24"));
        assert!(follow(&sockets, &coverage, &interfaces).sockets.is_empty());
        assert!(first.upgrade().is_some());
    });
}

#[test]
fn a_socket_closes_when_its_address_leaves_and_a_new_one_opens_when_it_is_back() {
    run(async {
        let mut interfaces = three();
        let coverage = host(IpVersions::V4);
        let sockets = open(&coverage, 443, &interfaces).unwrap();
        let first = Arc::downgrade(&socket_at(&sockets, "192.0.2.5:443"));
        asked();

        assert_eq!(interfaces.apply(leaves(2, "192.0.2.5/24")), Change::Loss);
        assert!(follow(&sockets, &coverage, &interfaces).sockets.is_empty());
        assert_eq!(
            open_at(&sockets),
            all_at(&["127.0.0.1:443", "198.51.100.5:443"])
        );
        assert!(first.upgrade().is_none());
        assert!(asked().is_empty());

        interfaces.apply(comes(2, "192.0.2.5/24"));
        let found = follow(&sockets, &coverage, &interfaces);
        assert_eq!(found.sockets.len(), 1);
        assert_eq!(asked(), [at("192.0.2.5:443")]);
    });
}

/// The address is on another interface now, so the system would give a socket
/// there, and a binding of that interface could not have the port. A send that
/// has outlived its link asks for one without the link having an end.
#[test]
fn a_link_has_no_socket_opened_at_an_address_that_has_moved() {
    run(async {
        let mut interfaces = three();
        let coverage = one_interface(&interfaces, 2, IpVersions::V4);
        let sockets = open(&coverage, 443, &interfaces).unwrap();
        let link = entry(&interfaces, 2, "192.0.2.5:443", "192.0.2.77:9");
        asked();

        interfaces.apply(leaves(2, "192.0.2.5/24"));
        interfaces.apply(comes(3, "192.0.2.5/24"));
        sockets.keep(&interfaces);

        let error = sender(&sockets, &interfaces, &link).err().unwrap();
        assert_eq!(error.raw_os_error(), Some(sys::ADDRESS_NOT_AVAILABLE));
        assert!(asked().is_empty());
        assert!(open_at(&sockets).is_empty());
    });
}

#[test]
fn a_socket_someone_holds_is_taken_up_again_when_its_address_is_back() {
    run(async {
        let mut interfaces = three();
        let coverage = host(IpVersions::V4);
        let sockets = open(&coverage, 443, &interfaces).unwrap();
        let held = socket_at(&sockets, "192.0.2.5:443");
        read(&sockets);
        asked();

        interfaces.apply(leaves(2, "192.0.2.5/24"));
        follow(&sockets, &coverage, &interfaces);
        assert_eq!(open_at(&sockets).len(), 2);
        // One more change while it is away does not lose sight of it.
        interfaces.apply(leaves(3, "198.51.100.5/24"));
        follow(&sockets, &coverage, &interfaces);

        interfaces.apply(comes(2, "192.0.2.5/24"));
        let found = follow(&sockets, &coverage, &interfaces);
        assert!(Arc::ptr_eq(&found.sockets[0], &held));
        assert!(Arc::ptr_eq(&socket_at(&sockets, "192.0.2.5:443"), &held));
        // A second one could not have been opened.
        assert!(asked().is_empty());
        assert_eq!(found.retry_after, None);
        send_to("192.0.2.5:443", b"back");
        assert_eq!(read_next(&sockets).await, [b"back"]);
    });
}

#[test]
fn a_port_taken_where_a_socket_has_just_gone_is_tried_again_sooner_but_once() {
    run(async {
        let mut interfaces = three();
        let coverage = host(IpVersions::V4);
        let sockets = open(&coverage, 443, &interfaces).unwrap();
        interfaces.apply(leaves(2, "192.0.2.5/24"));
        interfaces.apply(comes(2, "192.0.2.5/24"));
        // Nobody holds it any more.
        sockets.keep(&interfaces);
        let places = Places::of(&coverage, &interfaces);
        let retry_after = || sockets.open_missing(&places, &interfaces).retry_after;

        // Another error has nothing to do with it, and a send is not what tries
        // again.
        refuse("192.0.2.5", Refusal::Broken);
        assert_eq!(retry_after(), Some(REOPEN_AFTER));
        refuse("192.0.2.5", Refusal::Taken(443));
        let link = entry(&interfaces, 2, "192.0.2.5:443", "192.0.2.77:9");
        assert!(sender(&sockets, &interfaces, &link).is_err());

        assert_eq!(retry_after(), Some(Duration::from_secs(1)));
        assert_eq!(retry_after(), Some(Duration::from_secs(5)));
        allow("192.0.2.5");
        assert_eq!(retry_after(), None);
        assert_eq!(open_at(&sockets).len(), 3);
    });
}

#[test]
fn a_socket_someone_holds_is_taken_up_again_when_its_address_only_has_a_new_number() {
    run(async {
        let mut interfaces = three();
        let coverage = host(IpVersions::V4);
        let sockets = open(&coverage, 443, &interfaces).unwrap();
        let held = socket_at(&sockets, "192.0.2.5:443");
        asked();

        // Both before anybody looked.
        interfaces.apply(leaves(2, "192.0.2.5/24"));
        interfaces.apply(comes(2, "192.0.2.5/24"));
        sockets.keep(&interfaces);
        assert_eq!(open_at(&sockets).len(), 2);
        let found = follow(&sockets, &coverage, &interfaces);
        assert!(Arc::ptr_eq(&found.sockets[0], &held));
        assert!(asked().is_empty());
        // It goes by the new number now.
        assert!(follow(&sockets, &coverage, &interfaces).sockets.is_empty());
    });
}

#[test]
fn a_socket_taken_up_again_is_read_once_whatever_it_was_doing() {
    run(async {
        let mut interfaces = interfaces(&[(2, &["192.0.2.5/24"])]);
        let coverage = host(IpVersions::V4);
        let sockets = open(&coverage, 443, &interfaces).unwrap();
        let held = socket_at(&sockets, "192.0.2.5:443");
        let mut come_back = || {
            interfaces.apply(leaves(2, "192.0.2.5/24"));
            interfaces.apply(comes(2, "192.0.2.5/24"));
            assert_eq!(follow(&sockets, &coverage, &interfaces).sockets.len(), 1);
        };

        // It is new, and among those to read.
        come_back();
        assert_eq!(read(&sockets), [None]);
        // It waits.
        come_back();
        assert_eq!(read(&sockets), [None]);
        // The reader has it in hand, and then puts it back or waits for more.
        held.put_back();
        let in_hand = sockets.ready.take_ready().unwrap();
        come_back();
        assert!(sockets.ready.take_ready().is_none());
        in_hand.put_back();
        assert_eq!(read(&sockets), [None]);
        held.put_back();
        let in_hand = sockets.ready.take_ready().unwrap();
        come_back();
        in_hand.wait_for_more().unwrap();
        assert!(sockets.ready.take_ready().is_none());

        // Something came while it was out of the table, seen or not.
        send_to("192.0.2.5:443", b"unseen");
        come_back();
        assert_eq!(read_next(&sockets).await, [b"unseen"]);
        send_to("192.0.2.5:443", b"seen");
        sockets.ready.readable().await;
        come_back();
        assert_eq!(read(&sockets), [Some(b"seen".to_vec()), None]);
        send_to("192.0.2.5:443", b"later");
        assert_eq!(read_next(&sockets).await, [b"later"]);
    });
}

#[test]
fn a_reader_that_waits_is_woken_for_a_socket_that_is_new() {
    run(async {
        let mut interfaces = interfaces(&[(2, &[])]);
        let coverage = host(IpVersions::V4);
        let sockets = open(&coverage, 443, &interfaces).unwrap();
        interfaces.apply(comes(2, "192.0.2.5/24"));
        let reading = async { read_next(&sockets).await };
        let opening = async {
            tokio::task::yield_now().await;
            follow(&sockets, &coverage, &interfaces);
            send_to("192.0.2.5:443", b"hello");
        };
        let (read, ()) = join(reading, opening).await;
        assert_eq!(read, [b"hello"]);
    });
}

#[test]
fn an_ended_binding_has_no_socket_and_opens_none() {
    run(async {
        let interfaces = three();
        let coverage = one_address(&interfaces, 2, "192.0.2.5");
        let sockets = open(&coverage, 443, &interfaces).unwrap();
        let link = entry(&interfaces, 2, "192.0.2.5:443", "192.0.2.77:9");
        assert!(sender(&sockets, &interfaces, &link).is_ok());
        let only = Arc::downgrade(&socket_at(&sockets, "192.0.2.5:443"));
        asked();

        sockets.close();

        assert!(only.upgrade().is_none());
        sockets.keep(&interfaces);
        let reopened = sockets.open_missing(&Places::of(&coverage, &interfaces), &interfaces);
        assert!(reopened.sockets.is_empty() && reopened.retry_after.is_none());
        assert!(sender(&sockets, &interfaces, &link).is_err());
        assert!(asked().is_empty());
    });
}

#[test]
fn nothing_is_wanted_for_a_binding_whose_address_or_interface_is_gone() {
    let mut interfaces = three();
    let address = one_address(&interfaces, 2, "192.0.2.5");
    let interface = one_interface(&interfaces, 3, IpVersions::Both);
    interfaces.apply(leaves(2, "192.0.2.5/24"));
    interfaces.apply(comes(2, "192.0.2.5/24"));
    assert!(Places::of(&address, &interfaces).wanted.is_empty());
    assert_eq!(Places::of(&interface, &interfaces).wanted.len(), 3);
    interfaces.apply(crate::network::Update::InterfaceGone(index(3)));
    assert!(Places::of(&interface, &interfaces).wanted.is_empty());
}
