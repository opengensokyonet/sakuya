use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_wire_v1::{header::VERSION, packet_number::PacketNumber};

use super::*;

pub(super) fn client_initial(number: u32, frames: &[u8]) -> Bytes {
    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let keys = v1::keys::DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client);
    let mut packet = vec![0xc3]; // Initial with a four-byte packet number
    packet.extend_from_slice(&VERSION.to_be_bytes());
    packet.push(u8::try_from(CLIENT_DCID.len()).unwrap());
    packet.extend_from_slice(&CLIENT_DCID);
    packet.push(u8::try_from(CLIENT_CID.len()).unwrap());
    packet.extend_from_slice(&CLIENT_CID);
    packet.push(0); // no token
    let length = u16::try_from(MIN_DATAGRAM_SIZE - packet.len() - size_of::<u16>()).unwrap();
    packet.extend_from_slice(&(0x4000 | length).to_be_bytes());
    let number_at = packet.len();
    packet.extend_from_slice(&number.to_be_bytes());
    let payload_at = packet.len();
    packet.extend_from_slice(frames);
    packet.resize(MIN_DATAGRAM_SIZE, 0);
    keys.packet()
        .seal(
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut packet,
            payload_at,
        )
        .unwrap();
    keys.header().apply(&mut packet, number_at).unwrap();
    Bytes::from(packet)
}

#[test]
fn a_draining_link_path_drops_the_send_its_link_holds() {
    common::reset_links();
    common::reset_close_policy();
    common::reset_migration();
    events::reset();
    advance_to(ms(0));
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<ServerChoices, Parts>(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::Validated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let sakuya_connection::v1::handshake::Started {
        connection,
        handshake: _handshake,
    } = sakuya_connection::connection_driver::Connection::<ServerDriver>::start(
        TestClock,
        list![start],
        list![args, false, ()],
        SoleLogicalPath,
        TestLink(link.clone()),
    );
    let mut server = ConnectionDriver::exclusive(connection).unwrap();
    let outer = Outer::new();

    common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
    advance_to(ms(5));
    routing.deliver(client_initial(0, &[0x01]), &link); // PING
    assert!(outer.poll(&mut server).is_pending());
    assert_eq!(common::take_batch_sizes(), [1], "the ACK, held by the link");
    assert!(common::take_sent().is_empty());

    advance_to(ms(7));
    let no_error = [0x1c, 0x00, 0x00, 0x00]; // transport CONNECTION_CLOSE
    routing.deliver(client_initial(1, &no_error), &link);
    assert!(outer.poll(&mut server).is_pending());
    let at = LogicalPath::<ServerChoices, Parts>::below(
        SoleLogicalPath,
        KeyAddress::child::<LinkPath<ServerChoices, Parts>, _>(link),
    );
    let draining = server
        .operate(&at, |view| {
            ViewField::<sakuya_connection::role::driver::LinkPathExpiry<std::time::Duration>>::field(
                &view,
            )
            .is_closing()
        })
        .unwrap()
        .unwrap();
    let before_draining = KeyAddress::<ServerRoot, ServerRoot>::child::<
        sakuya_connection::kind::BeforeDraining<ServerChoices, Parts>,
        _,
    >(());
    assert!(draining);
    assert!(server.operate(&before_draining, |_| ()).unwrap().is_none());

    common::release_held_send();
    advance_to(ms(8));
    assert!(outer.poll(&mut server).is_pending());
    let sent = common::take_sent();
    assert!(
        sent.is_empty(),
        "the draining path sent its previously held datagram: {sent:?}"
    );
    assert!(common::take_batch_sizes().is_empty());
}
