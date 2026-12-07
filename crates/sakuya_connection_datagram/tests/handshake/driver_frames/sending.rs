//! Fill packets with the DATAGRAM-first connection's declared writers.

use std::num::NonZeroUsize;

use nitori_driver::need::EmptyPos;

use super::*;

#[test]
fn the_datagram_first_sender_writes_both_parts_and_pads_in_the_v1_slot() {
    use kasen_handshake::engine::CryptoLevel;
    use sakuya_connection::{
        v1::{
            feedback::CryptoSummary,
            sending::{DatagramBatchOf, send_path::SendPathPhases as _},
        },
        write::PaddingSummary,
    };
    use sakuya_link::MIN_DATAGRAM_SIZE;
    use sakuya_recovery_v1::{
        packet_number_space::PacketNumberSpaceKind::{ApplicationData, Initial},
        send_journals::SendJournals,
    };
    use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;
    use sakuya_wire::parts::{Sum1, get};
    use sakuya_wire_datagram::MaxDatagramFrameSize;
    use sakuya_wire_v1::packet_number::PacketNumber;

    use super::super::native_sending::{install_one_rtt_keys, set_peer_connection_id};

    const APPLICATION_CRYPTO: &[u8] = b"application crypto";
    common::reset_links();
    advance_to(ms(0));
    let (start, args) = empty_server_args!(ProtocolParts).into_driver_inputs();
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        list![(), start],
        list![datagram_args(), args, ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    let link = link();
    let link_path = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    driver
        .run_scoped::<Root, EnqueueInitialPath, _>(&root, |needs| {
            kind::start_initial_path::<Choices, Protocol, EmptyPos>(
                needs,
                SoleLogicalPath,
                TestLink(link),
            );
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&root, |mut view| {
            let mut peer = TransportParameters::<Vec<u8>, Protocol>::new();
            peer.set(MaxDatagramFrameSize::new(VarInt::from_u32(1200)));
            *ViewField::<PeerTransportParameters<TransportParameterSlots<Protocol>>>::field_mut(
                &mut view,
            ) = PeerTransportParameters::Known(peer.known);
            view.requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddEstablished,
            ));
            let crypto =
                ViewField::<CryptoSender<CryptoSendBufferOf<Choices>>>::field_mut(&mut view);
            let _ = crypto.write(Bytes::from_static(b"initial crypto")).unwrap();
            crypto.move_output_to(CryptoLevel::OneRtt);
            let _ = crypto
                .write(Bytes::from_static(APPLICATION_CRYPTO))
                .unwrap();
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&path, |view| {
            let ids = ViewField::<ConnectionIdsOf<Choices>>::into_field(view);
            set_peer_connection_id(ids.destination_mut());
        })
        .unwrap()
        .unwrap();
    let entry = kind::link_entry_at::<Choices, Protocol>(link_path.route());
    driver
        .operate(&entry, |view| {
            ViewField::<AntiAmplification>::into_field(view)
                .received(sakuya_link::MIN_DATAGRAM_SIZE);
        })
        .unwrap()
        .unwrap();
    driver
        .run_scoped::<Root, InstallSendingKeys, _>(&root, |steps| {
            let (_, notify) = steps.next(install_one_rtt_keys);
            notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .unwrap();
    let key = driver
        .operate(&layer, |view| {
            let list_pat![queues, publisher] = view.into_fields::<List![
                NativeQueues,
                SendStrategyPublisher<PublisherOf<Choices, Protocol>>,
            ]>();
            DatagramQueues::<
                    CloseCauseOf<Choices, Protocol>,
                    SendTypes<Choices, Protocol>,
                >::send_held::<_, _>(
                    &mut queues.0,
                    publisher.publisher_mut(),
                    Bytes::from_static(b"datagram after crypto"),
                    &Default::default(),
                    &AnyActiveLinkPath,
                )
                .unwrap()
        })
        .unwrap()
        .unwrap();

    let mut batch = DatagramBatchOf::<Choices, Protocol, SentStateOf<Choices, Protocol>>::new(
        NonZeroUsize::new(4).unwrap(),
    );
    driver
        .run_scoped::<LinkNode, RunLinkPathSend, _>(&link_path, |mut sender| {
            let mut cx = Context::from_waker(Waker::noop());
            assert!(sender.fill_batch(&mut batch, &mut cx).unwrap().is_ready());
            let count = NonZeroUsize::new(batch.len()).unwrap();
            let (_, bytes) = batch
                .entries()
                .zip(batch.datagrams())
                .find(|(entry, _)| entry.initial.is_some())
                .expect("an Initial packet was filled");
            assert_eq!(bytes.len(), MIN_DATAGRAM_SIZE);
            sender.accept_datagrams(
                &mut batch,
                sakuya_link::SendAcceptance { count, at: ms(0) },
                ms(0),
                None,
            );
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&path, |view| {
            let journals = ViewField::<PathSendJournalsOf<Choices, Protocol>>::into_field(view);
            let packet = PacketNumber::ZERO..=PacketNumber::ZERO;
            let initial = journals.journals_mut().get_mut(Initial).unwrap()
                .take_acknowledged(&packet).next().unwrap();
            let application = journals.journals_mut().get_mut(ApplicationData).unwrap()
                .take_acknowledged(&packet).next().unwrap();
            let is_padding = |summary: &FeedbackSummaryOf<Choices, Protocol>| {
                matches!(summary, Sum2::V1(v1) if get::<PaddingSummary, _, _>(v1).is_some())
            };
            assert!(initial.summaries.iter().chain(&application.summaries).any(is_padding));
            let application = application.summaries.iter()
                .filter(|summary| !is_padding(summary)).collect::<Vec<_>>();
            let [Sum2::V1(v1), Sum2::V0(Sum1::V0(datagram))] = application.as_slice() else {
                panic!("expected the core CRYPTO frame followed by the DATAGRAM: {application:?}");
            };
            let crypto = get::<CryptoSummary, _, _>(v1).unwrap();
            assert_eq!(crypto.level, CryptoLevel::OneRtt);
            assert_eq!(crypto.len, APPLICATION_CRYPTO.len());
            assert_eq!(datagram.key, key);
        })
        .unwrap()
        .unwrap();
}
