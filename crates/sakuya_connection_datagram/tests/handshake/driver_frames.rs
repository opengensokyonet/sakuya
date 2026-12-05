#[path = "driver_frames/sending.rs"]
mod sending;

use super::*;

use core::{
    marker::PhantomData,
    task::{Context, Waker},
};
use datagram::{DatagramQueues, driver::infer_datagram_receiver};
use nitori_driver::{
    capability::ContributionOf,
    driver::{Driver, ViewField},
    nitori_hetero::list_pat,
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    dispatch::{DispatchFacts, ReceivedProtection},
    kind::{Connection, ConnectionPriority, ConnectionRequest, Established, LogicalPath},
    share::SoleLogicalPath,
    v1::{CloseCauseOf, send::SendTypes},
};
use sakuya_wire::parts::{In, Sum2};
use sakuya_wire_v1::frame::{FrameRun, set::Frames};

type ProtocolParts = DatagramFirst;
type Root = Connection<ServerChoices, ProtocolParts>;
type Path = LogicalPath<ServerChoices, ProtocolParts>;
type Layer = Established<ServerChoices, ProtocolParts>;
type LinkNode = sakuya_connection::kind::LinkPath<ServerChoices, ProtocolParts>;

const _: ContributionOf<DatagramOwner, sakuya_connection::dispatch::FrameReceivers, DriverChoices> =
    infer_datagram_receiver::<ServerChoices, ProtocolParts, In<0>>();

pub struct DriverChoices;
native_datagram_composition! {
    DriverChoices, ProtocolParts;
    order [first];
    scoped {
        [InstallSendingKeys] on [kind::Connection<Choices, Protocol>] needs [
            SequentialNeeds<List![
                Mut<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>,
                Fire<SendKeysChanged>,
            ]>
        ];
    }
}

#[test]
fn the_extension_first_formal_handshake_writes_its_local_limit_and_can_reject_early_data() {
    use sakuya_connection::v1::{
        advancing::phases::ResumptionInputs, parameters::ResumingParameters,
    };
    use sakuya_wire_datagram::MaxDatagramFrameSize;
    use sakuya_wire_v1::transport_parameters::codec::write_transport_parameters;

    let maximum = MaxDatagramFrameSize::new(VarInt::from_u32(1200));
    for (remembered_limit, expected) in [(1000, true), (1400, false)] {
        let (start, v1) = preread_server_args!(ProtocolParts).into_driver_inputs();
        let mut datagram = datagram_args();
        datagram.transport_parameters = list![Some(maximum)];
        let mut driver = Driver::<DriverChoices>::new(
            TestClock,
            list![(), start],
            list![datagram, v1, ()],
            ConnectionPriority::Normal,
        );

        let mut remembered = TransportParameters::<Bytes, ProtocolParts>::new();
        remembered.set(MaxDatagramFrameSize::new(VarInt::from_u32(
            remembered_limit,
        )));
        let mut encoded = Vec::new();
        write_transport_parameters(&mut encoded, remembered, Role::Server).unwrap();
        let remembered = Bytes::from(encoded);
        driver
            .run_scoped::<Root, HandshakeParameters, _>(&KeyAddress::here(), |mut batch| {
                let mut resuming = ResumingParameters::new(&remembered, None);
                batch.resume_parameters(&mut resuming);
                assert_eq!(resuming.accepted(), expected);
            })
            .unwrap()
            .unwrap();

        assert_datagram_handshake_limit!(driver, Root, ProtocolParts, maximum);
    }
}

#[test]
fn the_driver_keeps_datagram_and_version_1_in_protocol_order() {
    let mut datagram = datagram_args();
    datagram.queues.receive.bytes = 1234;
    let datagram_parameters = datagram.transport_parameters;
    let v1 = empty_server_args!(ProtocolParts);
    let v1_parameters = v1.common.transport_parameters;
    let (start, v1) = v1.into_driver_inputs();
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        list![(), start],
        list![datagram, v1, ()],
        ConnectionPriority::Normal,
    );
    driver
        .operate(&KeyAddress::here(), |view| {
            let list_pat![datagram, v1, config] = view.into_fields::<List![
                LocalTransportParameters<sakuya_connection_datagram::Part>,
                LocalTransportParameters<v1::Part>,
                datagram::DatagramQueuesConfig<datagram::DatagramQueuesConfigOf<Choices>>,
            ]>();
            assert_eq!(datagram.configured(), Some(&datagram_parameters));
            assert_eq!(v1.configured(), Some(&v1_parameters));
            assert_eq!(config.0.receive.bytes, 1234);
        })
        .unwrap()
        .unwrap();
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    driver
        .operate(&root, |mut view| {
            let local =
                ViewField::<LocalTransportParameters<sakuya_connection_datagram::Part>>::field_mut(
                    &mut view,
                );
            assert!(local.send_with(|configured| *configured).is_some());
            for request in [
                ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ConnectionRequest::AddEstablished,
            ] {
                view.requests.push(NodeRequest::new(root.clone(), request));
            }
        })
        .unwrap()
        .unwrap();
    let facts = DispatchFacts::new(
        ReceivedProtection::OneRtt { key_generation: 0 },
        cid(&SERVER_CID),
        ms(0),
        link(),
    );
    driver
        .run_scoped::<Path, ReceiveFrameDispatch, _>(&path, |mut receivers| {
            let packet = Bytes::from_static(&[0x01, 0x31, 0x01, 0xaa]);
            let mut frames = Frames::new(packet, PhantomData::<ProtocolParts>);
            let ping = frames.next().unwrap().unwrap();
            assert!(matches!(ping, Sum2::V1(FrameRun::Ping(_))));
            receivers.dispatch(ping, (&facts, false)).unwrap();
            let datagram = frames.next().unwrap().unwrap();
            assert!(matches!(datagram, Sum2::V0(_)));
            receivers.dispatch(datagram, (&facts, false)).unwrap();
            assert!(frames.next().is_none());
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&layer, |view| {
            let queues = ViewField::<NativeQueues>::into_field(view);
            let mut cx = Context::from_waker(Waker::noop());
            let mut receive = || {
                DatagramQueues::<
                    CloseCauseOf<ServerChoices, ProtocolParts>,
                    SendTypes<ServerChoices, ProtocolParts>,
                >::poll_receive(&mut queues.0, &mut cx)
            };
            let Poll::Ready(Ok(received)) = receive() else {
                panic!("the DATAGRAM receiver did not queue its payload");
            };
            assert_eq!(received.into_bytes(), Bytes::from_static(&[0xaa]));
            assert!(receive().is_pending());
        })
        .unwrap()
        .unwrap();
}
