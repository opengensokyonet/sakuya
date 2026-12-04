#![recursion_limit = "2048"]

//! A client and a server connection whose compositions have the DATAGRAM
//! extension run their handshake against each other, with the fixtures of
//! `sakuya_connection`'s handshake tests.
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the tests' routing domains are on one thread; deliverers are given as `Arc`s"
)]
#![feature(impl_trait_in_assoc_type, type_alias_impl_trait, yield_expr)]

#[path = "../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[macro_use]
#[path = "../../sakuya_connection/tests/common/handshake.rs"]
mod fixtures;

use std::{
    cell::{Cell, RefCell},
    num::NonZeroUsize,
    rc::Rc,
    sync::Arc,
    task::Poll,
    time::Duration,
};

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms, now};
use fixtures::*;
use kasen_handshake::{clock::ManualClock, message::MessageLimits};
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use sakuya_connection::prelude::*;
use sakuya_connection::{
    clock::ConnectionChoices,
    driver::LendNode,
    layer::{LinkPathArgs, LogicalPathArgs},
    role::LinkPathRole,
    shared::{DrivenFromOutside, SharedConnectionDriver},
    v1::{
        self, Side,
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
        application_handles::connection::ConnectionHandle,
        close_request::CloseRequestCell,
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        link::LinkFacts,
        retry::ContinueOnRetry,
    },
};
#[expect(
    unused_imports,
    reason = "块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）"
)]
use sakuya_connection_datagram::{
    DatagramChoices,
    application::{Datagrams, DatagramsOwned, DroppedDatagrams},
};
use sakuya_link::LinkId;
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, Sum, list};
use sakuya_wire_v1::{
    role::Role,
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
    },
};

choices!(
    pub ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    DatagramEventSink
);
// the client's strategy plans as the ranked one does, and ends the intents
// a test marks when its link path's role next changes
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
choices!(
    ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    DatagramEventSink,
    common::ending::IntentEndingSendStrategy<I>
);

/// The receiver of these connections' events, which keeps the events of
/// the datagrams too.
type DatagramEventSink =
    common::events::RecordingEvents<Sum![sakuya_connection_datagram::DatagramEvent]>;

impl DatagramChoices for ServerChoices {}

#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
impl DatagramChoices for ClientChoices {}

/// A client and a server whose compositions have the DATAGRAM extension
/// (the tests in `handshake/datagram.rs`): the parts of these connections
/// are the watch, version 1 and the extension, so version 1 is not first.
/// The same tests with version 1 first are a test target of their own,
/// `handshake_v1_first`: one binary with both compositions would carry
/// the debug information of both.
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
#[path = "handshake"]
mod datagram {
    use super::*;

    type Parts = List![watch::Part, v1::Part, sakuya_connection_datagram::Part];
    sakuya_connection::composition!(impl for crate::ServerChoices: crate::ServerChoices, Parts);
    sakuya_connection::composition!(impl for crate::ClientChoices: crate::ClientChoices, Parts);

    /// The facts of the parts of each side, around version 1's.
    macro_rules! datagram_harness {
        () => {
            harness!(
                server: [list![]] [datagram_args(Role::Server)],
                client: [list![]] [datagram_args(Role::Client)]
            );
        };
    }

    #[path = "datagram.rs"]
    mod cases;
}

/// A client and a server whose DATAGRAM queues are the locked ones, which
/// also give a share of the send queue apart from the connection, and
/// publish through the strategy's intake.
#[path = "handshake"]
mod locked_datagram {
    #[macro_use]
    mod native_composition;

    #[allow(
        clippy::type_complexity,
        clippy::too_many_arguments,
        reason = "composition! generates the constructors and concrete loan types"
    )]
    #[path = "native_feedback.rs"]
    mod native_feedback;
    #[path = "native_queues.rs"]
    mod native_queues;
    #[path = "native_receive.rs"]
    mod native_receive;
    #[allow(
        clippy::type_complexity,
        clippy::too_many_arguments,
        reason = "composition! generates the constructors and concrete loan types"
    )]
    #[path = "native_sending.rs"]
    mod native_sending;

    #[expect(
        unused_imports,
        reason = "块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）"
    )]
    use sakuya_connection_datagram::{
        self as datagram, DatagramChoices, DatagramConnectionArgs, ServerReceivedDatagram,
        application::DetachedDatagrams,
        locked::{LockedDatagramQueuesConfig, LockedDatagramQueuesFamily},
        send::{DatagramSettlement, DatagramState, DatagramTicketCredential},
    };

    use super::*;

    /// The receiver of these connections' events, which keeps the events
    /// of the datagrams too.
    type DatagramEventSink = common::events::RecordingEvents<Sum![datagram::DatagramEvent]>;

    choices!(
        pub ServerChoices,
        v1::Server<ServerEngine, common::TestNewTokenIssuer>,
        DatagramEventSink
    );
    choices!(
        ClientChoices,
        v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
        DatagramEventSink,
        common::ending::IntentEndingSendStrategy<I>
    );

    impl DatagramChoices for ServerChoices {
        type DatagramQueues = LockedDatagramQueuesFamily;
    }

    impl DatagramChoices for ClientChoices {
        type DatagramQueues = LockedDatagramQueuesFamily;
    }

    /// The parts of these connections: version 1, the extension, and the
    /// watch.
    type Parts = List![v1::Part, datagram::Part, watch::Part];
    sakuya_connection::composition!(impl for ServerChoices: ServerChoices, Parts);
    sakuya_connection::composition!(impl for ClientChoices: ClientChoices, Parts);

    /// The extension's facts: the recommended `max_datagram_frame_size`
    /// and the default bounds.
    fn datagram_args() -> DatagramConnectionArgs<LockedDatagramQueuesConfig> {
        DatagramConnectionArgs::default()
    }

    harness!(server: [datagram_args(), list![]], client: [datagram_args(), list![]]);

    macro_rules! assert_datagram_handshake_limit {
        ($driver:expr, $root:ty, $parts:ty, $maximum:expr) => {{
            use nitori_driver::{driver::ViewField, request::NodeRequest, structure::KeyAddress};
            use sakuya_connection::kind::ConnectionRequest;
            use sakuya_connection::v1::{
                close::CloseReasonRecord, parameters::LocalTransportParameters,
            };

            let root = KeyAddress::<$root, $root>::here();
            $driver
                .operate(&root, |view| {
                    view.requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLogicalPath(
                            sakuya_connection::share::SoleLogicalPath,
                        ),
                    ));
                    assert!(
                        ViewField::<LocalTransportParameters<datagram::Part>>::into_field(view)
                            .sent()
                            .is_none()
                    );
                })
                .unwrap()
                .unwrap();
            assert!(Outer::new().poll(&mut $driver).is_pending());
            $driver
                .operate(&root, |view| {
                    let nitori_driver::nitori_hetero::list_pat![local, closed] = view
                        .into_fields::<List![
                            LocalTransportParameters<datagram::Part>,
                            CloseReasonRecord<v1::CloseCauseOf<ServerChoices, $parts>>,
                        ]>();
                    assert!(!closed.is_written(), "server closed: {:?}", closed.reason());
                    assert_eq!(local.sent(), Some(&list![Some($maximum)]));
                })
                .unwrap()
                .unwrap();
        }};
    }
    use assert_datagram_handshake_limit;

    type DatagramFirst = List![datagram::Part, v1::Part];

    #[allow(
        clippy::type_complexity,
        clippy::too_many_arguments,
        reason = "composition! generates the constructors and concrete loan types"
    )]
    mod driver_frames {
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

        const _: ContributionOf<
            DatagramOwner,
            sakuya_connection::dispatch::FrameReceivers,
            DriverChoices,
        > = infer_datagram_receiver::<ServerChoices, ProtocolParts, In<0>>();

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
                let (start, v1) =
                    server_driver_args!(ProtocolParts; first_flight via super::client_connection)
                        .into_driver_inputs();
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
            let v1 = server_driver_args!(ProtocolParts);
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
                    let local = ViewField::<
                        LocalTransportParameters<sakuya_connection_datagram::Part>,
                    >::field_mut(&mut view);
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
    }

    /// The client's strategy ends a datagram's intent when the client's
    /// link path changes role: the queues let its destination decide at
    /// once, which publishes it again with the same ticket, before any
    /// other send; the datagram then reaches the server and is
    /// acknowledged.
    #[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
    #[test]
    fn a_datagram_intent_the_strategy_ends_is_published_again_at_once() {
        let clock = tls_clock();
        let mut step = 0;
        let mut ticket = None;
        let mut published = (0, 0);
        let mut state = None;
        let mut received = None;
        let mut settled = None;
        handshake(client_engine(&clock, 1), &clock, |run| {
            let (Poll::Ready(Ok(client)), Poll::Ready(Ok(server))) = (
                poll_now(run.client_handle.established()),
                poll_now(run.server_handle.established()),
            ) else {
                return false;
            };
            match step {
                0 => watch::set_client_role(|now| LinkPathRole::Settling(now + ms(60_000))),
                1 => {
                    common::ending::end_at_next_role_change("DatagramIntent");
                    ticket = Some(
                        Datagrams::datagram_writer(&client)
                            .send(Bytes::from_static(b"ping"))
                            .expect("the server announced support"),
                    );
                    published.0 = common::ending::published("DatagramIntent");
                    watch::set_client_role(|_| LinkPathRole::Active);
                }
                2 => {
                    published.1 = common::ending::published("DatagramIntent");
                    state = ticket.as_ref().map(|ticket| ticket.state());
                }
                _ => {}
            }
            step += 1;
            if received.is_none()
                && let Poll::Ready(datagram) = poll_now(Datagrams::recv_datagram(&server))
            {
                let datagram: ServerReceivedDatagram = datagram.expect("the layer goes on");
                received = Some(datagram.into_bytes());
            }
            if let Some(ticket) = &mut ticket
                && settled.is_none()
                && let Poll::Ready(settlement) = poll_now(ticket.settled())
            {
                settled = Some(settlement);
            }
            received.is_some() && settled.is_some()
        });
        assert_eq!(
            published,
            (1, 2),
            "published again once, with no other send"
        );
        assert!(
            matches!(state, Some(DatagramState::Waiting | DatagramState::Sent)),
            "the ticket goes on: {state:?}"
        );
        assert_eq!(received, Some(Bytes::from_static(b"ping")));
        assert_eq!(settled, Some(DatagramSettlement::Acknowledged));
        ticket.expect("sent").release();
    }

    /// A ticket turned into one with a shared credential is cloned: the
    /// clones read the same datagram, and dropping one of them does not
    /// withdraw it. The writer with an independent share sends as well,
    /// and its ticket settles alike.
    #[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
    #[test]
    fn a_shared_ticket_and_a_detached_writer_settle_their_datagrams() {
        let clock = tls_clock();
        let mut tickets = None;
        let mut detached = None;
        let mut received = Vec::new();
        let mut settled = (None, None);
        handshake(client_engine(&clock, 1), &clock, |run| {
            let (Poll::Ready(Ok(client)), Poll::Ready(Ok(server))) = (
                poll_now(run.client_handle.established()),
                poll_now(run.server_handle.established()),
            ) else {
                return false;
            };
            if tickets.is_none() {
                let ticket = client
                    .datagram_writer()
                    .send(Bytes::from_static(b"shared"))
                    .expect("the server announced support")
                    .into_shared::<Rc<DatagramTicketCredential>>();
                let other = ticket.clone();
                drop(ticket);
                tickets = Some(other);
                detached = Some(
                    client
                        .datagram_writer_detached()
                        .send(Bytes::from_static(b"detached"))
                        .expect("the server announced support"),
                );
            }
            while let Poll::Ready(datagram) = poll_now(Datagrams::recv_datagram(&server)) {
                let datagram: ServerReceivedDatagram = datagram.expect("the layer goes on");
                received.push(datagram.into_bytes());
            }
            if let Some(ticket) = &mut tickets
                && settled.0.is_none()
                && let Poll::Ready(settlement) = poll_now(ticket.settled())
            {
                settled.0 = Some(settlement);
            }
            if let Some(ticket) = &mut detached
                && settled.1.is_none()
                && let Poll::Ready(settlement) = poll_now(ticket.settled())
            {
                settled.1 = Some(settlement);
            }
            settled.0.is_some() && settled.1.is_some()
        });
        received.sort();
        assert_eq!(
            received,
            [
                Bytes::from_static(b"detached"),
                Bytes::from_static(b"shared")
            ],
            "the drop of one clone withdrew nothing"
        );
        assert_eq!(
            settled,
            (
                Some(DatagramSettlement::Acknowledged),
                Some(DatagramSettlement::Acknowledged)
            )
        );
        tickets.expect("sent").release();
        detached.expect("sent").release();
    }
}
