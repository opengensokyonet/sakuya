//! Test fixture with an external protocol part and per-path routed CID delivery.

use std::{cell::RefCell, rc::Rc};

use bytes::Bytes;
use nitori_driver::{driver::ViewField, need::Cap, nitori_hetero::list, structure::KeyAddress};
use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    v1::{
        self, amplification::AddressValidation, close::CloseReasonRecord,
        confirmation::HandshakeConfirmation, first_flight::FirstFlight,
        handshake_done::ClientOnlyStart, new_token::ServerOnlyStart, retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{self as multipath, MultipathConnectionArgs};
use sakuya_datagram_routing_v1::claim::queue::DatagramDeliveryQueue as _;
use sakuya_test_support::driving::{self, SharedStart};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_parameters::TransportParameters;

pub use crate::ext_fixture::{ExtChoices, RoutedIssuer, ext_args, mock_ext};

use super::super::{
    CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, TestClock, TestLink, TestLinkId, advance_to,
    arrived, cid, common, first_local,
    fixtures::{
        ClientConfiguration, client_capacities, client_configuration, link, server_capacities,
        server_configuration, tls_clock,
    },
    ms, native_link,
};

pub type ExtClientChoices =
    ExtChoices<v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>>;
pub type ExtServerChoices = ExtChoices<crate::ext_fixture::ServerRole>;

pub type ExtParts = sakuya_wire::parts::List![v1::Part, multipath::Part, mock_ext::Part];

pub struct ExtClientComp;
sakuya_connection::composition!(
    impl for ExtClientComp: client ExtClientChoices, [v1::Part, multipath::Part, mock_ext::Part]
);

pub struct ExtServerComp;
sakuya_connection::composition!(
    impl for ExtServerComp: server ExtServerChoices, [v1::Part, multipath::Part, mock_ext::Part]
);

type DriverTask<C> = RefCell<driving::Shared<Rc<RefCell<ConnectionDriver<C>>>>>;

pub struct ExtConnected {
    pub client_driver: DriverTask<ExtClientComp>,
    pub server_driver: DriverTask<ExtServerComp>,
    pub client: Rc<RefCell<ConnectionDriver<ExtClientComp>>>,
    pub server: Rc<RefCell<ConnectionDriver<ExtServerComp>>>,
    pub client_routing: Routing,
    pub server_routing: Routing,
    pub client_link: TestLinkId,
    pub server_link: TestLinkId,
    pub client_outer: common::Outer,
    pub server_outer: common::Outer,
}

impl ExtConnected {
    #[track_caller]
    pub fn poll_client(&self) {
        assert!(
            self.client_outer
                .poll(&mut *self.client_driver.borrow_mut())
                .is_pending()
        );
    }

    #[track_caller]
    pub fn poll_server(&self) {
        assert!(
            self.server_outer
                .poll(&mut *self.server_driver.borrow_mut())
                .is_pending()
        );
    }
}

pub fn connect_with_ext(
    client_mp: MultipathConnectionArgs,
    server_mp: MultipathConnectionArgs,
) -> ExtConnected {
    connect_with_receivers(client_mp, server_mp, Vec::new(), |_| {})
}

pub(super) fn connect_with_receivers(
    client_mp: MultipathConnectionArgs,
    server_mp: MultipathConnectionArgs,
    receivers: Vec<crate::ext_fixture::RoutedReceiver>,
    before_poll: impl FnOnce(&mut v1::handshake::Started<ExtClientComp>),
) -> ExtConnected {
    confirm(start_configured(
        client_mp,
        server_mp,
        receivers,
        before_poll,
        link(),
        |_| {},
    ))
}

pub(in super::super) fn start_configured(
    client_mp: MultipathConnectionArgs,
    server_mp: MultipathConnectionArgs,
    receivers: Vec<crate::ext_fixture::RoutedReceiver>,
    before_poll: impl FnOnce(&mut v1::handshake::Started<ExtClientComp>),
    client_link: TestLinkId,
    configure_server: impl FnOnce(&mut TransportParameters<Vec<u8>>),
) -> ExtConnected {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));

    let clock = tls_clock();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client_issuer = RoutedIssuer::with_receivers(
        &client_routing,
        client_receiver.poster(),
        0xc0,
        8,
        receivers,
    );
    let mut client_start = <ExtClientComp as ConnectionComposition>::connection(
        TestClock,
        list![
            ext_args::<ExtClientChoices, ExtParts, _>(
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
                AddressValidation::Validated,
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                client_receiver,
                &client_routing,
                client_issuer,
                first_local(&CLIENT_CID, 0xc1),
            ),
            client_mp,
            (),
        ],
        PathId::ZERO,
        TestLink(client_link.clone()),
    );
    before_poll(&mut client_start);
    let SharedStart {
        connection: client,
        driver: mut client_driver,
    } = driving::share(client_start, client_configuration(&clock, 1), |driver| {
        Rc::new(RefCell::new(driver))
    });
    let client_outer = common::Outer::new();
    assert!(client_outer.poll(&mut client_driver).is_pending());
    let first_flight: Vec<_> = common::take_sent()
        .into_iter()
        .map(|(_, datagram)| arrived(datagram, &server_link))
        .collect();

    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server_issuer = RoutedIssuer::new(&server_routing, server_receiver.poster(), 0x50);
    let mut server_args = ext_args::<ExtServerChoices, ExtParts, _>(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(first_flight),
        server_receiver,
        &server_routing,
        server_issuer,
        first_local(&SERVER_CID, 0x5e),
    );
    let mut parameters = TransportParameters::<Vec<u8>>::new();
    parameters.known = server_args.common.transport_parameters;
    configure_server(&mut parameters);
    server_args.common.transport_parameters = parameters.known;
    let server_start = <ExtServerComp as ConnectionComposition>::connection(
        TestClock,
        list![server_args, server_mp, ()],
        PathId::ZERO,
        TestLink(server_link.clone()),
    );
    let SharedStart {
        connection: server,
        driver: server_driver,
    } = driving::share(server_start, server_configuration(&clock), |driver| {
        Rc::new(RefCell::new(driver))
    });
    let server_outer = common::Outer::new();

    ExtConnected {
        client_driver: RefCell::new(client_driver),
        server_driver: RefCell::new(server_driver),
        client,
        server,
        client_routing,
        server_routing,
        client_link,
        server_link,
        client_outer,
        server_outer,
    }
}

pub(super) fn confirm(pair: ExtConnected) -> ExtConnected {
    let ExtConnected {
        client_driver,
        server_driver,
        client,
        server,
        client_routing,
        server_routing,
        client_link,
        server_link,
        client_outer,
        server_outer,
    } = &pair;
    for tick in 0..3000 {
        advance_to(ms(tick));
        native_link::poll_and_deliver(
            server_outer,
            &mut *server_driver.borrow_mut(),
            client_routing,
            client_link,
        );
        native_link::poll_and_deliver(
            client_outer,
            &mut *client_driver.borrow_mut(),
            server_routing,
            server_link,
        );
        let c_done = {
            let mut c = client.borrow_mut();
            c.operate(
                &KeyAddress::<sakuya_connection::kind::Connection<ExtClientChoices, ExtParts>, _>::here(),
                |view| {
                    assert!(
                        !ViewField::<
                            CloseReasonRecord<v1::CloseCauseOf<ExtClientChoices, ExtParts>>,
                        >::field(&view)
                        .is_written()
                    );
                },
            )
            .unwrap()
            .unwrap();
            c.lend::<
                sakuya_connection::kind::Connection<ExtClientChoices, ExtParts>,
                Cap<HandshakeConfirmation>,
                _,
            >(&KeyAddress::here(), |conf| conf)
            .unwrap()
                == Some(HandshakeConfirmation::Confirmed)
        };
        let s_done = {
            let mut s = server.borrow_mut();
            s.operate(
                &KeyAddress::<sakuya_connection::kind::Connection<ExtServerChoices, ExtParts>, _>::here(),
                |view| {
                    assert!(
                        !ViewField::<
                            CloseReasonRecord<v1::CloseCauseOf<ExtServerChoices, ExtParts>>,
                        >::field(&view)
                        .is_written()
                    );
                },
            )
            .unwrap()
            .unwrap();
            s.lend::<
                sakuya_connection::kind::Connection<ExtServerChoices, ExtParts>,
                Cap<HandshakeConfirmation>,
                _,
            >(&KeyAddress::here(), |conf| conf)
            .unwrap()
                == Some(HandshakeConfirmation::Confirmed)
        };
        if c_done && s_done {
            common::take_sent();
            common::take_sent_markings();
            return pair;
        }
    }
    panic!("ext handshake did not confirm");
}
