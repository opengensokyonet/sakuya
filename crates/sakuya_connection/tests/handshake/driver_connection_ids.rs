use super::*;

use frunk_core::{hlist, hlist::Selector, hlist_pat};
use nitori_driver::{
    driver::Driver,
    need::{Mut, Ref, Requests},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    connection_id::local::ConnectionIdIssuer,
    kind::{Connection, ConnectionPriority, ConnectionRequest, LogicalPath},
    part::DriverPartsOf,
    share::SoleLogicalPath,
    v1::{
        connection_ids::{ConnectionIdsOf, LocalConnectionIdIssuer},
        parameters::LocalTransportParameters,
    },
};
use sakuya_wire_v1::{
    connection_id::{NonEmptyCid, StatelessResetToken},
    transport_parameters::preferred_address::{PreferredAddress, PreferredAddressFamilies},
};

type ProtocolParts = HList![v1::Part];
type ServerRoot = Connection<ServerChoices, ProtocolParts>;
type ServerPath = LogicalPath<ServerChoices, ProtocolParts>;
type ClientRoot = Connection<ClientChoices, ProtocolParts>;
type ServerDriverParts = DriverPartsOf<ServerChoices, ProtocolParts, ServerDriver>;
type ClientDriverParts = DriverPartsOf<ClientChoices, ProtocolParts, ClientDriver>;
struct ServerDriver;
struct ClientDriver;
nitori_driver::composition!(impl for ServerDriver: ServerRoot, ServerDriverParts, TestClock, ConnectionPriority);
nitori_driver::composition!(impl for ClientDriver: ClientRoot, ClientDriverParts, TestClock, ConnectionPriority);

type Needs = HList![
    Ref<FirstLocalConnectionId>,
    Mut<LocalConnectionIdIssuer<common::TestConnectionIdIssuer>>,
    Ref<LocalTransportParameters<v1::Part>>,
];

fn configure_preferred_address<T: v1::Choices>(
    args: &mut v1::ConnectionArgs<T, ProtocolParts>,
) -> PreferredAddress {
    let preferred = PreferredAddress {
        addresses: PreferredAddressFamilies::Ipv4("192.0.2.1:4433".parse().unwrap()),
        connection_id: NonEmptyCid::new(cid(&[0xaa; 8])).unwrap(),
        stateless_reset_token: StatelessResetToken::new([0xbb; 16]),
    };
    *Selector::<Option<PreferredAddress>, _>::get_mut(&mut args.common.transport_parameters) =
        Some(preferred);
    preferred
}

#[test]
fn a_server_prepares_its_preferred_address_with_a_new_registered_id() {
    let issued = first_local(&SERVER_CID, 0x5e);
    for (first, registration, expects_preferred) in [
        (issued, Some(()), true),
        (issued, None, false),
        // A supplied registration cannot make a zero-length ID eligible.
        (FirstLocalConnectionId::ZeroLength, Some(()), false),
    ] {
        let mut args = server_driver_args!(ProtocolParts);
        let configured = configure_preferred_address(&mut args);
        args.state.first_local_connection_id = first;
        args.state.local_connection_id_issuer =
            LocalConnectionIdIssuer::new(common::TestConnectionIdIssuer::default(), registration);
        let (start, args) = args.into_driver_inputs();
        let mut driver = Driver::<ServerDriver>::new(
            TestClock,
            hlist![start],
            hlist![args, ()],
            ConnectionPriority::Normal,
        );

        driver
            .operate::<ServerRoot, Needs, _, _, _>(
                &KeyAddress::here(),
                |hlist_pat![first_local, issuer, local]| {
                    assert_eq!(*first_local, first);
                    let advertised =
                        Selector::<Option<PreferredAddress>, _>::get(local.configured().unwrap());
                    let expected = expects_preferred.then(|| PreferredAddress {
                        connection_id: NonEmptyCid::new(cid(&[0xc1; 8])).unwrap(),
                        stateless_reset_token: StatelessResetToken::new([0xd1; 16]),
                        ..configured
                    });
                    assert_eq!(*advertised, expected, "{first:?}, {registration:?}");

                    // The issuer kept at the root was advanced exactly when it issued the ID.
                    let next = issuer.issuer_mut().issue();
                    let index = 1 + u8::from(expects_preferred);
                    assert_eq!(next.id.as_bytes(), &[0xc0 + index; 8]);
                    assert_eq!(next.token, StatelessResetToken::new([0xd0 + index; 16]));
                },
            )
            .unwrap()
            .unwrap();

        type RequestsOfRoot = HList![Requests<NodeRequest<ServerRoot, ServerRoot>>];
        driver
            .operate::<ServerRoot, RequestsOfRoot, _, _, _>(
                &KeyAddress::here(),
                |hlist_pat![requests]| {
                    requests.push(NodeRequest::new(
                        KeyAddress::here(),
                        ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                    ));
                },
            )
            .unwrap()
            .unwrap();
        let path = KeyAddress::<ServerRoot, ServerRoot>::child::<ServerPath, _>(SoleLogicalPath);
        type Ids = HList![Ref<ConnectionIdsOf<ServerChoices>>];
        driver
            .operate::<ServerPath, Ids, _, _, _>(&path, |hlist_pat![ids]| {
                assert_eq!(ids.local(), first.id());
                let actual: Vec<_> = ids.local_strategy().inner().active().collect();
                if expects_preferred {
                    assert_eq!(
                        actual,
                        [
                            (0, NonEmptyCid::new(first.id()).unwrap()),
                            (1, NonEmptyCid::new(cid(&[0xc1; 8])).unwrap()),
                        ],
                    );
                } else {
                    assert!(actual.is_empty());
                }
            })
            .unwrap()
            .unwrap();
    }
}

#[test]
fn a_client_omits_a_configured_preferred_address() {
    let clock = tls_clock();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let first = first_local(&CLIENT_CID, 0xc1);
    let mut args = args::<ClientChoices, ProtocolParts>(
        HandshakeStart::new(client_engine(&clock, 1), MessageLimits::default()),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first,
    );
    configure_preferred_address(&mut args);
    let (start, args) = args.into_driver_inputs();
    let mut driver = Driver::<ClientDriver>::new(
        TestClock,
        hlist![start],
        hlist![args, ()],
        ConnectionPriority::Normal,
    );

    driver
        .operate::<ClientRoot, Needs, _, _, _>(
            &KeyAddress::here(),
            |hlist_pat![first_local, issuer, local]| {
                assert_eq!(*first_local, first);
                assert!(
                    Selector::<Option<PreferredAddress>, _>::get(local.configured().unwrap())
                        .is_none()
                );
                assert_eq!(issuer.issuer_mut().issue().id.as_bytes(), &[0xc1; 8]);
            },
        )
        .unwrap()
        .unwrap();
}
