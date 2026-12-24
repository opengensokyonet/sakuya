use sakuya_test_support::connection_driver::{ServerChoices, ServerDriver};

use super::*;

use nitori_driver::{
    driver::ViewField, nitori_hetero::list_pat, request::NodeRequest, structure::KeyAddress,
};
use sakuya_connection::{
    connection_id::local::{ConnectionIdGenerationError, ConnectionIdIssuer},
    kind::{BeforeDraining, Connection, ConnectionPriority, Handshake, LogicalPath, Open},
    share::SoleLogicalPath,
    v1::connection_ids::LocalConnectionIdIssuer,
};
use sakuya_wire_v1::{
    connection_id::{NonEmptyCid, StatelessResetToken},
    transport_parameters::preferred_address::{PreferredAddress, PreferredAddressFamilies},
};

type ProtocolParts = sakuya_wire::parts::List![v1::Part];
type ServerPath = LogicalPath<ServerChoices, ProtocolParts>;
pub type ClientDriver = sakuya_v1_test_client::Composition<ClientChoices>;
#[allow(
    clippy::too_many_arguments,
    clippy::type_complexity,
    reason = "composition! generates the constructors and concrete loan types"
)]
#[path = "cid_composition.rs"]
mod client;

fn handshake<T: v1::Choices>()
-> KeyAddress<Connection<T, ProtocolParts>, Handshake<T, ProtocolParts>> {
    KeyAddress::below::<BeforeDraining<T, ProtocolParts>, _, _>(
        (),
        KeyAddress::below::<Open<T, ProtocolParts>, _, _>(
            (),
            KeyAddress::child::<Handshake<T, ProtocolParts>, _>(()),
        ),
    )
}

fn configure_preferred_address<T: v1::Choices>(
    args: &mut v1::ConnectionArgs<T, ProtocolParts>,
) -> PreferredAddress {
    let preferred = PreferredAddress {
        addresses: PreferredAddressFamilies::Ipv4("192.0.2.1:4433".parse().unwrap()),
        connection_id: NonEmptyCid::new(cid(&[0xaa; 8])).unwrap(),
        stateless_reset_token: StatelessResetToken::new([0xbb; 16]),
    };
    *sakuya_wire::parts::Lookup::<Option<PreferredAddress>, _>::get_mut(
        &mut args.common.transport_parameters,
    ) = Some(preferred);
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
        let sakuya_connection::kind::BeforeInitialPath {
            mut driver,
            initial,
        } = sakuya_connection::kind::driver_before_initial_path::<ServerDriver, _, _>(
            TestClock,
            nitori_hetero::list![start],
            nitori_hetero::list![args, false, ()],
            ConnectionPriority::Normal,
        );

        driver
            .operate(&handshake::<ServerChoices>(), |view| {
                let nitori_hetero::list_pat![first_local, local, handshake_id] = view
                    .into_fields::<nitori_hetero::List![
                        v1::connection_ids::FirstLocalConnectionId,
                        v1::parameters::LocalTransportParameters<v1::Part>,
                        v1::connection_ids::LocalHandshakeConnectionId,
                    ]>();
                assert_eq!(*first_local, first);
                assert_eq!(handshake_id.get(), first.id());
                let advertised = sakuya_wire::parts::Lookup::<Option<PreferredAddress>, _>::get(
                    local.configured().unwrap(),
                );
                let expected = expects_preferred.then(|| PreferredAddress {
                    connection_id: NonEmptyCid::new(cid(&[0xc1; 8])).unwrap(),
                    stateless_reset_token: StatelessResetToken::new([0xd1; 16]),
                    ..configured
                });
                assert_eq!(*advertised, expected, "{first:?}, {registration:?}");
            })
            .unwrap()
            .unwrap();

        driver
            .operate(&Open::<ServerChoices, ProtocolParts>::at(), |view| {
                let issuer = ViewField::<
                    LocalConnectionIdIssuer<
                        <ServerChoices as v1::state_choices::StateMakerChoices>::ConnectionIdIssuer,
                    >,
                >::into_field(view);
                // Only issuing a preferred address advances the issuer.
                let next = issuer.issuer_mut().issue().unwrap();
                let index = 1 + u8::from(expects_preferred);
                assert_eq!(next.id.as_bytes(), &[0xc0 + index; 8]);
                assert_eq!(next.token, StatelessResetToken::new([0xd0 + index; 16]));
            })
            .unwrap()
            .unwrap();

        driver
            .operate(&KeyAddress::here(), |view| {
                let requests = view.requests;
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    initial.path.request(SoleLogicalPath),
                ));
            })
            .unwrap()
            .unwrap();
        let path = ServerPath::at(SoleLogicalPath);
        driver
            .operate(&path, |view| {
                let actual: Vec<_> = ViewField::<
                    v1::connection_ids::PathLocalConnectionIdsOf<ServerChoices>,
                >::field(&view)
                .local_strategy()
                .inner()
                .active()
                .collect();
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
fn a_preferred_address_without_an_id_is_omitted_and_reported() {
    common::events::reset();
    let mut args = server_driver_args!(ProtocolParts);
    configure_preferred_address(&mut args);
    args.state.first_local_connection_id = first_local(&SERVER_CID, 0x5e);
    args.state.local_connection_id_issuer =
        LocalConnectionIdIssuer::new(common::TestConnectionIdIssuer::exhausted(), Some(()));
    let (start, args) = args.into_driver_inputs();
    let sakuya_connection::kind::BeforeInitialPath { mut driver, .. } =
        sakuya_connection::kind::driver_before_initial_path::<ServerDriver, _, _>(
            TestClock,
            nitori_hetero::list![start],
            nitori_hetero::list![args, false, ()],
            ConnectionPriority::Normal,
        );
    driver
        .operate(&handshake::<ServerChoices>(), |view| {
            let local =
                ViewField::<v1::parameters::LocalTransportParameters<v1::Part>>::field(&view);
            let advertised = sakuya_wire::parts::Lookup::<Option<PreferredAddress>, _>::get(
                local.configured().unwrap(),
            );
            assert_eq!(*advertised, None);
        })
        .unwrap()
        .unwrap();
    let reported = common::events::recorded(sakuya_wire_v1::role::Role::Server)
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                common::events::Recorded::PreferredAddressIssueFailed(
                    ConnectionIdGenerationError::Exhausted
                )
            )
        })
        .count();
    assert_eq!(reported, 1);
}

#[test]
fn a_client_omits_a_configured_preferred_address() {
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let first = first_local(&CLIENT_CID, 0xc1);
    let mut args = args::<ClientChoices, ProtocolParts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first,
    );
    configure_preferred_address(&mut args);
    let (start, args) = args.into_driver_inputs();
    let mut driver = sakuya_connection::kind::driver_with_phases::<ClientDriver, _, _>(
        TestClock,
        nitori_hetero::list![start],
        nitori_hetero::list![args, (), ()],
        ConnectionPriority::Normal,
    );

    driver
        .run_scoped::<Handshake<ClientChoices, ProtocolParts>, client::InspectInitialLocalParameters, _>(
            &handshake::<ClientChoices>(),
            |list_pat![first_local, issuer, local]| {
                assert_eq!(*first_local, first);
                assert!(
                    sakuya_wire::parts::Lookup::<Option<PreferredAddress>, _>::get(
                        local.configured().unwrap()
                    )
                    .is_none()
                );
                assert_eq!(
                    issuer.issuer_mut().issue().unwrap().id.as_bytes(),
                    &[0xc1; 8],
                );
            },
        )
        .unwrap()
        .unwrap();
}
