use sakuya_connection::{connection_driver::ConnectionComposition, share::SoleLogicalPath};
use sakuya_connection_v2::{OnlyV2, OnlyV2ClientArgs, OnlyV2ServerArgs};
use sakuya_connection_version_negotiation::{
    self as vn, ServerNegotiation, VersionNegotiationError, VersionSuite, VnConnectionArgs,
};
use sakuya_packet_protection_v2::V2;
use sakuya_wire::parts::List;
use sakuya_wire_v1::{
    header::VERSION as V1_VERSION, parameters::ParameterSpace as _,
    transport_parameters::TransportParameterSpace,
};
use sakuya_wire_v2::VERSION as V2_VERSION;
use sakuya_wire_version_negotiation::{VERSION_NEGOTIATION_ERROR, VersionInformation};
use smallvec::{SmallVec, smallvec};

use crate::common::{
    CLIENT_CID, CLIENT_DCID, ClientChoices, DEADLINE_MILLIS, Endpoint, RETRY_SCID, Routing,
    SERVER_CID, ServerChoices, WirePacketKind, assert_transport_close, build_retry_packet, cid,
    client_base_args, client_configuration, inspect_datagram, link, reset_test_env,
    server_base_args, server_configuration, step_pair, test_common, tls_clock,
};
use crate::{
    BadClientHost, BadServerHost, OnlyV2ClientHost, OnlyV2Protocol, OnlyV2ServerHost,
    close_reason_of, complete_pair_with,
};

#[test]
fn retry_uses_original_version_keys_and_drops_wrong_version_tag() {
    // Pure V2 Retry: wrong-version tag (V1) dropped; valid V2 Retry accepted and completes handshake.
    reset_test_env();
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&RETRY_SCID), cid(&SERVER_CID)]);

    let c_base =
        client_base_args::<ClientChoices, OnlyV2Protocol, V2>(client_receiver, &client_routing);
    let client_driver = <OnlyV2ClientHost as ConnectionComposition>::connection(
        test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::client(c_base, OnlyV2ClientArgs::new())],
        SoleLogicalPath,
        test_common::TestLink(client_link.clone()),
    );
    let mut client = Endpoint::new(
        client_driver,
        client_configuration(&clock),
        client_routing,
        client_link,
    );
    let first = client.poll_outbound();
    assert_eq!(first.len(), 1);

    let bad_v2_retry = build_retry_packet(
        V2,
        sakuya_wire_v1::header::V1,
        cid(&CLIENT_CID),
        cid(&RETRY_SCID),
        cid(&CLIENT_DCID),
        b"bad-tag",
    );
    client.deliver(bad_v2_retry);
    test_common::advance_to(test_common::now() + test_common::ms(1));
    assert!(
        client.poll_outbound().is_empty(),
        "invalid Retry must not trigger retransmission"
    );
    assert!(close_reason_of!(client, ClientChoices, OnlyV2Protocol).is_none());

    let valid_v2_retry = build_retry_packet(
        V2,
        V2,
        cid(&CLIENT_CID),
        cid(&RETRY_SCID),
        cid(&CLIENT_DCID),
        b"v2-retry-tok",
    );
    client.deliver(valid_v2_retry);
    test_common::advance_to(test_common::now() + test_common::ms(1));
    let retried_flight = client.poll_outbound();
    assert!(
        !retried_flight.is_empty(),
        "valid Retry triggers new V2 Initial"
    );
    assert!(
        inspect_datagram(&retried_flight[0], V2)
            .iter()
            .all(|h| h.kind == WirePacketKind::Initial && h.version == Some(V2_VERSION))
    );

    let s_base = server_base_args::<ServerChoices, OnlyV2Protocol, V2>(
        retried_flight.clone(),
        server_receiver,
        &server_routing,
        &server_link,
        cid(&RETRY_SCID),
        Some(cid(&CLIENT_DCID)),
    );
    let server_driver = <OnlyV2ServerHost as ConnectionComposition>::connection(
        test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::server(s_base, V2, OnlyV2ServerArgs)],
        SoleLogicalPath,
        test_common::TestLink(server_link.clone()),
    );
    let mut server = Endpoint::new(
        server_driver,
        server_configuration(&clock),
        server_routing,
        server_link,
    );
    let mut c2s = retried_flight;
    let mut s2c = Vec::new();
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        OnlyV2Protocol,
        OnlyV2Protocol
    );
}

// Exercise malformed version_information in real wire handshakes.
pub(super) struct BadServerViV2;
pub(super) struct BadClientViV2;

pub(super) enum ServerFault {
    OmitVersionInformation,
    WrongChosenVersion,
}

impl VersionSuite for BadServerViV2 {
    type Version = V2;
    type Recognizer = V2;
    type ServerArgs = ServerFault;
    type ClientArgs = ();
    type Error = VersionNegotiationError;

    fn original_version(_: &()) -> V2 {
        V2
    }
    fn compatible_targets(original: V2, _: &()) -> SmallVec<[V2; 4]> {
        smallvec![original]
    }
    fn reacted_to_vn(_: &()) -> bool {
        false
    }
    fn local_client(_: &()) -> Option<VersionInformation> {
        None
    }
    fn negotiate_server(
        fault: &ServerFault,
        _: V2,
        _: Option<&VersionInformation>,
    ) -> Result<ServerNegotiation<V2>, VersionNegotiationError> {
        Ok(ServerNegotiation {
            negotiated: V2,
            local_info: match fault {
                ServerFault::OmitVersionInformation => None,
                ServerFault::WrongChosenVersion => {
                    Some(VersionInformation::new(V1_VERSION, vec![V2_VERSION]).unwrap())
                }
            },
        })
    }
    fn validate_client(
        _: &(),
        _: V2,
        _: V2,
        _: Option<&VersionInformation>,
    ) -> Result<(), VersionNegotiationError> {
        Ok(())
    }
}

impl VersionSuite for BadClientViV2 {
    type Version = V2;
    type Recognizer = V2;
    type ServerArgs = ();
    type ClientArgs = ();
    type Error = VersionNegotiationError;

    fn original_version(_: &()) -> V2 {
        V2
    }
    fn compatible_targets(original: V2, _: &()) -> SmallVec<[V2; 4]> {
        smallvec![original]
    }
    fn reacted_to_vn(_: &()) -> bool {
        false
    }
    fn local_client(_: &()) -> Option<VersionInformation> {
        // RFC 9368 §4 violation: client omits chosen_version (V2) from available_versions.
        Some(VersionInformation::new(V2_VERSION, vec![V1_VERSION]).unwrap())
    }
    fn negotiate_server(
        _: &(),
        _: V2,
        _: Option<&VersionInformation>,
    ) -> Result<ServerNegotiation<V2>, VersionNegotiationError> {
        unreachable!()
    }
    fn validate_client(
        _: &(),
        _: V2,
        _: V2,
        _: Option<&VersionInformation>,
    ) -> Result<(), VersionNegotiationError> {
        Ok(())
    }
}

#[test]
fn only_v2_and_server_validate_version_information_errors() {
    macro_rules! run_to_close {
        ($ch:ty, $sh:ty, $csuite:ty, $ssuite:ty, $c_args:expr, $s_args:expr, $check_client:expr, $expected:expr) => {{
            reset_test_env();
            let clock = tls_clock();
            let client_link = link();
            let server_link = link();
            let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
            let (server_routing, server_receiver) =
                Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

            let c_base = client_base_args::<ClientChoices, List![vn::Part<$csuite>], V2>(
                client_receiver,
                &client_routing,
            );
            let client_driver = <$ch as ConnectionComposition>::connection(
                test_common::TestClock,
                nitori_hetero::list![VnConnectionArgs::client(c_base, $c_args)],
                SoleLogicalPath,
                test_common::TestLink(client_link.clone()),
            );
            let mut client = Endpoint::new(
                client_driver,
                client_configuration(&clock),
                client_routing,
                client_link,
            );
            let first_flight = client.poll_outbound();

            let s_base = server_base_args::<ServerChoices, List![vn::Part<$ssuite>], V2>(
                first_flight.clone(),
                server_receiver,
                &server_routing,
                &server_link,
                cid(&CLIENT_DCID),
                None,
            );
            let server_driver = <$sh as ConnectionComposition>::connection(
                test_common::TestClock,
                nitori_hetero::list![VnConnectionArgs::server(s_base, V2, $s_args)],
                SoleLogicalPath,
                test_common::TestLink(server_link.clone()),
            );
            let mut server = Endpoint::new(
                server_driver,
                server_configuration(&clock),
                server_routing,
                server_link,
            );
            let mut c2s = first_flight;
            let mut s2c = Vec::new();
            let mut closed = false;
            for _ in 0..DEADLINE_MILLIS {
                step_pair(&mut client, &mut server, &mut c2s, &mut s2c);
                if $check_client {
                    if let Some(reason) =
                        close_reason_of!(client, ClientChoices, List![vn::Part<$csuite>])
                    {
                        assert_transport_close(&reason, $expected);
                        closed = true;
                        break;
                    }
                } else if let Some(reason) =
                    close_reason_of!(server, ServerChoices, List![vn::Part<$ssuite>])
                {
                    assert_transport_close(&reason, $expected);
                    closed = true;
                    break;
                }
            }
            assert!(closed, "expected close with {:?} did not occur", $expected);
        }};
    }

    // 1) OnlyV2Part client vs server omitting version_information -> VERSION_NEGOTIATION_ERROR (0x11)
    run_to_close!(
        OnlyV2ClientHost,
        BadServerHost,
        OnlyV2,
        BadServerViV2,
        OnlyV2ClientArgs::new(),
        ServerFault::OmitVersionInformation,
        true,
        VERSION_NEGOTIATION_ERROR
    );

    // 2) OnlyV2Part client vs server sending mismatched chosen_version -> VERSION_NEGOTIATION_ERROR (0x11)
    run_to_close!(
        OnlyV2ClientHost,
        BadServerHost,
        OnlyV2,
        BadServerViV2,
        OnlyV2ClientArgs::new(),
        ServerFault::WrongChosenVersion,
        true,
        VERSION_NEGOTIATION_ERROR
    );

    // 3) Server receiving client version_information missing chosen_version in available_versions -> TRANSPORT_PARAMETER_ERROR
    run_to_close!(
        BadClientHost,
        OnlyV2ServerHost,
        BadClientViV2,
        OnlyV2,
        (),
        OnlyV2ServerArgs,
        false,
        TransportParameterSpace::ERROR_CODE
    );
}
