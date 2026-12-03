//! Apply a local close to the native connection tree.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use std::sync::Arc;

use bytes::Bytes;
use nitori_driver::driver::OperateError;
use sakuya_connection::{
    kind::Established,
    v1::{
        close::{LocalCloseCause, roles_driver::begin_closing},
        dispatch::core_driver::receive_peer_close,
        spaces::DEFAULT_MAX_ACK_DELAY,
    },
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::frame::connection_close::{CloseErrorCode, ConnectionCloseFrame};

use super::*;

#[test]
fn a_local_close_ends_recovery_and_keeps_the_closing_path_for_three_ptos() {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<RecordingChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::Validated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        list![start],
        list![args, ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let active = link();
    let candidate = link();
    let address = |link: &TestLinkId| {
        KeyAddress::<Root, Root>::below::<Path, _, _>(
            SoleLogicalPath,
            KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
        )
    };
    let active_at = address(&active);
    let candidate_at = address(&candidate);
    let initial_rtt = ms(10);
    driver
        .operate_named()
        .path_requests(
            &root,
            |nitori_hetero::list_pat![root_requests, link_requests, _]| {
                root_requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddEstablished,
                ));
                root_requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ));
                for (link, role) in [
                    (&active, LinkPathRole::Active),
                    (&candidate, LinkPathRole::Candidate),
                ] {
                    root_requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLinkPath {
                            path: SoleLogicalPath,
                            link: link.clone(),
                            start: LinkPathStart {
                                link: TestLink(link.clone()),
                                role,
                                peer_switched_local_id: false,
                            },
                        },
                    ));
                }
                link_requests.push(NodeRequest::new(
                    active_at.clone(),
                    LinkPathRequest::AddRecovery(RecoveryStart {
                        initial_rtt: Some(initial_rtt),
                    }),
                ));
            },
        )
        .unwrap()
        .unwrap();

    type Layer = Established<RecordingChoices, ProtocolParts>;
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    let recovery = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
            active,
            KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
        ),
    );
    type Role = LinkPathRole<Duration>;
    let role_at = |driver: &mut Driver<DriverChoices>, path: &KeyAddress<Root, LinkNode>| {
        driver.operate(path, |view: LinkPathView<'_>| {
            let role = ViewField::<decl::LinkPathRole<Duration>>::into_field(view);
            *role
        })
    };
    assert_eq!(driver.operate(&layer, |_| ()), Ok(Some(())));
    assert_eq!(driver.operate(&recovery, |_| ()), Ok(Some(())));
    assert_eq!(
        role_at(&mut driver, &candidate_at),
        Ok(Some(Role::Candidate))
    );
    assert_eq!(role_at(&mut driver, &active_at), Ok(Some(Role::Active)));

    let at = ms(5);
    advance_to(at);
    driver
        .operate(&root, |view: RootView<'_>| {
            let close = ViewField::<
                decl::CloseReasonRecord<decl::CloseCauseOf<RecordingChoices, ProtocolParts>>,
            >::into_field(view);

            assert!(
                close
                    .record(CloseReason::Local(Arc::new(LocalCloseCause::Application(
                        common::AppClose(42)
                    ),)))
                    .is_some()
            );
        })
        .unwrap()
        .unwrap();
    driver
        .operate_named()
        .begin_closing(&root, |loan| {
            begin_closing::<RecordingChoices, ProtocolParts>(loan);
        })
        .unwrap()
        .unwrap();

    assert_eq!(driver.operate(&layer, |_| ()), Ok(None));
    assert_eq!(driver.operate(&recovery, |_| ()), Ok(None));
    assert_eq!(role_at(&mut driver, &candidate_at), Ok(None));
    // The initial RTT estimate has a variance of half the initial RTT.
    let pto = initial_rtt + initial_rtt / 2 * 4 + DEFAULT_MAX_ACK_DELAY;
    let deadline = at + pto * 3;
    assert_eq!(
        role_at(&mut driver, &active_at),
        Ok(Some(Role::Closing(deadline)))
    );

    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    advance_to(deadline - ms(1));
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        role_at(&mut driver, &active_at),
        Ok(Some(Role::Closing(deadline)))
    );
    let peer_close = ConnectionCloseFrame::new(
        CloseErrorCode::Application {
            code: VarIntField::shortest(VarInt::from(7_u8).into()),
        },
        VarIntWidth::One,
        Bytes::new(),
    )
    .unwrap();
    driver
        .operate_named()
        .begin_closing(&root, |mut loan| {
            receive_peer_close::<RecordingChoices, ProtocolParts>(&mut loan, peer_close);
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        role_at(&mut driver, &active_at),
        Ok(Some(Role::Draining(deadline)))
    );
    assert_eq!(
        driver.operate(&root, |view: RootView<'_>| {
            let record = ViewField::<
                decl::CloseReasonRecord<decl::CloseCauseOf<RecordingChoices, ProtocolParts>>,
            >::into_field(view);
            matches!(
                record.reason(),
                Some(CloseReason::Local(cause))
                    if matches!(&**cause, LocalCloseCause::Application(common::AppClose(42)))
            )
        }),
        Ok(Some(true))
    );
    advance_to(deadline);
    let _ = outer.poll(&mut driver);
    assert!(matches!(
        role_at(&mut driver, &active_at),
        Ok(None) | Err(OperateError::Ended)
    ));
}
