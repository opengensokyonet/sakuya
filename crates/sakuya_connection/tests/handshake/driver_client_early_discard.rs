//! Verify that 0-RTT sending keys close as soon as EncryptedExtensions rejects
//! early data, without waiting for ServerFinished.

use kasen_handshake::{
    client::checks::client_hello::EarlyDataOffered,
    message::MessageLimits,
    schedule::{HandshakeTrafficSecrets, TrafficSecret, ZeroRttSendTrafficSecret},
};
use nitori_crypto::{AeadAlgorithm, HashAlgorithm};
use nitori_driver::structure::KeyAddress;
use sakuya_connection::{
    kind::Connection,
    share::SoleLogicalPath,
    v1::{
        crypto::HandshakeWindow,
        events::ConnectionState,
        handshake::{Started, transport::ClientTransport as _},
        keys::{OneRttKeys, ZeroRttSending},
    },
};
use sakuya_v1_test_client::Protocol as ProtocolParts;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameters, codec::write_transport_parameters,
    },
};

use super::*;

type Root = Connection<RejectClientChoices, ProtocolParts>;
type RejectEarlyChoices = sakuya_v1_test_client::Composition<RejectClientChoices>;

choices!(
    pub RejectClientChoices,
    v1::Client<
        common::UncompletedClientHandshake,
        common::TestTokenSink,
        v1::retry::ContinueOnRetry,
    >,
    common::events::RecordingEvents
);

#[test]
fn client_discards_zero_rtt_keys_on_encrypted_extensions_rejection_before_server_finished() {
    common::reset_links();
    common::events::reset();
    advance_to(ms(0));

    let mut parameters = TransportParameters::<Bytes, ProtocolParts>::new();
    parameters.known = TransportParameterSlots::<ProtocolParts>::default();
    let mut encoded = Vec::new();
    write_transport_parameters(&mut encoded, parameters, sakuya_wire_v1::role::Role::Server)
        .unwrap();

    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
    let over = link();
    let (start, args) = args::<RejectClientChoices, ProtocolParts>(
        v1::handshake_done::ClientOnlyStart::new(
            Bytes::new(),
            common::TestTokenSink,
            v1::retry::ContinueOnRetry,
        ),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let Started {
        connection,
        mut handshake,
    } = sakuya_connection::connection_driver::Connection::<RejectEarlyChoices>::start(
        TestClock,
        nitori_hetero::list![start],
        nitori_hetero::list![args, (), ()],
        SoleLogicalPath,
        TestLink(over),
    );
    let mut driver =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());

    // The client offers 0-RTT, reads the ServerHello and learns from
    // EncryptedExtensions that its early data is rejected. ServerFinished does
    // not arrive.
    handshake
        .interact(&mut driver, |transport| {
            transport.client_parameters()?;
            transport.early_data(Some(EarlyDataOffered {
                aead: AeadAlgorithm::Aes128Gcm,
                secret: ZeroRttSendTrafficSecret(TrafficSecret::zeroed(HashAlgorithm::Sha256)),
                transport_parameters: Bytes::from(encoded),
                application_protocol: None,
            }))
        })
        .unwrap()
        .unwrap();
    assert!(outer.poll(&mut driver).is_pending());
    let window = HandshakeWindow::check(
        64 * 1024 + 4,
        HandshakeWindow::client_message_requirement(&MessageLimits::default()),
    )
    .unwrap();
    handshake
        .interact(&mut driver, |transport| {
            transport.enable_handshake(
                window,
                AeadAlgorithm::Aes128Gcm,
                &HandshakeTrafficSecrets {
                    send: TrafficSecret::zeroed(HashAlgorithm::Sha256),
                    receive: TrafficSecret::zeroed(HashAlgorithm::Sha256),
                },
            )
        })
        .unwrap()
        .unwrap();
    handshake
        .interact(&mut driver, |transport| transport.stop_early_data())
        .unwrap()
        .unwrap();
    assert!(outer.poll(&mut driver).is_pending());
    let root = KeyAddress::<Root, Root>::here();

    let (early_closed, one_rtt_not_yet) = driver
        .operate(&root, |view| {
            let nitori_hetero::list_pat![early, one_rtt] = view.into_fields::<nitori_hetero::List![
                ZeroRttSending<AwsLcBackend>,
                OneRttKeys<AwsLcBackend, Duration>,
            ]>();
            (
                matches!(early, ZeroRttSending::Closed),
                matches!(one_rtt, OneRttKeys::NotYet),
            )
        })
        .unwrap()
        .expect("root lives");
    assert!(
        early_closed,
        "0-RTT sending keys must close as soon as EncryptedExtensions rejects early data"
    );
    assert!(
        one_rtt_not_yet,
        "1-RTT keys must not be installed while ServerFinished is still pending"
    );

    let recorded = common::events::recorded(Role::Client);
    assert!(
        recorded.contains(&common::events::Recorded::KeyDiscarded(
            v1::events::KeyChange {
                level: EncryptionLevel::ZeroRtt,
                sender: Role::Client,
                key_phase: None,
                trigger: None,
            }
        )),
        "expected ZeroRtt key_discarded on EncryptedExtensions rejection: {recorded:?}"
    );
    assert!(
        !recorded.contains(&common::events::Recorded::State(
            ConnectionState::HandshakeComplete
        )),
        "handshake must not be complete while ServerFinished is still pending: {recorded:?}"
    );
}
