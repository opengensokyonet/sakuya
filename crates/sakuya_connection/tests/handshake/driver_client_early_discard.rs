//! Verify that 0-RTT sending keys close as soon as EncryptedExtensions rejects
//! early data, without waiting for ServerFinished.

use kasen_handshake::{
    client::engine::{
        ClientHandshakeCapability, ClientHandshakeSteps, ClientTransport, EarlyDataOffered,
        EarlyDataOutcome, EncryptedExtensionsRead, ServerFinishedRead, ServerHelloRead,
        ServerHelloReadOutcome,
    },
    engine::HandshakeError,
    schedule::{HandshakeTrafficSecrets, TrafficSecret, ZeroRttSendTrafficSecret},
};
use nitori_call::LentAccess;
use nitori_crypto::{AeadAlgorithm, HashAlgorithm};
use nitori_driver::{driver::Driver, driver::ViewField, need::EmptyPos, structure::KeyAddress};
use sakuya_connection::{
    kind::{Connection, ConnectionPriority, start_initial_path},
    part::TransportParameterPosition,
    share::SoleLogicalPath,
    start::PartStart,
    v1::{
        advancing::client_driver::RunClientHandshake,
        events::ConnectionState,
        keys::{OneRttKeys, ZeroRttSending},
        parameters::NoParameters,
    },
};
use sakuya_wire::parts::In;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameters,
        codec::write_transport_parameters,
        connection_id::{
            InitialSourceConnectionId, OriginalDestinationConnectionId, RetrySourceConnectionId,
        },
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni, InitialMaxStreamsBidi,
            InitialMaxStreamsUni, MaxAckDelay, MaxUdpPayloadSize,
        },
    },
};

use super::*;

type ProtocolParts = sakuya_wire::parts::List![v1::Part, watch::Part];
type Root = Connection<RejectClientChoices, ProtocolParts>;

impl PartStart<RejectClientChoices, ProtocolParts> for watch::Part {}
impl sakuya_connection::connection_driver::PartKeeps<RejectClientChoices, ProtocolParts>
    for watch::Part
{
    type Kept = ();
}
impl<Q: nitori_driver::call::Composition>
    sakuya_connection::connection_driver::RetainPart<RejectClientChoices, ProtocolParts, Q>
    for watch::Part
{
    fn retain(_: &mut Driver<Q>) {}
}

pub struct RejectingEarlyClientEngine {
    remembered_parameters: Bytes,
}

impl ClientHandshakeSteps for RejectingEarlyClientEngine {
    type Crypto = AwsLcBackend;
    type AlertError = !;
    type ClientHelloWrittenState = ();
    type HelloRetryRequestReadState = ();
    type RetriedClientHelloWrittenState = ();
    type ServerHelloReadState = ();
    type EncryptedExtensionsReadState = ();
    type ServerFinishedReadState = ();
    type ClientHandshakeCompletedState = ();

    async fn write_client_hello<W: ClientHandshakeCapability>(
        self,
        _: &mut impl LentAccess<Family = W>,
    ) -> Result<(Option<EarlyDataOffered>, ()), HandshakeError<!, <W as ClientTransport>::Error>>
    {
        Ok((
            Some(EarlyDataOffered {
                aead: AeadAlgorithm::Aes128Gcm,
                secret: ZeroRttSendTrafficSecret(TrafficSecret::zeroed(HashAlgorithm::Sha256)),
                transport_parameters: self.remembered_parameters,
                application_protocol: None,
            }),
            (),
        ))
    }

    async fn read_server_hello<W: ClientHandshakeCapability>(
        (): (),
        _: &mut impl LentAccess<Family = W>,
    ) -> Result<ServerHelloReadOutcome<(), ()>, HandshakeError<!, <W as ClientTransport>::Error>>
    {
        Ok(ServerHelloReadOutcome::ServerHello(
            ServerHelloRead {
                aead: AeadAlgorithm::Aes128Gcm,
                secrets: HandshakeTrafficSecrets {
                    send: TrafficSecret::zeroed(HashAlgorithm::Sha256),
                    receive: TrafficSecret::zeroed(HashAlgorithm::Sha256),
                },
            },
            (),
        ))
    }

    async fn write_retry_client_hello<W: ClientHandshakeCapability>(
        (): (),
        _: &mut impl LentAccess<Family = W>,
    ) -> Result<(), HandshakeError<!, <W as ClientTransport>::Error>> {
        unreachable!("no HRR in this test")
    }

    async fn read_retried_server_hello<W: ClientHandshakeCapability>(
        (): (),
        _: &mut impl LentAccess<Family = W>,
    ) -> Result<(ServerHelloRead, ()), HandshakeError<!, <W as ClientTransport>::Error>> {
        unreachable!("no HRR in this test")
    }

    async fn read_encrypted_extensions<W: ClientHandshakeCapability>(
        (): (),
        _: &mut impl LentAccess<Family = W>,
    ) -> Result<(EncryptedExtensionsRead, ()), HandshakeError<!, <W as ClientTransport>::Error>>
    {
        Ok((
            EncryptedExtensionsRead {
                application_protocol: None,
                early_data: EarlyDataOutcome::Rejected,
            },
            (),
        ))
    }

    async fn read_server_finished<W: ClientHandshakeCapability>(
        (): (),
        _: &mut impl LentAccess<Family = W>,
    ) -> Result<
        (ServerFinishedRead<AwsLcBackend>, ()),
        HandshakeError<!, <W as ClientTransport>::Error>,
    > {
        core::future::pending().await
    }

    async fn write_client_finished<W: ClientHandshakeCapability>(
        (): (),
        _: &mut impl LentAccess<Family = W>,
    ) -> Result<(), HandshakeError<!, <W as ClientTransport>::Error>> {
        core::future::pending().await
    }

    async fn read_tickets<W: ClientHandshakeCapability>(
        (): (),
        _: &mut impl LentAccess<Family = W>,
    ) -> Result<!, HandshakeError<!, <W as ClientTransport>::Error>> {
        core::future::pending().await
    }
}

choices!(
    pub RejectClientChoices,
    v1::Client<
        RejectingEarlyClientEngine,
        common::TestTokenSink,
        v1::retry::ContinueOnRetry,
        (),
    >,
    common::events::RecordingEvents
);

type ParamIndex<P> = <ProtocolParts as TransportParameterPosition<v1::Part, P>>::Index;
type MaxUdp = ParamIndex<MaxUdpPayloadSize>;
type MaxAck = ParamIndex<MaxAckDelay>;
type InitialSource = ParamIndex<InitialSourceConnectionId>;
type OriginalDestination = ParamIndex<OriginalDestinationConnectionId>;
type RetrySource = ParamIndex<RetrySourceConnectionId>;
type Check = sakuya_wire::parts::List![
    ((
        ParamIndex<ActiveConnectionIdLimit>,
        ParamIndex<InitialMaxData>,
        ParamIndex<InitialMaxStreamDataBidiLocal>,
        ParamIndex<InitialMaxStreamDataBidiRemote>,
        ParamIndex<InitialMaxStreamDataUni>,
        ParamIndex<InitialMaxStreamsBidi>,
        ParamIndex<InitialMaxStreamsUni>,
    ),),
    NoParameters
];
type RejectClientHandshake = RunClientHandshake<
    RejectClientChoices,
    ProtocolParts,
    In<0>,
    InitialSource,
    OriginalDestination,
    RetrySource,
    MaxUdp,
    MaxAck,
    Check,
>;

pub struct RejectEarlyChoices;
crate::native_composition::native_composition! {
    mod views for RejectEarlyChoices, RejectClientChoices, ProtocolParts;
    side client;
    watch [watch::Part];
    watch_handshake [RejectClientHandshake];

    operations {}
}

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
        HandshakeStart::new(
            RejectingEarlyClientEngine {
                remembered_parameters: Bytes::from(encoded),
            },
            MessageLimits::default(),
        ),
        v1::handshake_done::ClientOnlyStart::new(
            Bytes::new(),
            common::TestTokenSink,
            v1::retry::ContinueOnRetry,
            (),
        ),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let mut driver = Driver::<RejectEarlyChoices>::new(
        TestClock,
        nitori_hetero::list![start, ()],
        nitori_hetero::list![args, (), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    driver
        .run_scoped::<Root, views::EnqueueInitialPath, _>(&root, |needs| {
            start_initial_path::<RejectClientChoices, ProtocolParts, EmptyPos>(
                needs,
                SoleLogicalPath,
                TestLink(over.clone()),
            );
        })
        .unwrap()
        .unwrap();

    // Poll until `read_encrypted_extensions` returns `EarlyDataOutcome::Rejected`
    // and `read_server_finished` pends forever.
    assert!(Outer::new().poll(&mut driver).is_pending());

    let (early_closed, one_rtt_not_yet) = driver
        .operate(&root, |view: views::RootView<'_>| {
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
