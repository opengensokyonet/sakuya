//! A native link path returns the intents its planner ends to the stream set.

use super::{common, fixtures, native_link};

use std::{
    cell::RefCell,
    num::NonZeroUsize,
    rc::Rc,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, ms};
use fixtures::*;
use kasen_handshake::message::MessageLimits;
use native_link::poll_and_deliver;
use nitori_driver::structure::KeyAddress;
use nitori_hetero::{List, list, list_pat};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionDriver,
    kind::{Connection, LinkPath, LogicalPath},
    role::LinkPathRole,
    share::SoleLogicalPath,
    shared::SharedConnection,
    v1::{
        self, Side,
        advancing::{ConnectionExporter, HandshakeStart},
        amplification::{AddressValidation, AntiAmplificationFactor},
        application_handles::{
            connection::{ConnectionHandle, ExporterOf},
            established_layer::OpenStreams,
            stream::StreamWrite,
        },
        close::CloseReasonRecord,
        close_request::CloseRequestCell,
        confirmation::HandshakeConfirmation,
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        keys::OneRttKeys,
        link::LinkFacts,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
        streams::locked::LockedStreamSetFamily,
    },
};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_test_support::connection_driver::{ServerChoices, ServerDriver};
use sakuya_var_int::VarInt;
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

handshake_args!();
choices!(
    pub ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>,
    LockedStreamSetFamily
);

type Parts = sakuya_wire::parts::List![v1::Part];
type ClientRoot = Connection<ClientChoices, Parts>;
type ServerRoot = Connection<ServerChoices, Parts>;
type ClientPath = LogicalPath<ClientChoices, Parts>;
type ClientLink = LinkPath<ClientChoices, Parts>;

#[allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "the composition generates constructors and concrete loan types"
)]
mod client {
    use nitori_driver::{
        capability::Capability,
        need::{EmptyPos, Members as _},
        nitori_hetero::list_pat,
    };
    use sakuya_connection::{kind, v1::driver_declarations::*};

    use super::{KeyAddress, Parts as Protocol, TestClock, TestLinkId};

    pub struct Q;
    type Choices = super::ClientChoices;

    sakuya_connection::__v1_native_calls! {
        for [Q, Choices, Protocol, TestClock, TestLinkId];
        side client [ClientOnlyState<super::common::TestTokenSink, super::ContinueOnRetry, ()>];
        extra_parts [];
        scoped {
            change_role [ChangeRole] on [kind::LinkPath<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Mut<LinkPathRole<InstantOf<Choices>>>,
                    Fire<LinkPathRoleChanged>,
                ]>
            ];
        }
    }
}

fn set_role(
    client: &mut ConnectionDriver<client::Q>,
    link: &TestLinkId,
    role: LinkPathRole<std::time::Duration>,
) {
    let at = KeyAddress::<ClientRoot, ClientRoot>::below::<ClientPath, _, _>(
        SoleLogicalPath,
        KeyAddress::<ClientPath, ClientPath>::child::<ClientLink, _>(link.clone()),
    );
    client
        .operate_named(|mut operations| {
            operations.change_role(&at, |steps| {
                let (_, notify) = steps.next(|current| *current = role);
                notify.next(|mut firing| firing.fire(()));
            })
        })
        .unwrap()
        .unwrap()
        .expect("the client link path still exists");
}

#[test]
fn a_stream_intent_ended_by_a_role_change_is_published_again() {
    common::reset_links();
    common::events::reset();
    advance_to(ms(0));
    let clock = tls_clock();
    let limits = MessageLimits::default();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (start, client_args) = args::<ClientChoices, Parts>(
        HandshakeStart::new(client_engine(&clock, 1), limits),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        client_receiver,
        &client_routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let mut client = ConnectionDriver::<client::Q>::new(
        TestClock,
        list![start],
        list![client_args, ()],
        SoleLogicalPath,
        TestLink(client_link.clone()),
    );
    let client_outer = Outer::new();
    assert!(client_outer.poll(&mut client).is_pending());
    let client_first = common::take_sent();
    assert!(!client_first.is_empty(), "the client sent its first flight");

    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, server_args) = args::<ServerChoices, Parts>(
        HandshakeStart::new(server_engine(&clock), limits),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(
            client_first
                .into_iter()
                .map(|(_, payload)| arrived(payload, &server_link))
                .collect(),
        ),
        server_receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let mut server = ConnectionDriver::<ServerDriver>::new(
        TestClock,
        list![start],
        list![server_args, false, ()],
        SoleLogicalPath,
        TestLink(server_link.clone()),
    );
    let server_outer = Outer::new();
    let deadline = ms(100);
    loop {
        poll_and_deliver(&server_outer, &mut server, &client_routing, &client_link);
        poll_and_deliver(&client_outer, &mut client, &server_routing, &server_link);
        if handshake_complete!(client, ClientRoot, ClientChoices, Parts, Role::Client)
            && handshake_complete!(server, ServerRoot, ServerChoices, Parts, Role::Server)
        {
            break;
        }
        assert!(common::now() < deadline, "the handshake did not complete");
        advance_to(common::now() + ms(1));
    }

    set_role(
        &mut client,
        &client_link,
        LinkPathRole::Settling(common::now() + ms(1_000)),
    );
    let shared = Rc::new(RefCell::new(client));
    let handle = ConnectionHandle::<ClientChoices, Parts, _>::new(Rc::clone(&shared));
    let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
        panic!("the client has an established layer");
    };
    let Poll::Ready(Ok((mut writer, _reader))) = poll_now(layer.open_bi()) else {
        panic!("the server allows the client a bidirectional stream");
    };

    const STREAM_INTENT: &str = "Stream {";
    common::ending::end_at_next_role_change(STREAM_INTENT);
    let mut input: &[u8] = b"publish again";
    assert!(matches!(
        writer.poll_write(&mut Context::from_waker(Waker::noop()), &mut input),
        Poll::Ready(Ok(_))
    ));
    assert!(input.is_empty());
    let published = common::ending::published(STREAM_INTENT);
    assert!(
        published > 0,
        "writing through the locked stream published an intent"
    );

    shared.with(|client| set_role(client, &client_link, LinkPathRole::Active));

    assert_eq!(
        common::ending::published(STREAM_INTENT),
        2 * published,
        "each ended intent was published again through its fallback destination"
    );
}
