use core::{fmt, marker::PhantomData};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    task::Poll,
};

use bytes::Buf;
use nitori_bytes::SplitTo;
use nitori_driver::{
    call::Composition,
    capability::Capability,
    component::{ArgsOf, Build, Component, PartList},
    driver::{AuthorizedCapability, Driver, ExternalAuthority, Lend},
    export_needs,
    id::Numbered,
    need::{Cap, Mut, Pos, Ref, View},
    nitori_hetero::{List, list, list::List0, list_pat, sum::Sum0},
    part,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{PartKeeps, RetainPart, Retained},
    dispatch::FrameFieldsErrorPart,
    error::{ConnectionErrorPart, ConnectionErrorsOf},
    frame_source::{FrameSourcePart, PacketKind},
    kind::{self, ConnectionRequest},
    protocol::{Protocol, ProtocolStep},
    send_strategy::SendIntentPart,
    share::{LogicalPathSpec, PathAdmission},
    start::{ConnectionStartOf, PartStart, PartStarts},
    v1::{
        self, Choices,
        amplification::AddressValidation,
        application_handles::{
            atomic_caps::{AbandonPathCap, AbandonPathError, AddLinkPathCap, AddLinkPathError},
            connection::{ConnectionHandle, ConnectionHandleStateOf, LayerId},
            entry::{ConnectionLoan, LayerLoan, LayerRemains, RemainsOfPart},
            established_layer::EstablishedLayerHandle,
        },
        close::TransportClose,
        events::SharedEventsPart,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        keys::{OneRttProtection, OneRttProtectionSpec, SingleSpaceOneRtt},
        retry::ContinueOnRetry,
    },
};
use sakuya_packet_protection_v1::{
    backend::{CryptoBackend, UnsupportedAlgorithmError},
    packet_key::{OpenPacketError, SealPacketError},
    version::VersionProtection,
};
use sakuya_stream_v1::connection::{CloseReason, LayerEnd};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::In;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::set::{FrameKind, FrameSetPart, FrameTypeValues},
    packet_number::PacketNumber,
    parameters::{KeyedParameter, ParameterOffset, ParametersPart},
    role::Role,
    transport_error::TransportErrorCode,
    transport_parameters::TransportParameterSpace,
};

use super::*;

pub mod test_kept {
    use nitori_driver::component::Part as DriverPart;

    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct TestAuth;

    /// What the part keeps outside the tree.
    pub struct KeptRecord {
        pub connection_tag: u32,
        pub layers: Vec<(LayerId, u32)>,
    }

    impl Default for KeptRecord {
        fn default() -> Self {
            Self {
                connection_tag: 10,
                layers: Vec::new(),
            }
        }
    }

    /// The part's cell at the connection node.
    #[derive(Numbered)]
    pub struct KeptCell(Retained<KeptRecord>);

    impl KeptCell {
        pub fn connection_tag(&self) -> u32 {
            let mut tag = 0;
            self.0.keep_with(|kept| tag = kept.connection_tag);
            tag
        }

        pub fn set_connection_tag(&mut self, tag: u32) {
            self.0.keep_with(|kept| kept.connection_tag = tag);
        }
    }

    impl ExternalAuthority for KeptCell {
        type Authority = TestAuth;
    }

    impl ExternalAuthority for KeptRecord {
        type Authority = TestAuth;
    }

    impl RemainsOfPart for KeptRecord {
        type Part = Part;
    }

    impl<C: ConnectionComposition> LayerRemains<C> for KeptRecord
    where
        Self: sakuya_connection::v1::application_handles::entry::KeptOutside<
                C::Choices,
                C::Protocol,
                Authority = TestAuth,
            >,
    {
        type Layer = u32;

        fn layer(&self, id: LayerId) -> Option<&u32> {
            self.layers
                .iter()
                .find(|(layer_id, _)| *layer_id == id)
                .map(|(_, tag)| tag)
        }

        fn layer_mut(&mut self, id: LayerId) -> Option<&mut u32> {
            self.layers
                .iter_mut()
                .find(|(layer_id, _)| *layer_id == id)
                .map(|(_, tag)| tag)
        }
    }

    #[export_needs(export)]
    impl<T, P, L, Owner> Build<Owner, L, kind::Connection<T, P>> for KeptCell
    where
        T: Choices,
        P: sakuya_connection::share::LogicalPathKeys
            + PartStarts<T, P>
            + ConnectionErrorsOf
            + 'static,
        L: PartList<L>,
        Owner: nitori_driver::component::Part<L, Args = ()>,
    {
        fn build<I: Pos>(
            _: &mut ConnectionStartOf<T, P>,
            _: &(),
            _: &ArgsOf<L>,
            _: View<'_, List0, I>,
        ) -> Self {
            Self(Retained::new())
        }
    }

    #[export_needs(export)]
    impl<T, P, L, Owner> Component<Owner, L, kind::Connection<T, P>> for KeptCell
    where
        T: Choices,
        P: sakuya_connection::share::LogicalPathKeys
            + PartStarts<T, P>
            + ConnectionErrorsOf
            + 'static,
        L: PartList<L>,
        Owner: nitori_driver::component::Part<L, Args = ()>,
    {
    }

    /// What the part keeps of a layer is there from the layer's making.
    #[derive(Numbered)]
    pub struct LayerTag;

    #[export_needs(export)]
    impl<T, P, L, Owner> Build<Owner, L, kind::Established<T, P>> for LayerTag
    where
        T: Choices,
        P: sakuya_connection::share::LogicalPathKeys
            + PartStarts<T, P>
            + ConnectionErrorsOf
            + 'static,
        L: PartList<L>,
        Owner: nitori_driver::component::Part<L, Args = ()>,
    {
        type BuildNeeds = List![Ref<KeptCell>, Ref<ConnectionHandleStateOf<T, P>>];

        fn build<I: Pos>(
            _: &mut (),
            _: &(),
            _: &ArgsOf<L>,
            list_pat![kept, handle]: View<'_, Self::BuildNeeds, I>,
        ) -> Self {
            let id = handle.building_layer();
            kept.0.keep_with(|kept| kept.layers.push((id, 42)));
            Self
        }
    }

    #[export_needs(export)]
    impl<T, P, L, Owner> Component<Owner, L, kind::Established<T, P>> for LayerTag
    where
        T: Choices,
        P: sakuya_connection::share::LogicalPathKeys
            + PartStarts<T, P>
            + ConnectionErrorsOf
            + 'static,
        L: PartList<L>,
        Owner: nitori_driver::component::Part<L, Args = ()>,
    {
    }

    #[derive(Debug, Numbered)]
    pub struct Part;

    impl ExternalAuthority for Part {
        type Authority = TestAuth;
    }

    pub use crate::__test_kept_part_entry as Part;

    #[derive(Debug)]
    pub struct TestPartError;

    impl fmt::Display for TestPartError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("test kept part error")
        }
    }

    impl core::error::Error for TestPartError {}

    impl TransportClose for TestPartError {
        fn code(&self) -> TransportErrorCode {
            TransportErrorCode::INTERNAL_ERROR
        }

        fn frame_type(&self) -> Option<VarInt> {
            None
        }
    }

    impl<T, P> PartKeeps<T, P> for Part {
        type Remains = KeptRecord;
    }

    impl<T, P, Q> RetainPart<T, P, Q> for Part
    where
        T: Choices,
        P: sakuya_connection::share::LogicalPathKeys
            + PartStarts<T, P>
            + ConnectionErrorsOf
            + 'static,
        Q: Composition<Root = kind::Connection<T, P>> + Lend<kind::Connection<T, P>, Ref<KeptCell>>,
    {
        fn retain(driver: &mut Driver<Q>) -> Retained<KeptRecord> {
            driver
                .lend::<_, Ref<KeptCell>, _>(&KeyAddress::here(), |kept| kept.0.clone())
                .expect("fresh connection driver is live")
                .expect("fresh connection driver has root")
        }
    }

    impl<L> ConnectionErrorPart<L> for Part {
        type ConnectionError = TestPartError;
    }

    pub struct NumberedLogicalPath;

    #[derive(Default)]
    pub struct NumberedAdmissions;

    impl ExternalAuthority for NumberedAdmissions {
        type Authority = TestAuth;
    }

    impl PathAdmission<List![u32]> for NumberedAdmissions {
        fn admit(&mut self, _: &List![u32]) -> bool {
            true
        }
    }

    impl LogicalPathSpec for NumberedLogicalPath {
        type Admission = NumberedAdmissions;
        type Key = List![u32];
        type LinkPathIdentifier<Id: Clone + Eq + fmt::Debug + 'static> = (Self::Key, Id);

        fn initial_key() -> Self::Key {
            list![0]
        }

        fn link_path_identifier<Id: Clone + Eq + fmt::Debug + 'static>(
            path: &Self::Key,
            link: &Id,
        ) -> Self::LinkPathIdentifier<Id> {
            (*path, link.clone())
        }
    }

    pub struct NumberedOneRttKey<B: CryptoBackend, V: VersionProtection<B>>(
        SingleSpaceOneRtt<B, V>,
    );

    impl<B: CryptoBackend, V: VersionProtection<B>> OneRttProtection<B, V, List![u32]>
        for NumberedOneRttKey<B, V>
    {
        fn derive(
            version: V,
            backend: &B,
            aead: nitori_crypto::AeadAlgorithm,
            secret: &kasen_handshake::schedule::TrafficSecret,
        ) -> Result<Self, UnsupportedAlgorithmError> {
            <SingleSpaceOneRtt<B, V> as OneRttProtection<B, V, SoleLogicalPath>>::derive(
                version, backend, aead, secret,
            )
            .map(Self)
        }

        fn version(&self) -> V {
            <SingleSpaceOneRtt<B, V> as OneRttProtection<B, V, SoleLogicalPath>>::version(&self.0)
        }

        fn open<'p>(
            &self,
            _: &List![u32],
            packet_number: PacketNumber,
            packet: &'p mut [u8],
            header_len: usize,
        ) -> Result<&'p mut [u8], OpenPacketError> {
            self.0
                .open(&SoleLogicalPath, packet_number, packet, header_len)
        }

        fn seal(
            &self,
            _: &List![u32],
            packet_number: PacketNumber,
            packet: &mut [u8],
            header_len: usize,
        ) -> Result<(), SealPacketError> {
            self.0
                .seal(&SoleLogicalPath, packet_number, packet, header_len)
        }
    }

    pub struct NumberedOneRttProtectionSpec;

    impl<V> OneRttProtectionSpec<List![u32], V> for NumberedOneRttProtectionSpec {
        type Key<B: CryptoBackend>
            = NumberedOneRttKey<B, V>
        where
            V: VersionProtection<B>;
    }

    pub struct WithTestProtocol<Prev>(PhantomData<fn() -> Prev>);

    impl<Prev: Protocol> Protocol for WithTestProtocol<Prev> {
        type Version = Prev::Version;
        type StreamResets = Prev::StreamResets;
        type LogicalPath = NumberedLogicalPath;
        type OneRttProtection = NumberedOneRttProtectionSpec;
        type ApplicationAck = Prev::ApplicationAck;
        type ConnectionIdFrames = Prev::ConnectionIdFrames;
        type QuicBit = Prev::QuicBit;
    }

    impl<Prev: Protocol> ProtocolStep<Prev> for Part {
        type Output = WithTestProtocol<Prev>;
    }

    impl SharedEventsPart for Part {
        type SharedEvent = !;
    }

    impl ParametersPart<TransportParameterSpace> for Part {
        type Parameters = List0;
    }

    impl<P: KeyedParameter<Space = TransportParameterSpace>>
        ParameterOffset<TransportParameterSpace, P> for Part
    {
        type Offset = List0;
        type LocalIndex = In<0>;
    }

    impl SendIntentPart for Part {
        type SendIntents = Sum0;
        type FrameSources = List0;
    }

    impl<K: PacketKind> FrameSourcePart<K> for Part {
        fn item(intent: &Sum0) -> Option<Sum0> {
            match *intent {}
        }
    }

    impl<T, P> PartStart<T, P> for Part {}

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum EmptyFrameKind {}

    impl FrameKind for EmptyFrameKind {
        fn can_appear_in(self, _: EncryptionLevel) -> bool {
            match self {}
        }

        fn is_ack_eliciting(self) -> bool {
            match self {}
        }

        fn counts_in_flight(self) -> bool {
            match self {}
        }

        fn is_probing(self) -> bool {
            match self {}
        }

        fn receivable_by(self, _: Role) -> bool {
            match self {}
        }
    }

    impl FrameSetPart for Part {
        type Run<D> = Sum0;
        type Kind = EmptyFrameKind;
        type TypeValue = Sum0;
        type FieldsError = TestPartError;

        const FRAME_TYPE_VALUES: &'static FrameTypeValues = &FrameTypeValues::new(&[]);

        fn type_value_of(_: VarInt) -> Option<Sum0> {
            None
        }

        fn kind_of(type_value: Sum0) -> EmptyFrameKind {
            match type_value {}
        }

        fn run_kind<D>(run: &Sum0) -> EmptyFrameKind {
            match *run {}
        }

        fn read_run<S: Buf + SplitTo>(_: &mut S, type_value: Sum0) -> Result<Sum0, TestPartError> {
            match type_value {}
        }
    }

    impl<L> FrameFieldsErrorPart<L> for Part {
        fn fields_error(error: TestPartError) -> TestPartError {
            error
        }
    }

    pub struct TestKeptDriverPart<T, P>(PhantomData<fn() -> (T, P)>);

    impl<T, P> Numbered for TestKeptDriverPart<T, P> {
        type Number = <Part as Numbered>::Number;
    }

    part! {
        pub impl<T, P, L> DriverPart<L> for TestKeptDriverPart<T, P>
        where
            T: Choices,
            P: sakuya_connection::share::LogicalPathKeys
                + PartStarts<T, P>
                + ConnectionErrorsOf
                + 'static,
        {
            type Args = ();
            type Contributions = List![];
            components [
                kind::Connection<T, P>: [KeptCell],
                kind::Established<T, P>: [LayerTag],
            ];
        }
    }

    #[allow(
        unused_imports,
        reason = "driver declarations are read by composition!"
    )]
    pub mod driver_declarations {
        #[nitori_driver::reexport_declarations(part)]
        pub use super::TestKeptDriverPart;
        #[nitori_driver::reexport_declarations(Build, Component)]
        pub use super::{KeptCell, LayerTag};
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __test_kept_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::loans::test_kept::driver_declarations::*;
        } [TestKeptDriverPart<Choices, Protocol>] [empty] []] }
    };
}

struct KeptServerComp;

sakuya_connection::composition!(
    impl for KeptServerComp: server ServerChoices, [v1::Part, test_kept::Part]
);

type KeptParts = List![v1::Part, test_kept::Part];
type SharedKeptServer = Rc<RefCell<Connection<KeptServerComp>>>;
type KeptHandle = ConnectionHandle<SharedKeptServer>;

fn connected_kept_server() -> Connected<KeptServerComp> {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

    let (client_start, client_args) = args::<ClientChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        client_receiver,
        &client_routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let mut client = sakuya_test_support::driving::Direct::new(
        Connection::<ClientDriver>::start(
            TestClock,
            list![client_start],
            list![client_args, (), ()],
            SoleLogicalPath,
            TestLink(client_link.clone()),
        ),
        client_configuration(&clock, 1),
    );
    let client_outer = Outer::new();
    assert!(client_outer.poll(&mut client).is_pending());
    let first_flight: Vec<_> = common::take_sent()
        .into_iter()
        .map(|(_, datagram)| arrived(datagram, &server_link))
        .collect();
    assert!(!first_flight.is_empty(), "the client sent its first flight");

    let server_args = args::<ServerChoices, KeptParts>(
        v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(first_flight),
        server_receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    );
    let server = <KeptServerComp as ConnectionComposition>::connection(
        TestClock,
        list![server_args, ()],
        list![0],
        TestLink(server_link.clone()),
    );

    let server_outer = Outer::new();
    let deadline = ms(100);
    let handshake = HandshakeIo::new(server.handshake);
    let server = Rc::new(RefCell::new(server.connection));
    let mut driving = ConnectionDriver::new(Rc::clone(&server)).unwrap();
    let tls_handle = ConnectionHandle::new(Rc::clone(&server)).unwrap();
    let mut tls = Some(
        server_configuration(&clock).run_shared(SharedHandshakeIo::new(handshake, tls_handle)),
    );
    let handle = ConnectionHandle::new(Rc::clone(&server)).unwrap();
    let mut established = std::pin::pin!(handle.established());
    let mut at = ms(0);
    while at <= deadline {
        advance_to(at);
        assert!(client_outer.poll(&mut client).is_pending());
        for (_, datagram) in common::take_sent() {
            server_routing.deliver(datagram, &server_link);
        }
        assert!(server_outer.poll(&mut driving).is_pending());
        if let Some(function) = &mut tls {
            if server_outer.poll(function).is_ready() {
                tls = None;
            }
            assert!(server_outer.poll(&mut driving).is_pending());
        }
        for (_, datagram) in common::take_sent() {
            client_routing.deliver(datagram, &client_link);
        }
        if let Poll::Ready(result) = server_outer.poll(&mut established) {
            assert!(result.is_ok(), "the server handshake closed");
            return Connected {
                server,
                driving,
                outer: server_outer,
                link: server_link,
            };
        }
        at += ms(1);
    }
    panic!("no established kept server by {deadline:?}");
}

thread_local! {
    static LOAN_AUTHORIZE_CALLS: Cell<usize> = const { Cell::new(0) };
}

struct CountingCap;

impl Capability for CountingCap {
    type Needs = List0;
    type Object<'a, I: Pos> = ();

    fn assemble<'a, I: Pos>(_: View<'_, Self::Needs, I>) -> Self::Object<'a, I> {}
}

impl AuthorizedCapability for CountingCap {
    fn proof(_: nitori_driver::driver::AuthorizeToken<Self>) -> List0 {
        LOAN_AUTHORIZE_CALLS.with(|c| c.set(c.get() + 1));
        List0
    }
}

#[test]
fn lend_connection_and_layer_distinguish_live_readonly_and_mut_ended_and_authorize() {
    let Connected {
        server,
        mut driving,
        outer,
        link,
    } = connected_kept_server();
    let handle = KeptHandle::new(Rc::clone(&server)).unwrap();
    let Poll::Ready(Ok(first_layer)) = poll_now(handle.established()) else {
        panic!("expected established layer");
    };

    // 1) Live lend_connection / lend_connection_with / lend_layer / lend_layer_with.
    let tag =
        handle.lend_connection::<Ref<test_kept::KeptCell>, test_kept::KeptRecord, _>(|loan| {
            match loan {
                ConnectionLoan::Live(kept) => kept.connection_tag(),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            }
        });
    assert_eq!(tag, 10);

    handle.lend_connection_with::<Mut<test_kept::KeptCell>, test_kept::KeptRecord, _>(
        test_kept::TestAuth,
        test_kept::TestAuth,
        |loan| match loan {
            ConnectionLoan::Live(kept) => kept.set_connection_tag(20),
            ConnectionLoan::Ended(_) => panic!("connection must be live"),
        },
    );

    assert_eq!(
        driving.lend_authorized::<kind::Connection<ServerChoices, KeptParts>, Mut<test_kept::KeptCell>, _>(
            &KeyAddress::here(),
            test_kept::TestAuth,
            |kept| kept.connection_tag(),
        ),
        Ok(Some(20)),
    );

    assert!(
        first_layer
            .reach()
            .lend_layer::<List0, test_kept::KeptRecord, _>(|loan| {
                matches!(loan, LayerLoan::Live(_))
            })
    );
    assert!(
        first_layer
            .reach()
            .lend_layer_with::<List0, test_kept::KeptRecord, _>(
                List0,
                test_kept::TestAuth,
                |loan| { matches!(loan, LayerLoan::Live(_)) }
            )
    );

    // 2) End first_layer while the connection stays live (rebuild), testing Ended while tree runs:
    //    lend_layer gives Option<&u32>, lend_layer_with gives Option<&mut u32>.
    {
        let root = KeyAddress::<
            kind::Connection<ServerChoices, KeptParts>,
            kind::Connection<ServerChoices, KeptParts>,
        >::here();
        assert_eq!(
            driving.test_lend::<_, nitori_driver::need::Requests<
                nitori_driver::request::NodeRequest<
                    kind::Connection<ServerChoices, KeptParts>,
                    kind::Connection<ServerChoices, KeptParts>,
                >,
            >, _>(&root, |requests| {
                requests.push(nitori_driver::request::NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::test_rebuild_established(),
                ));
            }),
            Ok(Some(())),
        );
    }

    let read_while_conn_live = first_layer
        .reach()
        .lend_layer::<List0, test_kept::KeptRecord, _>(|loan| match loan {
            LayerLoan::Ended(ended) => (ended.end, ended.left.copied()),
            LayerLoan::Live(_) => panic!("first layer should have ended"),
        });
    assert!(matches!(
        read_while_conn_live,
        (LayerEnd::ZeroRttRejected, Some(42))
    ));

    first_layer
        .reach()
        .lend_layer_with::<List0, test_kept::KeptRecord, _>(List0, test_kept::TestAuth, |loan| {
            match loan {
                LayerLoan::Ended(ended) => {
                    *ended.left.expect("layer record present") = 77;
                }
                LayerLoan::Live(_) => panic!("first layer should have ended"),
            }
        });

    let read_mutated_while_live = first_layer
        .reach()
        .lend_layer::<List0, test_kept::KeptRecord, _>(|loan| match loan {
            LayerLoan::Ended(ended) => ended.left.copied(),
            LayerLoan::Live(_) => panic!("first layer should have ended"),
        });
    assert_eq!(read_mutated_while_live, Some(77));

    // 3) End the connection; lend_connection / lend_layer read &K, while *_with mutate &mut K.
    common::end_link(&link);
    assert!(outer.poll(&mut driving).is_ready());

    let (ended_reason, ended_tag) = handle
        .lend_connection::<Ref<test_kept::KeptCell>, test_kept::KeptRecord, _>(|loan| match loan {
            ConnectionLoan::Ended(ended) => (ended.reason, ended.kept.connection_tag),
            ConnectionLoan::Live(_) => panic!("connection must have ended"),
        });
    assert!(matches!(ended_reason, CloseReason::Local(_)));
    assert_eq!(ended_tag, 20);

    handle.lend_connection_with::<Mut<test_kept::KeptCell>, test_kept::KeptRecord, _>(
        test_kept::TestAuth,
        test_kept::TestAuth,
        |loan| match loan {
            ConnectionLoan::Ended(ended) => ended.kept.connection_tag = 99,
            ConnectionLoan::Live(_) => panic!("connection must have ended"),
        },
    );

    let after_mut_tag = handle
        .lend_connection::<Ref<test_kept::KeptCell>, test_kept::KeptRecord, _>(|loan| match loan {
            ConnectionLoan::Ended(ended) => ended.kept.connection_tag,
            ConnectionLoan::Live(_) => panic!("connection must have ended"),
        });
    assert_eq!(after_mut_tag, 99);

    first_layer
        .reach()
        .lend_layer_with::<List0, test_kept::KeptRecord, _>(List0, test_kept::TestAuth, |loan| {
            match loan {
                LayerLoan::Ended(ended) => {
                    *ended.left.expect("layer record retained outside tree") = 88;
                }
                LayerLoan::Live(_) => panic!("layer must have ended"),
            }
        });
    let after_mut_layer = first_layer
        .reach()
        .lend_layer::<List0, test_kept::KeptRecord, _>(|loan| match loan {
            LayerLoan::Ended(ended) => ended.left.copied(),
            LayerLoan::Live(_) => panic!("layer must have ended"),
        });
    assert_eq!(after_mut_layer, Some(88));

    // 4) All four entry points run N::authorize even in the Ended branch.
    LOAN_AUTHORIZE_CALLS.with(|c| c.set(0));
    handle.lend_connection::<nitori_driver::need::Cap<CountingCap>, test_kept::KeptRecord, _>(
        |loan| assert!(matches!(loan, ConnectionLoan::Ended(_))),
    );
    handle.lend_connection_with::<nitori_driver::need::Cap<CountingCap>, test_kept::KeptRecord, _>(
        (),
        test_kept::TestAuth,
        |loan| assert!(matches!(loan, ConnectionLoan::Ended(_))),
    );
    first_layer
        .reach()
        .lend_layer::<nitori_driver::need::Cap<CountingCap>, test_kept::KeptRecord, _>(|loan| {
            assert!(matches!(loan, LayerLoan::Ended(_)));
        });
    first_layer
        .reach()
        .lend_layer_with::<nitori_driver::need::Cap<CountingCap>, test_kept::KeptRecord, _>(
            (),
            test_kept::TestAuth,
            |loan| assert!(matches!(loan, LayerLoan::Ended(_))),
        );
    assert_eq!(LOAN_AUTHORIZE_CALLS.with(Cell::get), 4);
}

/// Write through a handle while the unwinding operation releases the tree.
/// The retained record must already be available outside the state borrow.
fn check_retained_tag(
    original: u32,
    replacement: u32,
    tag: impl Fn(&KeptHandle, &EstablishedLayerHandle<SharedKeptServer>, Option<u32>) -> Option<u32>
    + Copy
    + 'static,
) {
    use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};

    struct InjectedPanic;

    let Connected {
        server, driving, ..
    } = connected_kept_server();
    let handle = KeptHandle::new(server).unwrap();
    let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
        panic!("expected established layer");
    };
    let observed = Rc::new(RefCell::new(None));
    common::on_link_wait_drop(Some(Rc::new({
        let observed = Rc::clone(&observed);
        let handle = handle.clone();
        let layer = layer.clone();
        move || {
            common::on_link_wait_drop(None);
            // A regression in reentry must not cause a double panic.
            observed.replace(Some(catch_unwind(AssertUnwindSafe(|| {
                tag(&handle, &layer, Some(replacement))
            }))));
        }
    })));
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        handle.lend_connection::<List0, (), ()>(|_| panic_any(InjectedPanic));
    }));
    common::on_link_wait_drop(None);
    assert!(unwound.unwrap_err().is::<InjectedPanic>());
    let before = observed
        .take()
        .expect("the tree released its link wait")
        .expect("the handle can reenter during cleanup");
    assert_eq!(before, Some(original));
    assert_eq!(tag(&handle, &layer, None), Some(replacement));
    drop(driving);
    assert_eq!(tag(&handle, &layer, None), Some(replacement));
}

#[test]
fn a_connection_record_written_as_the_tree_is_given_up_stays() {
    check_retained_tag(10, 99, |handle, _, write| {
        handle.lend_connection_with::<List0, test_kept::KeptRecord, _>(
            List0,
            test_kept::TestAuth,
            |loan| {
                let ConnectionLoan::Ended(ended) = loan else {
                    panic!("an operation panicked before");
                };
                let before = ended.kept.connection_tag;
                if let Some(write) = write {
                    ended.kept.connection_tag = write;
                }
                Some(before)
            },
        )
    });
}

/// As above, for what the part kept of the layer the connection had.
#[test]
fn a_layer_record_written_as_the_tree_is_given_up_stays() {
    check_retained_tag(42, 88, |_, layer, write| {
        layer
            .reach()
            .lend_layer_with::<List0, test_kept::KeptRecord, _>(
                List0,
                test_kept::TestAuth,
                |loan| {
                    let LayerLoan::Ended(ended) = loan else {
                        panic!("an operation panicked before");
                    };
                    let left = ended.left?;
                    let before = *left;
                    if let Some(write) = write {
                        *left = write;
                    }
                    Some(before)
                },
            )
    });
}

mod paths;
