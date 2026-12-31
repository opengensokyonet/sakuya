use core::{cell::Cell, num::NonZeroUsize, task::Waker};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Wake,
};

use sakuya_connection::{
    send_strategy::{SendIntentHandle as _, SendIntentIntake as _, ranked::RankedSendIntake},
    v1::{
        send::SendTypes,
        send_planning::SendStrategyCore,
        sending::{DatagramBatchOf, send_path::SendPathPhases as _},
    },
};

use super::*;

server_choices!(RankedChoices, RankedSendStrategy<I>);

#[allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "the composition generates constructors and concrete loan types"
)]
mod ranked_driver {
    use super::{RankedChoices, TestClock, TestLinkId};
    use nitori_driver::nitori_hetero::list::Append as _;
    use sakuya_connection::{
        clock::ConnectionChoices,
        connection_driver::ConnectionComposition,
        start::{ConnectionArgsOf, PartStarts},
        v1::{self, driver_declarations::*},
    };

    pub type Protocol = sakuya_wire::parts::List![v1::Part];
    pub type Choices = RankedChoices;
    pub struct Q;

    impl ConnectionComposition for Q {
        type Choices = Choices;
        type Protocol = Protocol;
        type Driver = Self;

        fn connection(
            clock: <Choices as ConnectionChoices>::Clock,
            connection: ConnectionArgsOf<Choices, Protocol>,
            path: sakuya_connection::share::PathKey<Protocol>,
            link: <Choices as ConnectionChoices>::Link,
        ) -> v1::handshake::Started<Self> {
            let (starts, args) =
                <Protocol as PartStarts<Choices, Protocol>>::split_inputs(connection);
            sakuya_connection::connection_driver::Connection::<Self>::start(
                clock,
                starts,
                args.append(()),
                path,
                link,
            )
        }
    }

    sakuya_connection::__v1_native_calls! {
        for [Q, Choices, Protocol, TestClock, TestLinkId];
        side server [NewTokenSource<super::common::TestNewTokenIssuer>];
        extensions before [];
        after [];
        retained [NoAdditionalFeedback];
        contributions [];
        extra_parts [];
        scoped {
            run_link_path_send [RunLinkPathSend] on [kind::LinkPath<Choices, Protocol>]
                needs [Cap<SendPathCapability>];
        }
    }
}

type RankedParts = ranked_driver::Protocol;
type RankedRoot = Connection<RankedChoices, RankedParts>;
type RankedPath = LogicalPath<RankedChoices, RankedParts>;
type RankedLinkNode = LinkPath<RankedChoices, RankedParts>;

struct TrackedWake(AtomicUsize);

impl Wake for TrackedWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct RankedServer {
    driver: sakuya_connection::connection_driver::ExclusiveDriver<ranked_driver::Q>,
    _handshake: sakuya_connection::v1::handshake::Handshake<ranked_driver::Q>,
    routing: Routing,
    link: TestLinkId,
    outer: Outer,
}

impl RankedServer {
    fn new() -> Self {
        common::reset_links();
        common::reset_migration();
        events::reset();
        advance_to(ms(0));
        let link = link();
        common::set_link_ceiling(&link, MIN_DATAGRAM_SIZE);
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let mut inputs = args::<RankedChoices, RankedParts>(
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::Validated,
            server_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        );
        inputs.common.anti_amplification = AntiAmplificationFactor::new(2).unwrap();
        let (starts, driver_args) =
            <RankedParts as PartStarts<RankedChoices, RankedParts>>::split_inputs(list![inputs]);
        let driver_args = driver_args.append(());
        let sakuya_connection::v1::handshake::Started {
            connection,
            handshake,
        } = sakuya_connection::connection_driver::Connection::<ranked_driver::Q>::start(
            TestClock,
            starts,
            driver_args,
            SoleLogicalPath,
            TestLink(link.clone()),
        );
        let mut driver =
            sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
        let open = kind::Open::<RankedChoices, RankedParts>::at();
        driver
            .operate(&open, |mut view| {
                ViewField::<HandshakeCancellation>::field_mut(&mut view).cancel()
            })
            .unwrap()
            .unwrap();
        Self {
            driver,
            _handshake: handshake,
            routing,
            link,
            outer: Outer::new(),
        }
    }

    fn setup_waiting_intake(
        &mut self,
    ) -> (
        RankedSendIntake<SendTypes<RankedChoices, RankedParts>>,
        Arc<TrackedWake>,
    ) {
        advance_to(ms(5));
        self.routing.deliver(initial(0, PING), &self.link);
        assert!(self.outer.poll(&mut self.driver).is_pending());
        assert_eq!(common::take_sent().len(), 1);

        let before_draining = KeyAddress::<RankedRoot, RankedRoot>::child::<
            kind::BeforeDraining<RankedChoices, RankedParts>,
            _,
        >(());
        let intake = self
            .driver
            .operate(&before_draining, |mut view| {
                ViewField::<
                    SendStrategyCore<RankedSendStrategy<SendTypes<RankedChoices, RankedParts>>>,
                >::field_mut(&mut view)
                .strategy_mut()
                .intake()
            })
            .unwrap()
            .unwrap();

        let tracked = Arc::new(TrackedWake(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&tracked));
        let mut cx = Context::from_waker(&waker);
        let mut batch = DatagramBatchOf::<
            RankedChoices,
            RankedParts,
            sakuya_connection::v1::recovery::SentStateOf<RankedChoices, RankedParts>,
        >::new(NonZeroUsize::new(4).unwrap());
        let link_address = RankedPath::below(
            SoleLogicalPath,
            KeyAddress::child::<RankedLinkNode, _>(self.link.clone()),
        );
        let poll = self
            .driver
            .operate_named(|mut ops| {
                ops.run_link_path_send(&link_address, |mut sender| {
                    sender
                        .fill_batch(&mut batch, &Cell::new(false), &mut cx)
                        .unwrap()
                })
            })
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(poll.is_pending());
        drop(waker);
        assert!(Arc::strong_count(&tracked) >= 2);
        (intake, tracked)
    }
}

#[test]
fn ranked_strategy_clears_shared_waits_when_connection_ends_above() {
    let mut server = RankedServer::new();
    let (intake, tracked) = server.setup_waiting_intake();

    advance_to(ms(30_005));
    assert!(server.outer.poll(&mut server.driver).is_ready());
    assert_eq!(Arc::strong_count(&tracked), 1);

    let _ticket = intake
        .handle::<AckIntent, (BasePartIndex, In<0>)>()
        .publish_to(
            AckIntent::new(PacketNumberSpaceKind::Initial, 5),
            AnyActiveLinkPath,
        );
    assert_eq!(tracked.0.load(Ordering::SeqCst), 0);
}

#[test]
fn ranked_strategy_clears_shared_waits_when_driver_is_dropped() {
    let mut server = RankedServer::new();
    let (intake, tracked) = server.setup_waiting_intake();

    drop(server.driver);
    assert_eq!(Arc::strong_count(&tracked), 1);

    let _ticket = intake
        .handle::<AckIntent, (BasePartIndex, In<0>)>()
        .publish_to(
            AckIntent::new(PacketNumberSpaceKind::Initial, 5),
            AnyActiveLinkPath,
        );
    assert_eq!(tracked.0.load(Ordering::SeqCst), 0);
}
