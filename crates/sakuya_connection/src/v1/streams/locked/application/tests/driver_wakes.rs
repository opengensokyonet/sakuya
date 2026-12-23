//! The driver that waits for something to send is woken by what the set
//! publishes with every lock of the set free: its waker may run it at once,
//! and it then takes the locks of the streams it writes the frames of.

use nitori_hetero::position::In;
use sakuya_wire_v1::frame::{reset_stream::ResetStreamFrame, stop_sending::StopSendingFrame};

use super::{
    wakes::{Seen, probe_of},
    *,
};
use crate::{
    send_strategy::{
        DatagramLimits, DriverContent, LinkPathRoleKind, LinkPathSendPlanner as _, Observe as _,
        PacketOverheads, SendStrategy as _, SharedSendStrategy as _,
        ranked::{
            CellIntentTicket, RankedLinkPathSendPlanner, RankedSendIntake, RankedSendStrategy,
        },
    },
    v1::{send_planning::PlacedIntakeHandle, streams::held_ends::HeldEnds as _},
};

type StrategyTicket = CellIntentTicket<()>;
type StrategyIntake = PlacedIntakeHandle<
    RankedSendIntake<TestTypes>,
    StreamIntent<Urgency>,
    AnyActiveLinkPath,
    StrategyTicket,
>;
type StrategySet = LockedStreamSet<(), StrategyTicket, StrategyIntake, Rfc9000StreamResets>;

/// A client's set publishing through the ranked strategy, and the planner of
/// the one link path that sends for it.
struct Sending {
    set: StrategySet,
    core: RankedSendStrategy<TestTypes>,
    planner: RankedLinkPathSendPlanner<TestTypes>,
}

/// Room for whatever the tests publish.
const OPEN: usize = 12_000;
/// No room for anything: content that waits keeps the driver waiting, and
/// one withdrawn wakes it.
const BLOCKED: usize = 0;

impl Sending {
    /// The congestion window leaves `window` bytes; the peer grants two
    /// streams of each type, 100 bytes of each and `connection` of the
    /// connection, and may send 1000 on each stream and on the connection.
    fn new(window: usize, connection: u32) -> Self {
        let limits = |stream, connection, streams| FlowControlParameters {
            initial_max_data: InitialMaxData::new(v(connection)),
            initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(stream)),
            initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(stream)),
            initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(stream)),
            initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(streams)),
            initial_max_streams_uni: InitialMaxStreamsUni::new(count(streams)),
        };
        let mut core = RankedSendStrategy::<TestTypes>::new();
        let _ = core.send_keys_available(EncryptionLevel::OneRtt);
        let mut planner = core.add_link_path(1, LinkPathRoleKind::Active);
        let _ = planner.observe(DatagramLimits {
            link_ceiling: Some(1500),
            peer_max_udp_payload: 65527,
            pmtu_conclusion: 1200,
            anti_amplification_credit: None,
            congestion_window_left: window,
            path_challenge_window_left: window,
            nothing_in_flight: false,
            pacing_allowance: usize::MAX,
            pacing_release_pending: false,
            probe_permits: 0,
            probe_timeout_backoff: 0,
        });
        let _ = planner.observe(PacketOverheads {
            one_rtt: Some(30),
            ..PacketOverheads::default()
        });
        let set = <StrategySet as StreamSet<(), TestTypes, Rfc9000StreamResets>>::new(
            StreamSetFacts {
                role: Role::Client,
                granted_to_peer: limits(1000, 1000, 3),
                granted_by_peer: limits(100, connection, 2),
                peer_reset_support: (),
            },
            LockedStreamSetConfig::default(),
            NoEvents,
            PlacedIntakeHandle::new::<(In<0>, In<0>)>(core.intake()),
        );
        Self { set, core, planner }
    }

    fn open(&mut self) -> Result<StreamId, TryOpenStreamError<()>> {
        lent(&mut self.set).open_held(&mut publisher(), Directionality::Bidirectional, None)
    }

    /// Write `len` bytes on the stream `id`: whether some were taken.
    fn write(&mut self, id: StreamId, len: usize) -> bool {
        let written = lent(&mut self.set).poll_write(
            &mut publisher(),
            id,
            &mut Context::from_waker(Waker::noop()),
            &mut Bytes::from(vec![1; len]),
            &Urgency::default(),
            &AnyActiveLinkPath,
        );
        match written {
            Poll::Ready(Ok(_)) => true,
            Poll::Pending => false,
            Poll::Ready(Err(_)) => panic!("the stream is open"),
        }
    }

    /// 600 bytes of the peer arrive on the stream `id`.
    fn receive(&mut self, id: u32) {
        lent(&mut self.set)
            .on_stream_frame(
                &mut publisher(),
                EncryptionLevel::OneRtt,
                stream_frame(id, 0, 600),
            )
            .expect("taken");
    }

    /// Read what arrived on the stream `id`, which has a larger limit sent.
    fn read(&mut self, id: StreamId) {
        let read = lent(&mut self.set).poll_read_chunk(
            &mut publisher(),
            id,
            &mut Context::from_waker(Waker::noop()),
            NonZeroUsize::MAX,
        );
        assert!(matches!(read, Poll::Ready(Ok(Some(_)))), "it was received");
    }

    /// The driver finds nothing it can send now, and waits; what its waker
    /// sees.
    fn wait(&mut self) -> Arc<Seen> {
        let (seen, waker) = probe_of(&self.set.shared);
        let driver = DriverContent::new();
        let planned = self.planner.poll_plan(
            &mut self.core,
            &mut publisher(),
            &driver,
            &mut Context::from_waker(&waker),
        );
        assert!(planned.is_pending(), "nothing can be sent yet");
        seen
    }
}

#[test]
fn a_write_wakes_the_driver_outside_the_locks() {
    let mut sending = Sending::new(OPEN, 1000);
    let id = sending.open().expect("within the limit");
    let seen = sending.wait();
    assert!(sending.write(id, 10));
    seen.assert_woken_outside();
}

/// DATA_BLOCKED is published under the set's lock, by the write that found
/// no credit.
#[test]
fn a_write_without_credit_wakes_the_driver_outside_the_locks() {
    let mut sending = Sending::new(OPEN, 0);
    let id = sending.open().expect("within the limit");
    let seen = sending.wait();
    assert!(!sending.write(id, 10), "the connection has no credit");
    seen.assert_woken_outside();
}

#[test]
fn opening_at_the_limit_wakes_the_driver_outside_the_locks() {
    let mut sending = Sending::new(OPEN, 1000);
    for _ in 0..2 {
        sending.open().expect("within the limit");
    }
    let seen = sending.wait();
    assert!(matches!(sending.open(), Err(TryOpenStreamError::AtLimit)));
    seen.assert_woken_outside();
}

#[test]
fn a_read_wakes_the_driver_outside_the_locks() {
    let mut sending = Sending::new(OPEN, 1000);
    let id = sending.open().expect("within the limit");
    sending.receive(0);
    let seen = sending.wait();
    sending.read(id);
    seen.assert_woken_outside();
}

/// The reader and the writer given up have STOP_SENDING and RESET_STREAM
/// sent, as the operations of the same names do.
#[test]
fn ending_a_direction_wakes_the_driver_outside_the_locks() {
    let code = || ApplicationErrorCode::new(v(3));
    let ends: [fn(&mut StrategySet, StreamId, ApplicationErrorCode); 4] = [
        |set, id, code| {
            lent(set)
                .reset(&mut publisher(), id, code)
                .expect("still open");
        },
        |set, id, code| {
            lent(set)
                .stop(&mut publisher(), id, code)
                .expect("still open");
        },
        |set, id, _| lent(set).reclaim_writer(&mut publisher(), id),
        |set, id, _| lent(set).reclaim_reader(&mut publisher(), id),
    ];
    for end in ends {
        let mut sending = Sending::new(OPEN, 1000);
        let id = sending.open().expect("within the limit");
        let seen = sending.wait();
        end(&mut sending.set, id, code());
        seen.assert_woken_outside();
    }
}

#[test]
fn a_frame_of_the_peer_wakes_the_driver_outside_the_locks() {
    let mut sending = Sending::new(OPEN, 1000);
    sending.open().expect("within the limit");
    let seen = sending.wait();
    let frame = StopSendingFrame::new(
        VarIntField::shortest(id(0)),
        VarIntField::shortest(ApplicationErrorCode::new(v(2))),
    );
    lent(&mut sending.set)
        .on_stop_sending(&mut publisher(), frame)
        .expect("taken");
    seen.assert_woken_outside();
}

/// A frame that makes something due no longer due withdraws it: STREAMS_BLOCKED
/// under the set's lock, MAX_STREAM_DATA under the receiving part's.
#[test]
fn what_a_frame_of_the_peer_withdraws_wakes_the_driver_outside_the_locks() {
    let mut sending = Sending::new(BLOCKED, 1000);
    for _ in 0..2 {
        sending.open().expect("within the limit");
    }
    assert!(sending.open().is_err());
    let seen = sending.wait();
    lent(&mut sending.set)
        .on_max_streams(
            &mut publisher(),
            max_streams(Directionality::Bidirectional, 3),
        )
        .expect("taken");
    seen.assert_woken_outside();

    let mut sending = Sending::new(BLOCKED, 1000);
    let stream = sending.open().expect("within the limit");
    sending.receive(0);
    sending.read(stream);
    let seen = sending.wait();
    let frame = ResetStreamFrame::new(
        VarIntField::shortest(id(0)),
        VarIntField::shortest(ApplicationErrorCode::new(v(2))),
        VarIntField::shortest(v(600)),
    );
    lent(&mut sending.set)
        .on_reset_stream(&mut publisher(), frame)
        .expect("taken");
    seen.assert_woken_outside();
}

/// An intent no link path can carry is withdrawn and published again: MAX_DATA
/// under the receive flow controller's lock, MAX_STREAM_DATA under the
/// receiving part's.
#[test]
fn an_intent_nobody_can_carry_wakes_the_driver_outside_the_locks() {
    for key in [
        StreamIntentKey::MaxData,
        StreamIntentKey::MaxStreamData(id(0)),
    ] {
        let mut sending = Sending::new(BLOCKED, 1000);
        let id = sending.open().expect("within the limit");
        sending.receive(0);
        sending.read(id);
        let seen = sending.wait();
        lent(&mut sending.set).on_intent_unfulfilled(
            &mut publisher(),
            key,
            sakuya_stream_v1::send_options::destination::Unfulfilled::Ended,
        );
        seen.assert_woken_outside();
    }
}

#[test]
fn what_the_end_of_the_layer_withdraws_wakes_the_driver_outside_the_locks() {
    // the first withdrawal wakes: of the data, under a sending part's lock, or
    // of MAX_DATA, under the receive flow controller's
    for reads in [false, true] {
        let mut sending = Sending::new(BLOCKED, 1000);
        let id = sending.open().expect("within the limit");
        if reads {
            sending.receive(0);
            sending.read(id);
        } else {
            assert!(sending.write(id, 10));
        }
        let seen = sending.wait();
        lent(&mut sending.set).layer_ended(&mut publisher(), idle_end());
        seen.assert_woken_outside();
    }
}
