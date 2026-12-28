//! The two stream sets give the application and the peer the same: one
//! random sequence of operations runs on each, and every step is compared.
//! Both get acknowledged stream data joined, as from the driver. The same
//! sequences also run on each set with every acknowledged frame on its own,
//! which gives the same as joined.
//!
//! A sequence comes from a seed ([`Random`]) and from what the steps before
//! gave, so both sets meet the same operations until one answers
//! differently. The steps are the application's, through the handles the set
//! gives, and the driver's, with the frames of a peer that keeps to its
//! limits but for a rare one ([`peer`]); the layer ends before any of them.
//! What is compared of a step ([`steps::Step`]) is its result with the kind
//! of its error, the wakers it woke, the frames written, and the intents
//! published.
//!
//! The sets may differ in two things:
//!
//! - Once the layer ended,
//!   [`all_acknowledged`](crate::v1::application_handles::stream::CloseStream::all_acknowledged)
//!   may tell of a stream that was acknowledged or reset before, or of the
//!   layer's end.
//! - The locked set puts off what a small read makes due until the next read
//!   that is not small. A read into no room comes after each read here: it is
//!   never small, and so has both sets ask for the same.

mod blocked;
mod events_panics;
mod fin_after_reset;
mod final_size;
mod handle_waits;
mod peer;
mod publisher_panics;
mod steps;
mod termination_policies;

use steps::{Acknowledged, Step};

use alloc::rc::Rc;
use core::{
    cell::{Cell, RefCell},
    fmt::Debug,
};

use kasen_handshake::role;
use nitori_call::Receiver;
use nitori_hetero::position::In;
use nitori_io::Read;
use nitori_sync::{IntoShared, LocalShare};
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    send_options::{destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_test_support::network::SplitMix64;

use super::{
    SendBufferLimit, StreamSet, StreamSetFacts,
    frame_release_tests::{Intake, Ticket, published_through},
    locked::{
        LockedStreamSet, LockedStreamSetConfig,
        tests::{TestPublisher, TestTypes, lock_watch},
    },
    owned::{OwnedStreamSet, OwnedStreamSetConfig},
    send::StreamIntentKey,
    test_resets::ExtensionTestResets,
};
use crate::{
    send_strategy::ranked::KeyIntentTicket,
    v1::{
        application_handles::{
            layer_call::LayerLender,
            stream::{
                AbortReading, AccountedEnd, CloseStream, IsReadingEnded, LocalFinalSize,
                RemoteFinalSize, ResetReceived, ResetStream, StopStream, StreamIdAccess,
                StreamSendOptions,
            },
            stream_layer::ApplicationStreams,
        },
        events::SharedEvents,
    },
};

/// The random numbers of a sequence.
struct Random(SplitMix64);

impl Random {
    /// A number below `bound`, which is not zero.
    fn below(&mut self, bound: u32) -> u32 {
        u32::try_from(self.0.below(bound.into())).expect("below a u32")
    }

    fn one_in(&mut self, times: u32) -> bool {
        self.below(times) == 0
    }

    /// The place of one of `len` things, of which there is one at least.
    fn pick(&mut self, len: usize) -> usize {
        self.below(u32::try_from(len).expect("a few")) as usize
    }
}

/// The entry to the layer of the set `S`, as a connection on one thread has
/// it.
struct Lender<S>(Rc<RefCell<Lent<S>>>);

struct Lent<S> {
    set: S,
    publish: TestPublisher,
    end: Option<LayerEnd<()>>,
}

impl<S> Clone for Lender<S> {
    fn clone(&self) -> Self {
        Self(Rc::clone(&self.0))
    }
}

impl<S> LayerLender for Lender<S> {
    type Set = S;
    type Publisher = TestPublisher;
    type CloseCause = ();

    fn with<R>(
        &self,
        op: impl FnOnce(&mut S, &mut TestPublisher) -> R,
    ) -> Result<R, LayerEndedError<()>> {
        let lent = &mut *self.0.borrow_mut();
        match &lent.end {
            Some(end) => Err(LayerEndedError::new(end.clone())),
            None => Ok(op(&mut lent.set, &mut lent.publish)),
        }
    }
}

/// The stream intents are the first of the first part of the intents.
type Place = (In<0>, In<0>);

/// A set that is compared, with handles that can be cloned on one thread. Its
/// streams are reset as RFC 9000 has it, but for what a test asks of their
/// termination policy.
trait ComparedSet:
    super::credit::StreamLimits
    + StreamSet<(), TestTypes, ExtensionTestResets, SendParameters = Urgency>
    + ApplicationStreams<
        Lender<Self>,
        Place,
        role::Client,
        SendStream: LocalFinalSize<CloseCause = ()>
                        + StreamSendOptions<Parameters = Urgency, Destination = AnyActiveLinkPath>
                        + Receiver<
            Family = <Self as ApplicationStreams<Lender<Self>, Place, role::Client>>::SendStream,
        > + Unpin
                        + nitori_io::Write<TestOptions, Report = ()>
                        + for<'v> nitori_call::ReceiverFamily<ReceiverView<'v>: Unpin>
                        + IntoShared<LocalShare, Shared: ComparedWriter>,
        ReceiveStream: RemoteFinalSize<CloseCause = ()>
                           + AccountedEnd
                           + IntoShared<LocalShare, Shared: ComparedReader>,
    > + 'static
{
    fn made(facts: StreamSetFacts<bool>, limit: SendBufferLimit, intake: &Intake) -> Self;

    /// The keys of the intents published since the last call.
    fn published(publish: &mut TestPublisher, intake: &Intake) -> Vec<StreamIntentKey>;

    /// Whether no lock of a stream or of `set` is held, as far as `set`
    /// has any.
    fn lock_watch(set: &Self) -> LockWatch;
}

type LockWatch = Box<dyn Fn() -> bool + Send + Sync>;

/// What the steps do with a writer.
trait ComparedWriter:
    StreamSendOptions<Parameters = Urgency, Destination = AnyActiveLinkPath>
    + CloseStream<CloseCause = ()>
    + Receiver<Family = Self>
    + Unpin
    + nitori_io::WriteLent<TestOptions, Report = (), Error: Debug>
    + for<'v> nitori_call::ReceiverFamily<ReceiverView<'v>: Unpin>
    + ResetStream
    + LocalFinalSize
    + StreamIdAccess
    + Clone
    + 'static
{
}

impl<W> ComparedWriter for W where
    W: StreamSendOptions<Parameters = Urgency, Destination = AnyActiveLinkPath>
        + CloseStream<CloseCause = ()>
        + Receiver<Family = W>
        + Unpin
        + nitori_io::WriteLent<TestOptions, Report = (), Error: Debug>
        + for<'v> nitori_call::ReceiverFamily<ReceiverView<'v>: Unpin>
        + ResetStream
        + LocalFinalSize
        + StreamIdAccess
        + Clone
        + 'static
{
}

/// What the steps do with a reader.
trait ComparedReader:
    Read<Error: Debug>
    + nitori_io::Skip<Count = usize>
    + Receiver<Family = Self>
    + StopStream<CloseCause = ()>
    + AbortReading
    + IsReadingEnded
    + ResetReceived<Error = super::set_state::ReadErrorOf<(), ExtensionTestResets>>
    + RemoteFinalSize<CloseCause = ()>
    + AccountedEnd
    + StreamIdAccess
    + Clone
    + Unpin
    + 'static
{
}

impl<R> ComparedReader for R where
    R: Read<Error: Debug>
        + nitori_io::Skip<Count = usize>
        + Receiver<Family = R>
        + StopStream<CloseCause = ()>
        + AbortReading
        + IsReadingEnded
        + ResetReceived<Error = super::set_state::ReadErrorOf<(), ExtensionTestResets>>
        + RemoteFinalSize<CloseCause = ()>
        + AccountedEnd
        + StreamIdAccess
        + Clone
        + Unpin
        + 'static
{
}

impl<E> ComparedSet for OwnedStreamSet<(), KeyIntentTicket, ExtensionTestResets, Urgency, E>
where
    E: SharedEvents + Clone + Default + Send + Sync + 'static,
{
    fn made(facts: StreamSetFacts<bool>, limit: SendBufferLimit, _: &Intake) -> Self {
        let config = OwnedStreamSetConfig {
            send_buffer_limit: limit,
            ..OwnedStreamSetConfig::default()
        };
        <Self as StreamSet<(), TestTypes, ExtensionTestResets>>::new(
            facts,
            config,
            E::default(),
            (),
        )
    }

    fn published(publish: &mut TestPublisher, _: &Intake) -> Vec<StreamIntentKey> {
        published_through(publish)
    }

    /// The set has no locks.
    fn lock_watch(_: &Self) -> LockWatch {
        Box::new(|| true)
    }
}

impl<E> ComparedSet for LockedStreamSet<(), Ticket, Intake, ExtensionTestResets, Urgency, E>
where
    E: SharedEvents + Clone + Default + Send + Sync + 'static,
{
    fn made(facts: StreamSetFacts<bool>, limit: SendBufferLimit, intake: &Intake) -> Self {
        let config = LockedStreamSetConfig {
            send_buffer_limit: limit,
            ..LockedStreamSetConfig::default()
        };
        <Self as StreamSet<(), TestTypes, ExtensionTestResets>>::new(
            facts,
            config,
            E::default(),
            intake.clone(),
        )
    }

    fn published(_: &mut TestPublisher, intake: &Intake) -> Vec<StreamIntentKey> {
        intake.published()
    }

    fn lock_watch(set: &Self) -> LockWatch {
        Box::new(lock_watch(set))
    }
}

type Owned = OwnedStreamSet<(), KeyIntentTicket, ExtensionTestResets>;
type Locked = LockedStreamSet<(), Ticket, Intake, ExtensionTestResets>;

#[test]
fn the_same_steps_give_the_same_on_both_sets() {
    assert_same(["owned", "locked"], |seed| {
        [
            steps::run::<Owned>(seed, STEPS, Acknowledged::Joined).0,
            steps::run::<Locked>(seed, STEPS, Acknowledged::Joined).0,
        ]
    });
}

/// An ACK whose stream data goes back joined gives the application and the
/// peer what it gives with each frame on its own.
#[test]
fn joined_acknowledgments_give_the_same_as_each_frame_on_its_own() {
    fn compare<S: ComparedSet>() {
        let joined_frames = Cell::new(0);
        assert_same(["apart", "joined"], |seed| {
            let (apart, _) = steps::run::<S>(seed, STEPS, Acknowledged::Apart);
            let (joined, frames) = steps::run::<S>(seed, STEPS, Acknowledged::Joined);
            joined_frames.set(joined_frames.get() + frames);
            [apart, joined]
        });
        let frames = joined_frames.get();
        assert!(frames > 200, "only {frames} frames were joined");
    }
    compare::<Owned>();
    compare::<Locked>();
}

/// Every seed gives the same steps in both of the runs `names` name.
fn assert_same(names: [&str; 2], run: impl Fn(u64) -> [Vec<Step>; 2]) {
    let mut different = Vec::new();
    for seed in 0..SEEDS {
        let [one, other] = run(seed);
        // one that ends sooner differs in the step before
        if let Some(at) = one.iter().zip(&other).position(|(one, other)| one != other) {
            different.push((at, seed, one, other));
        }
    }
    let Some((at, seed, one, other)) = different.iter().min_by_key(|(at, ..)| *at) else {
        return;
    };
    let [first, second] = names;
    let before: String = one[..*at]
        .iter()
        .enumerate()
        .map(|(index, step)| format!("  {index}: {step:?}\n"))
        .collect();
    let others: String = different
        .iter()
        .map(|(at, seed, one, other)| {
            format!(
                "  seed {seed}: {first} {:?}, {second} {:?}\n",
                one[*at], other[*at]
            )
        })
        .collect();
    panic!(
        "{} of {SEEDS} seeds differ; the soonest, seed {seed}, after\n{before}at step {at}\n  \
         {first}: {:?}\n  {second}: {:?}\nthe first difference of each:\n{others}",
        different.len(),
        one[*at],
        other[*at],
    );
}

/// How many sequences run, and the steps the layer ends in one of.
const SEEDS: u64 = 1000;
const STEPS: usize = 200;

type TestOptions = sakuya_stream_v1::send_options::SendOptions<Urgency, AnyActiveLinkPath>;
fn visit<'v, W: Receiver<Family = W> + Unpin + nitori_call::ReceiverFamily>(
    w: &'v mut W,
    options: &TestOptions,
) -> (W::ReceiverView<'v>, TestOptions) {
    (core::pin::Pin::new(w).view(), *options)
}
fn write_segment<'v, W>(
    view: &mut (W::ReceiverView<'v>, TestOptions),
    cx: &mut core::task::Context<'_>,
    input: &mut (impl bytes::Buf + ?Sized),
) -> core::task::Poll<Result<sakuya_stream_v1::send::write::WriteReport, W::Error>>
where
    W: nitori_io::Write<TestOptions, Report = ()> + 'v,
    W::ReceiverView<'v>: Unpin,
{
    W::poll_write(core::pin::Pin::new(&mut view.0), cx, input, &view.1).map_ok(|seg| {
        sakuya_stream_v1::send::write::WriteReport::new(
            sakuya_var_int::VarInt::try_from(seg.map_or(0, |s| s.count.get())).unwrap(),
        )
    })
}
fn lend_segment<'v, W: ComparedWriter, T, A>(
    view: &mut (W::ReceiverView<'v>, TestOptions),
    cx: &mut core::task::Context<'_>,
    wanted: core::num::NonZeroUsize,
    fill: impl for<'l> FnOnce(&mut nitori_io::LentBuffer<W::Buffer<'l>>) -> Result<T, A>,
) -> core::task::Poll<Result<nitori_io::LentOutcome<(), T, A>, W::Error>> {
    W::poll_write_lent(core::pin::Pin::new(&mut view.0), cx, wanted, |buf| {
        fill(buf).map(|value| nitori_io::Filled {
            value,
            options: view.1,
        })
    })
    .map_ok(|o| o.expect("the stream lent storage"))
}
