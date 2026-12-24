//! The two stream sets give the application and the peer the same: one
//! random sequence of operations runs on each, and every step is compared.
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
//! The sets may differ in one thing: once the layer ended,
//! [`all_acknowledged`](crate::v1::application_handles::stream::StreamWrite::all_acknowledged)
//! may tell of a stream that was acknowledged or reset before, or of the
//! layer's end.

mod peer;
mod steps;

use alloc::rc::Rc;
use core::{cell::RefCell, fmt::Debug};

use kasen_handshake::role;
use nitori_call::Receiver;
use nitori_hetero::position::In;
use nitori_io::Read;
use nitori_sync::{IntoShared, LocalShare};
use sakuya_stream_sets::resets::Rfc9000StreamResets;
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
        tests::{TestPublisher, TestTypes},
    },
    owned::{OwnedStreamSet, OwnedStreamSetConfig},
    send::StreamIntentKey,
};
use crate::{
    send_strategy::ranked::KeyIntentTicket,
    v1::{
        application_handles::{
            layer_call::LayerLender,
            stream::{
                AbortReading, AwaitReset, IsReadingEnded, ResetStream, StopStream, StreamIdAccess,
                StreamWrite, lending::StreamWriteLent,
            },
            stream_layer::ApplicationStreams,
        },
        events::NoEvents,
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

/// A set that is compared, with handles that can be cloned on one thread.
trait ComparedSet:
    StreamSet<(), TestTypes, Rfc9000StreamResets, SendParameters = Urgency>
    + ApplicationStreams<
        Lender<Self>,
        Place,
        role::Client,
        SendStream: IntoShared<LocalShare, Shared: ComparedWriter>,
        ReceiveStream: IntoShared<LocalShare, Shared: ComparedReader>,
    > + 'static
{
    fn made(facts: StreamSetFacts, limit: SendBufferLimit, intake: &Intake) -> Self;

    /// The keys of the intents published since the last call.
    fn published(publish: &mut TestPublisher, intake: &Intake) -> Vec<StreamIntentKey>;
}

/// What the steps do with a writer.
trait ComparedWriter:
    StreamWrite<
        CloseCause = (),
        Parameters = Urgency,
        Destination = AnyActiveLinkPath,
        WriteLimitReason: Debug,
    > + StreamWriteLent
    + ResetStream
    + StreamIdAccess
    + Clone
    + 'static
{
}

impl<W> ComparedWriter for W where
    W: StreamWrite<
            CloseCause = (),
            Parameters = Urgency,
            Destination = AnyActiveLinkPath,
            WriteLimitReason: Debug,
        > + StreamWriteLent
        + ResetStream
        + StreamIdAccess
        + Clone
        + 'static
{
}

/// What the steps do with a reader.
trait ComparedReader:
    Read<Error: Debug>
    + Receiver<Family = Self>
    + StopStream<CloseCause = ()>
    + AbortReading
    + IsReadingEnded
    + AwaitReset<Error: Debug>
    + StreamIdAccess
    + Clone
    + Unpin
    + 'static
{
}

impl<R> ComparedReader for R where
    R: Read<Error: Debug>
        + Receiver<Family = R>
        + StopStream<CloseCause = ()>
        + AbortReading
        + IsReadingEnded
        + AwaitReset<Error: Debug>
        + StreamIdAccess
        + Clone
        + Unpin
        + 'static
{
}

impl ComparedSet for OwnedStreamSet<(), KeyIntentTicket, Rfc9000StreamResets> {
    fn made(facts: StreamSetFacts, limit: SendBufferLimit, _: &Intake) -> Self {
        let config = OwnedStreamSetConfig {
            send_buffer_limit: limit,
            ..OwnedStreamSetConfig::default()
        };
        <Self as StreamSet<(), TestTypes, Rfc9000StreamResets>>::new(facts, config, NoEvents, ())
    }

    fn published(publish: &mut TestPublisher, _: &Intake) -> Vec<StreamIntentKey> {
        published_through(publish)
    }
}

impl ComparedSet for LockedStreamSet<(), Ticket, Intake, Rfc9000StreamResets> {
    fn made(facts: StreamSetFacts, limit: SendBufferLimit, intake: &Intake) -> Self {
        let config = LockedStreamSetConfig {
            send_buffer_limit: limit,
            ..LockedStreamSetConfig::default()
        };
        <Self as StreamSet<(), TestTypes, Rfc9000StreamResets>>::new(
            facts,
            config,
            NoEvents,
            intake.clone(),
        )
    }

    fn published(_: &mut TestPublisher, intake: &Intake) -> Vec<StreamIntentKey> {
        intake.published()
    }
}

#[test]
fn the_same_steps_give_the_same_on_both_sets() {
    let mut different = Vec::new();
    for seed in 0..SEEDS {
        let owned =
            steps::run::<OwnedStreamSet<(), KeyIntentTicket, Rfc9000StreamResets>>(seed, STEPS);
        let locked =
            steps::run::<LockedStreamSet<(), Ticket, Intake, Rfc9000StreamResets>>(seed, STEPS);
        // one that ends sooner differs in the step before
        if let Some(at) = owned
            .iter()
            .zip(&locked)
            .position(|(owned, locked)| owned != locked)
        {
            different.push((at, seed, owned, locked));
        }
    }
    let Some((at, seed, owned, locked)) = different.iter().min_by_key(|(at, ..)| *at) else {
        return;
    };
    let before: String = owned[..*at]
        .iter()
        .enumerate()
        .map(|(index, step)| format!("  {index}: {step:?}\n"))
        .collect();
    let others: String = different
        .iter()
        .map(|(at, seed, owned, locked)| {
            format!(
                "  seed {seed}: owned {:?}, locked {:?}\n",
                owned[*at], locked[*at]
            )
        })
        .collect();
    panic!(
        "{} of {SEEDS} seeds differ; the soonest, seed {seed}, after\n{before}at step {at}\n  \
         owned:  {:?}\n  locked: {:?}\nthe first difference of each:\n{others}",
        different.len(),
        owned[*at],
        locked[*at],
    );
}

/// How many sequences run, and the steps the layer ends in one of: two
/// seconds in a debug build.
const SEEDS: u64 = 1000;
const STEPS: usize = 200;
