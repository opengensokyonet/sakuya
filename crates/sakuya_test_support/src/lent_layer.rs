//! An entry to an established layer over whatever a test holds the layer in
//! ([`LentLayer`]).

use core::{fmt, marker::PhantomData};
use std::{cell::RefCell, rc::Rc};

use sakuya_connection::v1::application_handles::{
    established_layer::TryOpenStreamError,
    layer_call::{LayerCall, LayerLender},
    stream::StreamWriter,
    stream_layer::ApplicationStreams,
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd, LayerEndedError};

/// What borrows the set and the publisher once and hands them to its
/// argument, or does not call it when the layer is not there.
type Borrow<'a, S, P> = dyn Fn(&mut dyn FnMut(&mut S, &mut P)) + 'a;

/// An entry to a layer that lends the stream set `S` and the publisher `P`
/// a test reaches in its own way (`LentLayer`), so that the test opens and
/// accepts streams as the handle of the layer does. `Lc` is this endpoint's
/// reason for closing. A clone is an entry to the same layer.
///
/// The handles it gives may borrow the layer again when they are dropped, as
/// those of a connection do.
pub struct LentLayer<'a, S, P, Lc> {
    borrow: Rc<Borrow<'a, S, P>>,
    close_cause: PhantomData<fn() -> Lc>,
}

impl<'a, S: 'a, P: 'a, Lc> LentLayer<'a, S, P, Lc> {
    /// The entry that borrows with `borrow`: it calls its argument once with
    /// the set and the publisher, and not at all once the layer is gone.
    pub fn new(borrow: impl Fn(&mut dyn FnMut(&mut S, &mut P)) + 'a) -> Self {
        Self {
            borrow: Rc::new(borrow),
            close_cause: PhantomData,
        }
    }

    /// The entry to the layer whose set and publisher are lent for `'a`.
    ///
    /// It does not look at whether the layer ended: streams are opened and
    /// accepted through it only before the set is told that.
    pub fn over(set: &'a mut S, publisher: &'a mut P) -> Self {
        let lent = RefCell::new((set, publisher));
        Self::new(move |op| {
            let (set, publisher) = &mut *lent.borrow_mut();
            op(set, publisher);
        })
    }

    /// Open a bidirectional stream at once, on the side of the role `Ro`,
    /// with the stream intents at `Ij`.
    ///
    /// # Errors
    ///
    /// As [`ApplicationStreams::try_open_bi`], or how the layer ended.
    #[allow(clippy::type_complexity)] // a writer and a reader
    pub fn try_open_bi<Ij, Ro>(
        &self,
    ) -> Result<(StreamWriter<S::SendStream>, S::ReceiveStream), TryOpenStreamError<Lc>>
    where
        S: ApplicationStreams<Self, Ij, Ro>,
    {
        self.with(|set, publisher| S::try_open_bi(set, publisher, self))?
    }

    /// Accept the peer's next bidirectional stream, as
    /// [`try_open_bi`](Self::try_open_bi) opens one.
    pub fn accept_bi<Ij, Ro>(&self) -> LayerCall<Self, S::AcceptBi>
    where
        S: ApplicationStreams<Self, Ij, Ro>,
    {
        LayerCall::new(self.clone(), S::accept_bi())
    }
}

impl<S, P, Lc> Clone for LentLayer<'_, S, P, Lc> {
    fn clone(&self) -> Self {
        Self {
            borrow: Rc::clone(&self.borrow),
            close_cause: PhantomData,
        }
    }
}

impl<S, P, Lc> LayerLender for LentLayer<'_, S, P, Lc> {
    type Set = S;
    type Publisher = P;
    type CloseCause = Lc;

    fn with<R>(&self, op: impl FnOnce(&mut S, &mut P) -> R) -> Result<R, LayerEndedError<Lc>> {
        let mut op = Some(op);
        let mut output = None;
        (self.borrow)(&mut |set, publisher| {
            let op = op.take().expect("the layer is borrowed once");
            output = Some(op(set, publisher));
        });
        output.ok_or_else(|| {
            LayerEndedError::new(LayerEnd::ConnectionClosed(CloseReason::Aborted(
                AbortCause::DriverDropped,
            )))
        })
    }
}

impl<S, P, Lc> fmt::Debug for LentLayer<'_, S, P, Lc> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LentLayer").finish_non_exhaustive()
    }
}
