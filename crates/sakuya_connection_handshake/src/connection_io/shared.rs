//! The connection for a handshake function on a shared connection.

use core::marker::PhantomData;

use nitori_call::{
    AccessPlan, AtHand, Direct, DirectAccess, Lent, ProvideAccess, ViewLoan, ViewProjection,
    project_access,
};
use sakuya_connection::{
    shared::{ConnectionState, SharedState},
    v1::{
        application_handles::connection::ConnectionHandle,
        crypto::{CryptoWindowError, InitialWindow},
        handshake::HandshakeConnection,
    },
};

use super::{ConnectionFamily, HandshakeIo, HandshakeView, ReceiveWindowOperationError};

type CompositionOf<S> = <S as ConnectionState>::Composition;

/// A shared connection with its handshake, which a handshake function takes
/// by value.
///
/// The function reaches the connection through the handle for one operation at
/// a time, so the connection is not borrowed while the function waits.
/// Dropping this, or the future of the function that has it, gives the
/// handshake up.
#[must_use = "dropping unfinished handshake work requests connection closure"]
pub struct SharedHandshakeIo<S: SharedState + ConnectionState<Composition: HandshakeConnection>> {
    // The framework makes every plan of an access. The one of this field
    // lends nothing, and is projected to the state beside it.
    anchor: DirectAccess<()>,
    state: HandshakeState<S>,
}

/// What a [`SharedHandshakeIo`] lends.
struct HandshakeState<S: SharedState + ConnectionState<Composition: HandshakeConnection>> {
    io: HandshakeIo<CompositionOf<S>>,
    handle: ConnectionHandle<S>,
}

/// What a [`SharedHandshakeIo`] was made of.
#[must_use = "dropping unfinished handshake work requests connection closure"]
pub struct SharedHandshakeIoParts<
    S: SharedState + ConnectionState<Composition: HandshakeConnection>,
> {
    /// The handshake with what the host gave it.
    pub io: HandshakeIo<CompositionOf<S>>,
    /// The handle the connection is reached through.
    pub handle: ConnectionHandle<S>,
}

impl<S: SharedState + ConnectionState<Composition: HandshakeConnection>> SharedHandshakeIo<S> {
    /// `io` on its connection, which `handle` is a handle of.
    ///
    /// With a handle of another connection every operation that reaches the
    /// connection fails, with
    /// [`HandshakeAccessError::DifferentConnection`](sakuya_connection::v1::handshake::HandshakeAccessError::DifferentConnection),
    /// or the close reason once the own connection has closed.
    pub fn new(io: HandshakeIo<CompositionOf<S>>, handle: ConnectionHandle<S>) -> Self {
        Self {
            anchor: DirectAccess(()),
            state: HandshakeState { io, handle },
        }
    }

    /// What the host gives the handshake, to correct it before the function
    /// is called again.
    pub fn io_mut(&mut self) -> &mut HandshakeIo<CompositionOf<S>> {
        &mut self.state.io
    }

    /// Enlarges the Initial window at once. Returns whether it grew.
    ///
    /// # Errors
    ///
    /// [`ReceiveWindowOperationError`], when the connection cannot be reached
    /// or left the level.
    pub fn ensure_initial_window(
        &mut self,
        window: InitialWindow,
    ) -> Result<bool, ReceiveWindowOperationError<CryptoWindowError>> {
        let HandshakeState { io, handle } = &mut self.state;
        io.with_handle(handle).ensure_initial_window(window)
    }

    /// The handshake and the handle apart.
    pub fn into_parts(self) -> SharedHandshakeIoParts<S> {
        let HandshakeState { io, handle } = self.state;
        SharedHandshakeIoParts { io, handle }
    }
}

/// Lends the state of a [`SharedHandshakeIo`] as a [`HandshakeView`].
struct LendShared<S>(PhantomData<fn() -> S>);

impl<S: SharedState + ConnectionState<Composition: HandshakeConnection>>
    ViewProjection<Lent<Direct<()>>> for LendShared<S>
{
    type State = HandshakeState<S>;
    type Family = ConnectionFamily<CompositionOf<S>>;

    fn project<'v>(
        _: ViewLoan<'v, Direct<()>>,
        state: &'v mut HandshakeState<S>,
    ) -> HandshakeView<'v, CompositionOf<S>>
    where
        Lent<Direct<()>>: 'v,
        ConnectionFamily<CompositionOf<S>>: 'v,
    {
        state.io.with_handle(&state.handle)
    }
}

impl<S: SharedState + ConnectionState<Composition: HandshakeConnection>> ProvideAccess
    for SharedHandshakeIo<S>
{
    type AccessFamily = ConnectionFamily<CompositionOf<S>>;
    type Lentness = AtHand;

    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = AtHand> {
        project_access::<_, LendShared<S>>(&mut self.anchor, &mut self.state)
    }
}
