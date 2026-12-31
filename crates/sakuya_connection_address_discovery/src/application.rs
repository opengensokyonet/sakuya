//! What the peer reports, as the application reads it.

use core::{
    future::{Future, poll_fn},
    net::SocketAddr,
    task::Poll,
};

use nitori_driver::{
    driver::Lend,
    need::Ref,
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionComposition, FindPartRetained},
    error::ConnectionErrorsOf,
    kind,
    share::LogicalPathKeys,
    shared::{ConnectionState, SharedState},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            capabilities::ConnectionCloseCause,
            connection::{ConnectionAccess, ConnectionHandle, ConnectionHandleStateOf},
            entry::ConnectionLoan,
        },
        close::CloseReasonRecord,
    },
};
use sakuya_link::Link;
use sakuya_stream_v1::{connection::ConnectionClosedError, waker_registration::WakerRegistration};

use crate::{Part, driver_state::AddressDiscoveryStateOf};

/// The address the peer of a link sees this endpoint at.
#[derive(Debug)]
pub struct ObservedAddress<'a, L: Link> {
    /// This side's end of the link.
    pub local: &'a L::Local,
    /// The peer's end of the link: who observed the address.
    pub observer: &'a L::Peer,
    /// The address the peer reported.
    pub address: SocketAddr,
}

/// Watch what the peer of a connection reports (`WatchObservedAddresses`):
/// the connection handle gives the watch. `L` is the connection's link.
///
/// A connection that did not ask for observations, or whose peer provides
/// none, has nothing to read and no change until it closes.
pub trait WatchObservedAddresses<L: Link>: ConnectionCloseCause {
    /// The watch.
    type Watch: ReadObservedAddresses<L, CloseCause = Self::CloseCause> + Clone;

    /// A watch that has seen no change after now.
    fn watch_observed_addresses(&self) -> Self::Watch;
}

/// Read what the peer reported, and wait for it to change
/// (`ReadObservedAddresses`).
///
/// A watch remembers which change it read last, so one between a read and
/// the wait that follows is not missed, and a wait that is dropped loses
/// none:
///
/// ```
/// use sakuya_connection_address_discovery::ReadObservedAddresses;
/// use sakuya_link::Link;
///
/// async fn show<L: Link>(mut watch: impl ReadObservedAddresses<L>) {
///     loop {
///         let read = watch.read(|observed| println!("the peer sees {}", observed.address));
///         if read.is_err() || watch.changed().await.is_err() {
///             break; // the connection closed
///         }
///     }
/// }
/// ```
pub trait ReadObservedAddresses<L: Link>: ConnectionCloseCause {
    /// The future of [`changed`](Self::changed).
    type Changed<'a>: Future<Output = Result<(), ConnectionClosedError<Self::CloseCause>>> + 'a
    where
        Self: 'a;

    /// Read the newest address reported on each link that has one, in no
    /// particular order.
    ///
    /// `read` runs while the connection is borrowed, so it must not use the
    /// connection.
    ///
    /// # Errors
    ///
    /// Once the connection is closed or closing, without running `read`.
    fn read(
        &mut self,
        read: impl FnMut(ObservedAddress<'_, L>),
    ) -> Result<(), ConnectionClosedError<Self::CloseCause>>;

    /// Wait for a change after the one read last, or, before the first read,
    /// after the watch was made. The peer reporting on a link is a change,
    /// also when it reports the same address again, and so is the end of a
    /// link with a report. Several may be waited for as one.
    ///
    /// It does not count as reading: until the next [`read`](Self::read), it
    /// completes at once again.
    ///
    /// # Errors
    ///
    /// Once the connection is closed or closing, always and at once, even
    /// when a change was not read.
    fn changed(&self) -> Self::Changed<'_>;
}

type ChoicesOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Protocol;
type LinkOf<S> = <ChoicesOf<S> as ConnectionChoices>::Link;

type WatchNeeds<T, P> = List![
    Ref<AddressDiscoveryStateOf<T, P>>,
    Ref<ConnectionHandleStateOf<T, P>>,
    Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
];

/// A composition with address discovery, as the connection handle borrows
/// it: every composition `composition!` writes with [`Part`](struct@Part)
/// is one.
pub trait AddressDiscoveryAccess:
    ConnectionAccess<
        Choices: Choices,
        Protocol: LogicalPathKeys
                      + PartStarts<Self::Choices, Self::Protocol>
                      + ConnectionErrorsOf
                      + FindPartRetained<Part, Self::Choices, Self::Protocol>
                      + 'static,
        Driver: Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            WatchNeeds<Self::Choices, Self::Protocol>,
        >,
    >
{
}

impl<C> AddressDiscoveryAccess for C where
    C: ConnectionAccess<
            Choices: Choices,
            Protocol: LogicalPathKeys
                          + PartStarts<Self::Choices, Self::Protocol>
                          + ConnectionErrorsOf
                          + FindPartRetained<Part, Self::Choices, Self::Protocol>
                          + 'static,
            Driver: Lend<
                kind::Connection<Self::Choices, Self::Protocol>,
                WatchNeeds<Self::Choices, Self::Protocol>,
            >,
        >
{
}

/// What the peer reports on a connection
/// ([`WatchObservedAddresses`], [`ReadObservedAddresses`]).
///
/// Each clone remembers what it read on its own.
pub struct ObservedAddressesWatch<S: SharedState + Clone + ConnectionState> {
    connection: ConnectionHandle<S>,
    /// How many changes there had been when it read last.
    seen: u64,
}

impl<S: SharedState + Clone + ConnectionState> Clone for ObservedAddressesWatch<S>
where
    ConnectionHandle<S>: Clone,
{
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
            seen: self.seen,
        }
    }
}

impl<S: SharedState + Clone + ConnectionState> core::fmt::Debug for ObservedAddressesWatch<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ObservedAddressesWatch")
            .field("seen", &self.seen)
            .finish_non_exhaustive()
    }
}

impl<S: SharedState + Clone + ConnectionState> ConnectionCloseCause for ObservedAddressesWatch<S> {
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;
}

impl<S> WatchObservedAddresses<LinkOf<S>> for ConnectionHandle<S>
where
    S: SharedState + Clone + ConnectionState<Composition: AddressDiscoveryAccess>,
    Self: Clone,
{
    type Watch = ObservedAddressesWatch<S>;

    fn watch_observed_addresses(&self) -> ObservedAddressesWatch<S> {
        let seen =
            self.lend_connection::<WatchNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
                |loan| match loan {
                    ConnectionLoan::Live(list_pat![state, _, _]) => state.observations.changes(),
                    ConnectionLoan::Ended(_) => 0,
                },
            );
        ObservedAddressesWatch {
            connection: self.clone(),
            seen,
        }
    }
}

impl<S> ReadObservedAddresses<LinkOf<S>> for ObservedAddressesWatch<S>
where
    S: SharedState + Clone + ConnectionState<Composition: AddressDiscoveryAccess>,
{
    type Changed<'a>
        = impl Future<Output = Result<(), ConnectionClosedError<Self::CloseCause>>> + 'a
    where
        Self: 'a;

    fn read(
        &mut self,
        mut read: impl FnMut(ObservedAddress<'_, LinkOf<S>>),
    ) -> Result<(), ConnectionClosedError<Self::CloseCause>> {
        let seen = &mut self.seen;
        self.connection
            .lend_connection::<WatchNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(|loan| {
                let (state, record) = match loan {
                    ConnectionLoan::Live(list_pat![state, _, record]) => (state, record),
                    ConnectionLoan::Ended(ended) => {
                        return Err(ConnectionClosedError::new(ended.reason));
                    }
                };
                if let Some(reason) = record.reason() {
                    return Err(ConnectionClosedError::new(reason.clone()));
                }
                *seen = state.observations.changes();
                for observation in state.observations.iter() {
                    read(ObservedAddress {
                        local: &observation.link.local,
                        observer: &observation.link.peer,
                        address: observation.address,
                    });
                }
                Ok(())
            })
    }

    fn changed(&self) -> Self::Changed<'_> {
        // Dropping the wait withdraws its waker.
        let mut registration: Option<WakerRegistration> = None;
        poll_fn(move |cx| {
            let mut task = Some(cx.waker().clone());
            self.connection
                .lend_connection::<WatchNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(|loan| {
                    // Withdraw under the same loan that installs the new
                    // proxy. Its executor task is released after the loan.
                    drop(registration.take());
                    let (state, handle, record) = match loan {
                        ConnectionLoan::Live(list_pat![state, handle, record]) => {
                            (state, handle, record)
                        }
                        ConnectionLoan::Ended(ended) => {
                            let closed = ConnectionClosedError::new(ended.reason);
                            return Poll::Ready(Err(closed));
                        }
                    };
                    if let Some(reason) = record.reason() {
                        let closed = ConnectionClosedError::new(reason.clone());
                        return Poll::Ready(Err(closed));
                    }
                    if state.observations.changes() != self.seen {
                        return Poll::Ready(Ok(()));
                    }
                    let wakes = handle.deferred_wakes();
                    registration = Some(
                        state
                            .observations
                            .register(task.take().expect("one registration per poll"), wakes),
                    );
                    Poll::Pending
                })
        })
    }
}
