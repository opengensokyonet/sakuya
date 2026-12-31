//! A PING at every interval, asked for from beside the connection's driver.

use alloc::vec::Vec;
use core::{
    future::{Future, poll_fn},
    pin::pin,
    task::Poll,
};

use nitori_driver::{
    driver::Lend,
    need::{Cap, Clock, Members as _, Ref, Under},
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionComposition,
    error::ConnectionErrorsOf,
    kind::{self, PathEntryKey},
    share::{LogicalPathKeys, PathKey},
    shared::{ConnectionState, SharedState},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            atomic_caps::PingPathCap,
            capabilities::CloseConnection as _,
            connection::{ConnectionAccess, ConnectionHandle},
            entry::ConnectionLoan,
        },
        close_request::DatagramAcceptance,
    },
};
use sakuya_stream_v1::connection::CloseReason;

use crate::KeepAliveInterval;

type ChoicesOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Protocol;

type ClockNeed<T> = Clock<<T as ConnectionChoices>::Clock>;
type PathKeyNeeds<P> = Under<DatagramAcceptance, Ref<PathEntryKey<P>>>;
type PingNeed<T, P> = Cap<PingPathCap<T, P>>;

/// A connection whose driver lends its clock, logical path keys and PING capability.
pub trait KeepAliveAccess:
    ConnectionAccess<
        Choices: Choices<Clock: 'static>,
        Protocol: LogicalPathKeys
                      + PartStarts<Self::Choices, Self::Protocol>
                      + ConnectionErrorsOf
                      + 'static,
        Driver: Lend<kind::Connection<Self::Choices, Self::Protocol>, ClockNeed<Self::Choices>>
                    + Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            PathKeyNeeds<Self::Protocol>,
        > + Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            PingNeed<Self::Choices, Self::Protocol>,
        >,
    >
{
}

impl<C> KeepAliveAccess for C where
    C: ConnectionAccess<
            Choices: Choices<Clock: 'static>,
            Protocol: LogicalPathKeys
                          + PartStarts<Self::Choices, Self::Protocol>
                          + ConnectionErrorsOf
                          + 'static,
            Driver: Lend<
                kind::Connection<Self::Choices, Self::Protocol>,
                ClockNeed<Self::Choices>,
            > + Lend<
                kind::Connection<Self::Choices, Self::Protocol>,
                PathKeyNeeds<Self::Protocol>,
            > + Lend<
                kind::Connection<Self::Choices, Self::Protocol>,
                PingNeed<Self::Choices, Self::Protocol>,
            >,
        >
{
}

/// Ask for a PING on the connection every `interval`, first one interval
/// after the future is first polled, until the connection closes: then return
/// the reason it closed for, at once.
///
/// Run it beside the connection's driver, which sends the PINGs; the
/// intervals are of the connection's own clock. Dropping it stops the PINGs
/// and leaves the connection as it is. A PING is sent also when the
/// connection was not silent since the last one. On a connection of several
/// paths each path in use gets one, since any of them may be the one that
/// still works. A PING asked for before the connection has 1-RTT keys waits
/// for them.
///
/// A server has those keys before the client's address is validated, and may
/// send only three times what it received until then. PINGs at intervals
/// shorter than a round trip or so take that from the handshake, and delay it
/// when packets are lost: run this once the connection is established.
pub async fn keep_alive<S>(
    connection: ConnectionHandle<S>,
    interval: KeepAliveInterval,
) -> CloseReason<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>
where
    S: SharedState + Clone + ConnectionState<Composition: KeepAliveAccess>,
{
    let mut closed = pin!(connection.closed());
    loop {
        let sleep = connection.lend_connection::<ClockNeed<ChoicesOf<S>>, (), _>(|loan| {
            let ConnectionLoan::Live(clock) = loan else {
                return None;
            };
            clock
                .checked_add(clock.now(), interval.get())
                .map(|at| clock.sleep_until(at))
        });
        // The connection ended, or the clock ends before the interval does.
        let Some(sleep) = sleep else {
            return closed.await;
        };
        let mut sleep = pin!(sleep);
        let reason = poll_fn(|cx| {
            if let Poll::Ready(reason) = closed.as_mut().poll(cx) {
                return Poll::Ready(Some(reason));
            }
            sleep.as_mut().poll(cx).map(|()| None)
        })
        .await;
        if let Some(reason) = reason {
            return reason;
        }
        ping_active_paths(&connection);
    }
}

/// Ask for a PING on every logical path; one that sends on no link gets
/// none.
fn ping_active_paths<S>(connection: &ConnectionHandle<S>)
where
    S: SharedState + Clone + ConnectionState<Composition: KeepAliveAccess>,
{
    let paths: Vec<PathKey<ProtocolOf<S>>> = connection
        .lend_connection::<PathKeyNeeds<ProtocolOf<S>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(paths) => paths.iter().map(|(_, path)| path.0.clone()).collect(),
            ConnectionLoan::Ended(_) => Vec::new(),
        });
    connection.lend_connection::<PingNeed<ChoicesOf<S>, ProtocolOf<S>>, (), _>(|loan| {
        let ConnectionLoan::Live(mut pings) = loan else {
            return;
        };
        for path in paths {
            pings.ping(path);
        }
    });
}
