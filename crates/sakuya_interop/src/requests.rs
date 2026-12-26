//! Running the client's requests while its handshake completes.
use std::{future::Future, time::Duration};

use kasen_handshake::client::checks::encrypted_extensions::EarlyDataOutcome;
use snafu::{ResultExt as _, Snafu};
use tokio::{
    sync::watch,
    time::{Instant, timeout, timeout_at},
};

#[derive(Debug, Snafu)]
pub(super) enum EstablishError<E> {
    #[snafu(display("handshake timed out"))]
    TimedOut,
    #[snafu(display("connection closed before the handshake completed"))]
    Closed { source: E },
}

pub(super) async fn fetch<L, E: std::error::Error + 'static>(
    deadline: Instant,
    early: impl Future<Output = Result<Option<L>, E>>,
    completed: impl Future<Output = Result<EarlyDataOutcome, E>>,
    established: impl Future<Output = Result<L, E>>,
    transfer: impl AsyncFn(L) -> bool,
) -> Result<bool, EstablishError<E>> {
    // Observe completion even while the early requests are blocked. Only
    // handshake waits share the deadline, not the transfers or ticket reader.
    let attempt = async {
        Ok(match until(deadline, early).await? {
            Some(layer) => Some(transfer(layer).await),
            None => None,
        })
    };
    let (outcome, fetched) =
        futures_util::future::try_join(until(deadline, completed), attempt).await?;
    if let Some(done) = fetched
        && outcome != EarlyDataOutcome::Rejected
    {
        return Ok(done);
    }
    // Rejection ends the early layer. Repeat its requests on the new
    // established layer (RFC 9001 §4.6.2).
    let layer = until(deadline, established).await?;
    Ok(transfer(layer).await)
}

async fn until<T, E: std::error::Error + 'static>(
    deadline: Instant,
    wait: impl Future<Output = Result<T, E>>,
) -> Result<T, EstablishError<E>> {
    timeout_at(deadline, wait)
        .await
        .map_err(|_| EstablishError::TimedOut)?
        .context(ClosedSnafu)
}

/// A ticket can arrive after the last response. Give the handshake task
/// its own wait to store one before closing this connection.
pub(super) async fn wait_for_ticket(stored: &mut watch::Receiver<usize>, limit: Duration) -> bool {
    matches!(
        timeout(limit, stored.wait_for(|count| *count > 0)).await,
        Ok(Ok(_))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::RefCell,
        future::{pending, ready},
        io,
    };
    use tokio::runtime::Builder;

    fn run(test: impl Future<Output = ()>) {
        Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                timeout(Duration::from_secs(3), test)
                    .await
                    .expect("request check stalled")
            });
    }

    #[test]
    fn early_layer_does_not_complete_the_handshake() {
        run(async {
            let result = fetch(
                Instant::now(),
                ready(Ok::<_, io::Error>(Some(1))),
                pending(),
                pending(),
                async |_| true,
            )
            .await;
            assert!(matches!(result, Err(EstablishError::TimedOut)));
        });
    }

    #[test]
    fn early_timeout_does_not_start_a_second_wait() {
        run(async {
            let result = fetch(
                Instant::now(),
                pending(),
                pending(),
                ready(Ok::<_, io::Error>(2)),
                async |_| true,
            )
            .await;
            assert!(matches!(result, Err(EstablishError::TimedOut)));
        });
    }

    #[test]
    fn rejection_replays_on_the_established_layer() {
        run(async {
            let layers = RefCell::new(Vec::new());
            let fetched = fetch(
                Instant::now() + Duration::from_secs(60),
                ready(Ok::<_, io::Error>(Some(1))),
                ready(Ok(EarlyDataOutcome::Rejected)),
                ready(Ok(2)),
                async |layer| {
                    layers.borrow_mut().push(layer);
                    layer == 2
                },
            )
            .await
            .unwrap();
            assert!(fetched);
            assert_eq!(*layers.borrow(), [1, 2]);
        });
    }

    #[test]
    fn blocked_early_requests_do_not_mask_connection_failure() {
        run(async {
            let started = std::cell::Cell::new(false);
            let completed = std::future::poll_fn(|cx| {
                if started.get() {
                    std::task::Poll::Ready(Err(io::Error::other("connection lost")))
                } else {
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            });
            let result = fetch(
                Instant::now() + Duration::from_secs(60),
                ready(Ok(Some(1))),
                completed,
                pending(),
                async |_| {
                    started.set(true);
                    pending().await
                },
            )
            .await;
            let Err(EstablishError::Closed { source }) = result else {
                panic!("the connection failure did not interrupt the requests");
            };
            assert_eq!(source.to_string(), "connection lost");
        });
    }

    #[test]
    fn transfer_and_ticket_wait_can_outlive_the_handshake_deadline() {
        run(async {
            let stored = watch::Sender::new(0);
            let mut tickets = stored.subscribe();
            let deadline = Instant::now();
            let fetched = fetch(
                deadline,
                ready(Ok::<_, io::Error>(None)),
                ready(Ok(EarlyDataOutcome::NotOffered)),
                ready(Ok(1)),
                async |_| {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    true
                },
            )
            .await
            .unwrap();
            assert!(fetched && Instant::now() > deadline);
            let mut wait = std::pin::pin!(wait_for_ticket(&mut tickets, Duration::from_secs(1)));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(wait.as_mut().poll(&mut cx).is_pending());
            stored.send(1).unwrap();
            assert!(wait.await);
        });
    }

    #[test]
    fn accepted_early_requests_are_not_replayed_on_transfer_failure() {
        run(async {
            let fetched = fetch(
                Instant::now() + Duration::from_secs(60),
                ready(Ok::<_, io::Error>(Some(1))),
                ready(Ok(EarlyDataOutcome::Accepted)),
                pending(),
                async |_| false,
            )
            .await
            .unwrap();
            assert!(!fetched);
        });
    }
}
