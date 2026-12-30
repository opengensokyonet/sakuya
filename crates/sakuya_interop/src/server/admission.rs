//! The registration owner keeps consuming input even at capacity. A queued
//! Initial may belong to an existing receiver waiting for that very input.

use std::{
    future::{Future, poll_fn},
    pin::pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};

use futures_util::{StreamExt as _, stream::FuturesUnordered};
use sakuya_endpoint_v1::{
    choices::{EndpointChoices, LinkOf},
    incoming::{
        InitialInputError,
        registered::{ReadyInput, RegisteredInput},
    },
    quota::ServerQuotas,
    stateless_check::StatelessResponse,
    unmatched::{
        UnclaimedInitial,
        admission::{Admission, InitialDisposition, ServerLoad},
        queue::InitialQueue,
    },
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use crate::composition::{RetryPolicy, ServerTokens, Udp};

// Match the local idle timeout. No connection timer is running while
// a receiver waits for its first Initial.
const INITIAL_WAIT: Duration = Duration::from_secs(30);
type Reply = StatelessResponse<LinkOf<Udp>>;

// Both version recognizers use the same links and address tokens.
pub(super) trait InteropEndpoint:
    EndpointChoices<Links = crate::composition::Links, Synchronization = crate::TlsSynchronization>
{
}
impl<
    E: EndpointChoices<Links = crate::composition::Links, Synchronization = crate::TlsSynchronization>,
> InteropEndpoint for E
{
}

pub(super) struct Ready<E: InteropEndpoint> {
    pub(super) input: ReadyInput<E, ServerTokens>,
    // Keep counting an early attempt until the application takes it.
    _early: Option<OwnedSemaphorePermit>,
}

enum Event<E: InteropEndpoint> {
    Input(Option<Box<UnclaimedInitial<E>>>),
    Ready(Box<Ready<E>>),
    Reply(Reply),
    Finished,
}

async fn wait<E: InteropEndpoint>(
    input: RegisteredInput<E, ServerTokens>,
    early: Option<OwnedSemaphorePermit>,
) -> Event<E> {
    match tokio::time::timeout(INITIAL_WAIT, input.initial_arrived()).await {
        Ok(Ok(input)) => Event::Ready(Box::new(Ready {
            input,
            _early: early,
        })),
        Ok(Err(error)) => match error.source {
            InitialInputError::InvalidRetryToken { response } => Event::Reply(response),
            InitialInputError::BindingStopped { .. } | InitialInputError::EndpointClosed { .. } => {
                Event::Finished
            }
        },
        Err(_) => Event::Finished,
    }
}

async fn send(reply: Reply) {
    if let Err(error) = reply.send().await {
        eprintln!(
            "sakuya server: stateless reply failed: {}",
            crate::report(&error.extract())
        );
    }
}

pub(super) async fn receive<E: InteropEndpoint>(
    mut inputs: InitialQueue<E>,
    tokens: ServerTokens,
    retry: RetryPolicy,
    quotas: ServerQuotas,
    ready: mpsc::Sender<Box<Ready<E>>>,
) {
    let admission = Admission::<E, _>::new(tokens, quotas.used_new_tokens_capacity);
    let early = Arc::new(Semaphore::new(quotas.zero_rtt_incoming_limit));
    let mut waiting = FuturesUnordered::new();
    let mut sending = FuturesUnordered::new();
    let capacity = quotas.incoming_queue_capacity;
    let mut budget = 0;
    loop {
        // Even an endless stream of immediate decisions must let the
        // binding, version service and application run.
        if budget == 32 {
            tokio::task::yield_now().await;
            budget = 0;
        }
        budget += 1;
        let event = {
            let mut next = pin!(inputs.next());
            poll_fn(|cx| {
                if let Poll::Ready(Some(())) = sending.poll_next_unpin(cx) {
                    return Poll::Ready(Event::Finished);
                }
                if let Poll::Ready(Some(event)) = waiting.poll_next_unpin(cx) {
                    return Poll::Ready(event);
                }
                next.as_mut()
                    .poll(cx)
                    .map(|input| Event::Input(input.map(|item| Box::new(item.take()))))
            })
            .await
        };
        let reply = match event {
            Event::Input(None) => break,
            Event::Input(Some(input)) => {
                // A completion only moves its slot from the waiting set to
                // the application queue. This task is the sole producer.
                let load = ServerLoad {
                    waiting: waiting.len() + (capacity.get() - ready.capacity()),
                    capacity,
                };
                match admission.check(*input, &retry, load) {
                    Ok(InitialDisposition::Offered | InitialDisposition::Released(_)) => continue,
                    Ok(InitialDisposition::Reply(reply)) => reply,
                    Ok(InitialDisposition::Continue(checked)) => {
                        // Never publish or spend a NEW_TOKEN before reserving
                        // room. The recheck above still ran when full.
                        if load.waiting >= capacity.get() {
                            continue;
                        }
                        let permit = if checked.facts().born_from_zero_rtt {
                            let Ok(permit) = early.clone().try_acquire_owned() else {
                                continue;
                            };
                            Some(permit)
                        } else {
                            None
                        };
                        match checked.register() {
                            Ok(Some(input)) => waiting.push(wait(input, permit)),
                            Ok(None) => {}
                            Err(error) => eprintln!(
                                "sakuya server: registration failed: {}",
                                crate::report(&error)
                            ),
                        }
                        continue;
                    }
                    Err(error) => {
                        eprintln!("sakuya server: admission failed: {}", crate::report(&error));
                        continue;
                    }
                }
            }
            Event::Finished => continue,
            Event::Ready(attempt) => {
                if let Err(error) = ready.try_send(attempt) {
                    eprintln!("sakuya server: cannot deliver a registered connection: {error}");
                    break;
                }
                continue;
            }
            Event::Reply(reply) => reply,
        };
        // Ordinary Retry and INVALID_TOKEN, including a late Initial, all
        // draw on the same limit. No unbounded send backlog is created.
        if sending.len() < quotas.retry_send_set_capacity.get() {
            sending.push(send(reply));
        }
    }
    drop(waiting);
    while sending.next().await.is_some() {}
}
