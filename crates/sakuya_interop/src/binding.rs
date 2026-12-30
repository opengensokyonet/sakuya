//! The outcome of a UDP binding driver.
use sakuya_endpoint_v1::binding::BindingStopReason;
#[cfg(test)]
use sakuya_test_support::network::BindingEndedError;
#[cfg(not(test))]
use sakuya_udp_tokio::BindingEndedError;

#[derive(Debug, Clone, Copy)]
pub(super) enum Port {
    Client,
    Main,
    Preferred,
}

pub(super) async fn drive(
    port: Port,
    driver: impl Future<Output = BindingStopReason<BindingEndedError>>,
) -> BindingStopReason<BindingEndedError> {
    let label = match port {
        Port::Client => "sakuya client: binding",
        Port::Main => "sakuya server: main binding",
        Port::Preferred => "sakuya server: preferred binding",
    };
    let stop = driver.await;
    match &stop {
        BindingStopReason::EndpointStopped => {
            eprintln!("{label}: endpoint stopped");
        }
        BindingStopReason::BindingEnded(reason) => {
            eprintln!("{label}: {}", crate::report(reason));
        }
    }
    stop
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{Future, ready};
    use std::task::{Context, Poll, Waker};

    #[test]
    fn drivers_return_the_exact_stop_reason() {
        for port in [Port::Client, Port::Main, Port::Preferred] {
            let mut cx = Context::from_waker(Waker::noop());
            let stopped = drive(port, ready(BindingStopReason::EndpointStopped));
            assert!(matches!(
                std::pin::pin!(stopped).as_mut().poll(&mut cx),
                Poll::Ready(BindingStopReason::EndpointStopped)
            ));
            let ended = drive(
                port,
                ready(BindingStopReason::BindingEnded(
                    BindingEndedError::Requested,
                )),
            );
            assert!(matches!(
                std::pin::pin!(ended).as_mut().poll(&mut cx),
                Poll::Ready(BindingStopReason::BindingEnded(
                    BindingEndedError::Requested
                ))
            ));
        }
    }
}
