//! Entries of the shared drivers with every type given.
//!
//! Nothing calls them. They make this crate compile the code that runs a
//! connection of [`ClientDriver`] and [`ServerDriver`]; without optimization,
//! rustc then links the test targets to that code. Otherwise every target that
//! starts one of these drivers compiles all of it again.

use core::{
    cell::RefCell,
    pin::Pin,
    task::{Context, Poll},
};
use std::rc::Rc;

use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{Connection, ConnectionComposition, ExclusiveDriver},
    share::PathKey,
    start::ConnectionArgsOf,
    v1::handshake::Started,
};

use super::{ClientChoices, ClientDriver, Parts, ServerChoices, ServerDriver};
use crate::{
    driving::{self, Direct, SharedStart},
    tls::{ClientConfiguration, ServerConfiguration},
};

macro_rules! instances {
    ($module:ident, $driver:ty, $choices:ty, $configuration:ty) => {
        /// The entries of one role.
        pub mod $module {
            use super::*;

            type Local = Rc<RefCell<Connection<$driver>>>;
            type Output = <ExclusiveDriver<$driver> as Future>::Output;

            /// Makes the connection.
            pub fn start(
                clock: <$choices as ConnectionChoices>::Clock,
                connection: ConnectionArgsOf<$choices, Parts>,
                path: PathKey<Parts>,
                link: <$choices as ConnectionChoices>::Link,
            ) -> Started<$driver> {
                <$driver>::connection(clock, connection, path, link)
            }

            /// Polls the driver alone.
            pub fn poll(
                driver: &mut ExclusiveDriver<$driver>,
                cx: &mut Context<'_>,
            ) -> Poll<Output> {
                Pin::new(driver).poll(cx)
            }

            /// Puts the handshake beside the driver.
            pub fn direct(started: Started<$driver>, tls: $configuration) -> Direct<$driver> {
                Direct::new(started, tls)
            }

            /// Polls the driver and its handshake.
            pub fn poll_direct(driver: &mut Direct<$driver>, cx: &mut Context<'_>) -> Poll<Output> {
                Pin::new(driver).poll(cx)
            }

            /// Shares the driver on one thread.
            pub fn share(started: Started<$driver>, tls: $configuration) -> SharedStart<Local> {
                driving::share(started, tls, |driver| Rc::new(RefCell::new(driver)))
            }

            /// Polls the shared driver and its handshake.
            pub fn poll_shared(
                driver: &mut driving::Shared<Local>,
                cx: &mut Context<'_>,
            ) -> Poll<Output> {
                Pin::new(driver).poll(cx)
            }
        }
    };
}

instances!(client, ClientDriver, ClientChoices, ClientConfiguration);
instances!(server, ServerDriver, ServerChoices, ServerConfiguration);
