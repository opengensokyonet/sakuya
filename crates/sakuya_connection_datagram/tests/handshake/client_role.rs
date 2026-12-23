//! A scoped operation that runs the client's link-role reactions.

#![allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "the composition generates the concrete loan and call types"
)]

use std::time::Duration;

use nitori_driver::structure::KeyAddress;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionComposition, ConnectionDriver},
    kind,
    share::SoleLogicalPath,
    start::{ConnectionArgsOf, PartStarts},
    v1::driver_declarations::*,
};

use crate::{
    ClientChoices as Choices, Parts as Protocol, TestClock,
    common::{self, TestLinkId},
    loopback::Run,
};

pub struct Q;
type Target = Q;

impl ConnectionComposition for Q {
    type Choices = Choices;
    type Protocol = Protocol;
    type Driver = Self;

    fn connection(
        clock: <Choices as ConnectionChoices>::Clock,
        connection: ConnectionArgsOf<Choices, Protocol>,
        path: sakuya_connection::share::PathKey<Protocol>,
        link: <Choices as ConnectionChoices>::Link,
    ) -> sakuya_connection::v1::handshake::Started<Self> {
        use nitori_driver::nitori_hetero::list::Append as _;
        let (starts, args) = <Protocol as PartStarts<Choices, Protocol>>::split_inputs(connection);
        ConnectionDriver::<Self>::start(clock, starts, args.append(()), path, link)
    }

    fn drop_driver(driver: core::mem::ManuallyDrop<nitori_driver::driver::Driver<Self::Driver>>) {
        drop(core::mem::ManuallyDrop::into_inner(driver));
    }
}

sakuya_connection::stream_access!(impl for Q);

macro_rules! with_datagram {
    ([ext { $($fields:tt)* } [$($part:tt)+] [$($writer:tt)+] [[$($retained:tt)+]]]) => {
        $($fields)*

        sakuya_connection::__v1_native_calls! {
            for [Q, Choices, Protocol, TestClock, TestLinkId];
            side client [ClientOnlyState<common::TestTokenSink, crate::ContinueOnRetry>];
            extensions before []; after [[$($part)+] [sakuya_connection_datagram::Part] [$($writer)+]];
            retained [$($retained)+];
            contributions [];
            extra_parts [];
            scoped {
                change_role [ChangeRole] on [kind::LinkPath<Choices, Protocol>] needs [
                    SequentialNeeds<List![
                        List![
                            OwnKey<LinkIdOf<Choices>>,
                            Under<PathEntryKey<Protocol>, Mut<ActiveLinkPath<LinkIdOf<Choices>>>>,
                            Mut<LinkPathExpiry<InstantOf<Choices>>>,
                        ],
                        Fire<ActiveLinkPathChanged>,
                        Fire<LinkPathExpiryChanged>,
                    ]>
                ];
            }
            @host [host]
        }
    };
}
sakuya_connection_datagram::__datagram_part_entry!([with_datagram] []);

pub(super) fn set_client_role(run: &Run, settling: Option<Duration>) {
    use nitori_driver::nitori_hetero::list_pat;
    type Path = kind::LogicalPath<Choices, Protocol>;
    type Link = kind::LinkPath<Choices, Protocol>;

    let at = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<Link, _>(run.client_link.clone()),
    );
    run.client
        .borrow_mut()
        .operate_named(|mut operations| {
            operations.change_role(&at, |steps| {
                let ((active_changed, expiry_changed), notify) =
                    steps.next(|list_pat![id, active, expiry]| {
                        let mut active_changed = false;
                        if let Some(until) = settling {
                            if let Some(active) = active {
                                active_changed = active.clear_if(&id);
                            }
                            (active_changed, expiry.set_settling(until).is_some())
                        } else {
                            if let Some(active) = active {
                                active_changed = !active.is_active(&id);
                                active.set(Some(id));
                            }
                            (active_changed, expiry.clear_settling().is_some())
                        }
                    });
                let ((), notify) = notify.next(|mut firing| {
                    if active_changed {
                        firing.fire(());
                    }
                });
                notify.next(|mut firing| {
                    if expiry_changed {
                        firing.fire(());
                    }
                });
            })
        })
        .unwrap()
        .unwrap()
        .expect("the client link path still exists");
}
