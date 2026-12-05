//! A scoped operation that runs the client's link-role reactions.

#![allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "the composition generates the concrete loan and call types"
)]

use std::time::Duration;

use nitori_driver::{
    capability::Capability,
    need::{EmptyPos, Members as _},
    nitori_hetero::list_pat,
    structure::KeyAddress,
};
use sakuya_connection::{kind, share::SoleLogicalPath, v1::driver_declarations::*};

use crate::{
    ClientChoices as Choices, Parts as Protocol, TestClock,
    common::{self, TestLinkId},
    loopback::Run,
};

pub struct Q;

macro_rules! with_datagram {
    ([ext { $($fields:tt)* } [$($part:tt)+] [$($writer:tt)+] [[$($retained:tt)+]]]) => {
        $($fields)*

        sakuya_connection::__v1_native_calls! {
            for [Q, Choices, Protocol, TestClock, TestLinkId];
            side client [ClientOnlyState<common::TestTokenSink, crate::ContinueOnRetry, ()>];
            extensions before []; after [[$($part)+] [sakuya_connection_datagram::Part] [$($writer)+]];
            retained [$($retained)+];
            contributions [];
            extra_parts [];
            scoped {
                change_role [ChangeRole] on [kind::LinkPath<Choices, Protocol>] needs [
                    SequentialNeeds<List![Mut<LinkPathRole<InstantOf<Choices>>>, Fire<LinkPathRoleChanged>]>
                ];
            }
            @host [host]
        }
    };
}
sakuya_connection_datagram::__datagram_part_entry!([with_datagram] []);

pub(super) fn set_client_role(run: &Run, role: LinkPathRole<Duration>) {
    type Root = kind::Connection<Choices, Protocol>;
    type Path = kind::LogicalPath<Choices, Protocol>;
    type Link = kind::LinkPath<Choices, Protocol>;

    let at = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<Link, _>(run.client_link.clone()),
    );
    run.client
        .borrow_mut()
        .operate_named(|mut operations| {
            operations.change_role(&at, |steps| {
                let (_, notify) = steps.next(|current| *current = role);
                notify.next(|mut firing| firing.fire(()));
            })
        })
        .unwrap()
        .unwrap()
        .expect("the client link path still exists");
}
