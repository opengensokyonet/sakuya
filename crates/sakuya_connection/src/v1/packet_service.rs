//! A synchronous operation borrows the same call view and the same packet
//! or batch through to acknowledgement or sealing. No view reaches the
//! application, an I/O wait, or the next scheduled operation.

mod declarations;
mod extension;
pub mod frame;

use super::{
    Choices,
    input::driver::{ReceiveExchange, ReceiveService},
    sending::send_path::{SendExchange, SendService},
};
use crate::{
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    protocol::ProtocolList,
    share::LogicalPathKeys,
};
use core::marker::PhantomData;
use nitori_driver::{
    call::{CallService, Composition, ServiceWork},
    capability::Capability,
    need::{Cap, Pos, View},
};

/// The application chosen by the owner of an active driver.
#[doc(hidden)]
pub struct Attached<X>(pub X);

/// Whether this composition exposes packet work to the caller of poll.
#[doc(hidden)]
pub trait PacketMode {
    const EXTERNAL: bool;
}
impl PacketMode for nitori_driver::call::NoService {
    const EXTERNAL: bool = false;
}
impl<Ops> PacketMode for PacketService<Ops> {
    const EXTERNAL: bool = true;
}

/// The two synchronous operations and the precise loans they use.
#[doc(hidden)]
pub trait PacketOperations: 'static + Sized {
    type ReceivePosition: Pos;
    type SendPosition: Pos;
    type Receive: Capability;
    type Send: Capability;
    type Input;
    type Output;

    fn execute(operation: PacketWork<'_, '_, Self>);
}

/// The combination of loan and owned input cannot be taken apart by the
/// driver. A receive request cannot be given a sender's loan or vice versa.
#[doc(hidden)]
pub enum PacketWork<'s, 'v: 's, Ops: PacketOperations> {
    Receive(
        &'s mut View<'v, Cap<Ops::Receive>, Ops::ReceivePosition>,
        &'s mut Ops::Input,
    ),
    Send(
        &'s mut View<'v, Cap<Ops::Send>, Ops::SendPosition>,
        &'s mut Ops::Output,
    ),
}

/// Select the packet work declared by this native composition.
#[doc(hidden)]
pub struct PacketService<Ops>(PhantomData<fn() -> Ops>);

impl<Q: Composition, Ops: PacketOperations> CallService<Q> for PacketService<Ops> {
    type Work<'s, 'v: 's> = PacketWork<'s, 'v, Ops>;

    fn respond<'s, 'v: 's>(work: Self::Work<'s, 'v>) {
        Ops::execute(work);
    }
}

impl<Q, T, P, R, Ops, I: Pos> ReceiveService<Q, T, P, R, I> for PacketService<Ops>
where
    Q: Composition<Service = Self>,
    T: Choices,
    P: ProtocolList,
    R: Capability,
    Ops: PacketOperations<Receive = R, ReceivePosition = I, Input = ReceiveExchange<T, P>>,
{
    fn receive<'s, 'v: 's>(
        view: &'s mut View<'v, Cap<R>, I>,
        exchange: &'s mut ReceiveExchange<T, P>,
    ) -> Option<ServiceWork<'s, 'v, Q>> {
        Some(PacketWork::Receive(view, exchange))
    }
}

impl<Q, T, P, S, W, Ops, I: Pos> SendService<Q, T, P, S, W, I> for PacketService<Ops>
where
    Q: Composition<Service = Self>,
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf,
    FeedbackSummaryOf<T, P>: 'static,
    W: Capability,
    Ops: PacketOperations<Send = W, SendPosition = I, Output = SendExchange<T, P, S>>,
{
    fn send<'s, 'v: 's>(
        view: &'s mut View<'v, Cap<W>, I>,
        exchange: &'s mut SendExchange<T, P, S>,
    ) -> Option<ServiceWork<'s, 'v, Q>> {
        Some(PacketWork::Send(view, exchange))
    }
}

/// The receive view at the position proved for this composition's receive call.
#[doc(hidden)]
pub type ReceiveLoan<'a, O> =
    View<'a, Cap<<O as PacketOperations>::Receive>, <O as PacketOperations>::ReceivePosition>;

/// The fill view at the position proved for this composition's link sender.
#[doc(hidden)]
pub type SendLoan<'a, O> =
    View<'a, Cap<<O as PacketOperations>::Send>, <O as PacketOperations>::SendPosition>;

/// Only combinations with the required frame and writer operations can run.
#[doc(hidden)]
pub trait ExecuteWith<X>: PacketOperations {
    fn execute_with(work: PacketWork<'_, '_, Self>, application: &mut Attached<X>);
}

impl<Ops, X, Q> nitori_driver::call::Respond<Q> for Attached<X>
where
    Q: Composition<Service = PacketService<Ops>>,
    Ops: ExecuteWith<X>,
{
    fn answer<'s, 'v: 's>(&mut self, work: ServiceWork<'s, 'v, Q>) {
        Ops::execute_with(work, self);
    }
}

/// The state known at the point where the driver is continued. Individual
/// protocol contributions can only use their declared columns together with
/// the corresponding part of this value.
#[doc(hidden)]
pub struct Application<S, D> {
    pub(super) streams: S,
    pub(super) datagrams: D,
    pub(super) streams_ended: bool,
    pub(super) datagrams_ended: bool,
}

impl<S, D> Application<S, D> {
    pub(super) fn new(streams: S, datagrams: D) -> Self {
        Self {
            streams,
            datagrams,
            streams_ended: false,
            datagrams_ended: false,
        }
    }
    pub fn streams_mut(&mut self) -> &mut S {
        &mut self.streams
    }
    pub fn datagrams_mut(&mut self) -> &mut D {
        &mut self.datagrams
    }
}

/// How the composition runs the synchronous steps of a packet call.
/// The ordinary tree keeps its original call path.
#[doc(hidden)]
pub trait Placement: 'static {
    type Service<Ops>;
    type Combine<Other: Placement>: Placement;
    const SELECT_AT_HANDOFF: bool;
}

impl Placement for super::streams::control::InTree {
    type Service<Ops> = nitori_driver::call::NoService;
    type Combine<Other: Placement> = Other;
    const SELECT_AT_HANDOFF: bool = false;
}
impl Placement for super::streams::control::ByOwner {
    type Service<Ops> = PacketService<Ops>;
    type Combine<Other: Placement> = Self;
    const SELECT_AT_HANDOFF: bool = true;
}

/// Service used by the native root, after the host's choices have been bound.
#[doc(hidden)]
pub type ServiceOf<T, P, Ops> = <ApplicationPlacement<T, P> as Placement>::Service<Ops>;
pub(crate) type ApplicationPlacement<T, P> = <super::streams::PlacementOf<T> as Placement>::Combine<
    <P as crate::start::PartStarts<T, P>>::ApplicationPlacement,
>;
